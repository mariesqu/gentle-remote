package expo.modules.gentlekeystore

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.ReactContext
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.jstasks.HeadlessJsTaskConfig
import com.facebook.react.jstasks.HeadlessJsTaskContext
import java.lang.ref.WeakReference

private const val TAG = "GentleConnection"
private const val CHANNEL_ID = "gentle-connection"
private const val NOTIFICATION_ID = 4101
private const val EXTRA_TITLE = "title"
private const val EXTRA_TEXT = "text"
private const val DEFAULT_TITLE = "Gentle Mobile"
private const val DEFAULT_TEXT = "Reconnecting to your Mac"
// Registered in index.ts with AppRegistry.registerHeadlessTask; keep the two in step.
private const val KEEP_ALIVE_TASK = "GentleRemoteKeepAlive"

private fun notifications(context: Context) = context.getSystemService(NotificationManager::class.java)

// Only fixed text the app passes in, never session content. `withLaunch` adds the tap-to-open intent; the
// promotion path leaves it out so it has as little as possible to fail on.
private fun buildNotification(context: Context, title: String, text: String, withLaunch: Boolean): Notification {
  notifications(context).createNotificationChannel(
    NotificationChannel(CHANNEL_ID, "Mac connection", NotificationManager.IMPORTANCE_LOW).apply {
      description = "Shown while Gentle Mobile keeps its connection to your Mac"
      setShowBadge(false)
    }
  )
  val builder = Notification.Builder(context, CHANNEL_ID)
    .setContentTitle(title)
    .setContentText(text)
    .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
    .setOngoing(true)
    .setOnlyAlertOnce(true)
    .setCategory(Notification.CATEGORY_SERVICE)
    .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
  if (withLaunch) {
    context.packageManager.getLaunchIntentForPackage(context.packageName)?.let { launch ->
      builder.setContentIntent(
        PendingIntent.getActivity(context, 0, launch, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
      )
    }
  }
  return builder.build()
}

/**
 * One long-lived Headless JS task that does nothing. React Native's JavaTimerManager (0.88.1) runs JS
 * timers from a Choreographer frame callback and drops it while the host activity is paused (the phone
 * locked) unless a headless task is active (`onHostPause` -> `clearFrameCallback`, which checks
 * `HeadlessJsTaskContext.hasActiveTasks()`). Without this, a socket loss while locked would reach the
 * controller's backoff, whose `setTimeout` could not fire until the screen came back. The JS side
 * (src/keep-alive.ts) keeps the task's promise pending. It holds no wake lock (see ConnectionService).
 */
private object KeepAliveTask {
  private var taskId: Int? = null
  private var context: WeakReference<ReactContext>? = null

  fun begin(reactContext: ReactContext?) {
    if (reactContext == null) {
      Log.w(TAG, "no react context for the keep-alive task")
      return
    }
    // HeadlessJsTaskContext.startTask asserts the UI thread.
    UiThreadUtil.runOnUiThread {
      synchronized(this) {
        try {
          val tasks = HeadlessJsTaskContext.getInstance(reactContext)
          val running = taskId
          if (running != null && tasks.isTaskRunning(running)) return@runOnUiThread
          // Timeout 0: no limit. Allowed in the foreground: the app is usually visible when this starts.
          taskId = tasks.startTask(HeadlessJsTaskConfig(KEEP_ALIVE_TASK, Arguments.createMap(), 0L, true))
          context = WeakReference(reactContext)
        } catch (error: RuntimeException) {
          Log.w(TAG, "keep-alive task failed to start")
        }
      }
    }
  }

  fun end() {
    UiThreadUtil.runOnUiThread {
      synchronized(this) {
        val id = taskId ?: return@runOnUiThread
        taskId = null
        try { context?.get()?.let { HeadlessJsTaskContext.getInstance(it).finishTask(id) } } catch (error: RuntimeException) {
          Log.w(TAG, "keep-alive task failed to finish")
        }
      }
    }
  }
}

/**
 * Keeps the app's process in the foreground-service state while the phone holds its relay connection,
 * so Doze and the cached-app freezer do not stop it when the screen locks, and keeps one headless task
 * active so React Native's JS timers keep firing with the activity paused. The connection itself lives
 * in JS; this class does no network work.
 *
 * It takes no wake lock: Doze ignores wake locks, a permanent partial wake lock costs battery all day, and
 * the host's 60 s keepalive frame wakes the CPU on a subscribed connection. If the A22 run shows timers
 * firing late while locked, add a bounded partial wake lock here (and the WAKE_LOCK permission).
 *
 * `startForegroundService` is called once, while the app is visible (Android 12+ refuses it from the
 * background). Afterwards the notification text changes through `update`, which only posts to the same
 * notification id and never starts anything.
 */
class ConnectionService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  // The first thing a started service does, with the smallest notification: Android kills the app if a
  // service started with startForegroundService does not reach startForeground in time. If startForeground
  // itself throws we log, stop and report not running; Android may still report the missed deadline for
  // that start, which this code cannot prevent.
  override fun onCreate() {
    super.onCreate()
    var promoted = false
    try {
      val minimal = buildNotification(this, DEFAULT_TITLE, DEFAULT_TEXT, false)
      if (Build.VERSION.SDK_INT >= 34) {
        startForeground(NOTIFICATION_ID, minimal, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
      } else {
        startForeground(NOTIFICATION_ID, minimal)
      }
      promoted = true
    } catch (error: RuntimeException) {
      Log.w(TAG, "startForeground failed")
    }
    // A stop that arrived while this start was pending could not be sent as stopService (Android crashes the
    // app for a service stopped before it called startForeground), so it was left for here: we have
    // called startForeground, and now stop.
    val stopNow = synchronized(lock) {
      running = promoted
      startPending = false
      stopRequested.also { stopRequested = false }
    }
    if (!promoted || stopNow) {
      stopSelf()
      return
    }
    KeepAliveTask.begin(reactContext?.get())
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val stopNow = synchronized(lock) {
      startPending = false
      stopRequested.also { stopRequested = false }
    }
    if (stopNow) {
      stopSelf()
    } else if (running) {
      // Best effort: the minimal notice stays if the full one cannot be built.
      try {
        notifications(this).notify(
          NOTIFICATION_ID,
          buildNotification(this, intent?.getStringExtra(EXTRA_TITLE) ?: DEFAULT_TITLE, intent?.getStringExtra(EXTRA_TEXT) ?: DEFAULT_TEXT, true),
        )
      } catch (error: RuntimeException) {
        Log.w(TAG, "notification update failed")
      }
    }
    // Not sticky: after a process death there is no JS to reconnect, so a bare restart would only
    // leave a notification that claims a connection.
    return START_NOT_STICKY
  }

  // The user swiped the app away: the JS context goes with it, so the notification must too.
  override fun onTaskRemoved(rootIntent: Intent?) {
    stopSelf()
  }

  override fun onDestroy() {
    synchronized(lock) {
      running = false
      startPending = false
      stopRequested = false
    }
    KeepAliveTask.end()
    super.onDestroy()
  }

  companion object {
    private val lock = Any()

    /** True from the moment the service reached `startForeground` until it is destroyed. */
    @Volatile
    var running: Boolean = false
      private set

    // A start was sent and onCreate has not run yet.
    private var startPending = false
    // stop() arrived while the start was pending; onCreate stops the service after startForeground.
    private var stopRequested = false

    // The React context the keep-alive task is started on (set by the module before a start).
    @Volatile
    private var reactContext: WeakReference<ReactContext>? = null

    fun attach(context: Context?) {
      reactContext = (context as? ReactContext)?.let { WeakReference(it) }
    }

    /** The one `startForegroundService` call. Call it while the app is visible. */
    fun start(context: Context, title: String, text: String) {
      synchronized(lock) {
        startPending = true
        stopRequested = false
      }
      try {
        context.startForegroundService(
          Intent(context, ConnectionService::class.java).putExtra(EXTRA_TITLE, title).putExtra(EXTRA_TEXT, text)
        )
      } catch (error: RuntimeException) {
        synchronized(lock) { startPending = false }
        throw error
      }
    }

    /** Change the text of the running notification on the same id. False when the service is not running. */
    fun update(context: Context, text: String): Boolean {
      if (!running) return false
      notifications(context).notify(NOTIFICATION_ID, buildNotification(context, DEFAULT_TITLE, text, true))
      return true
    }

    /**
     * Stop the service. When a start is still pending nothing is sent to Android (`stopService` before
     * `startForeground` is reported as a crash, AOSP ActiveServices.bringDownServiceLocked: "Bringing down
     * service while still waiting for start foreground"); onCreate stops it right after startForeground.
     */
    fun stop(context: Context) {
      val stopNow = synchronized(lock) {
        when {
          running -> true
          startPending -> { stopRequested = true; false }
          else -> false
        }
      }
      if (stopNow) context.stopService(Intent(context, ConnectionService::class.java))
    }
  }
}
