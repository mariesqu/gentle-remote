package expo.modules.gentlekeystore

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.util.Log

private const val TAG = "GentleConnection"
private const val CHANNEL_ID = "gentle-connection"
private const val NOTIFICATION_ID = 4101
private const val EXTRA_TITLE = "title"
private const val EXTRA_TEXT = "text"
private const val DEFAULT_TITLE = "Gentle Mobile"
private const val DEFAULT_TEXT = "Reconnecting to your Mac"
// The tick that fires the JS timers (src/native-timers.ts) while the screen is off.
private const val TICK_MS = 1_000L
// Debug builds log one "tick" line this often, so a locked run can see the ticks in logcat.
private const val TICK_LOG_EVERY = 60L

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
 * Keeps the app's process in the foreground-service state while the phone holds its relay connection,
 * so Doze and the cached-app freezer do not stop it when the screen locks, and ticks about once a second
 * from its own HandlerThread. React Native fires JS timers from a Choreographer frame callback, and the
 * display sends no frames while the phone is locked (a headless task does not change that: the A22 run saw
 * 13 silent minutes with one running), so the module forwards each tick to JS as `onConnectionTick` and
 * src/native-timers.ts fires the timers that are due. The connection itself lives in JS; this class does
 * no network work.
 *
 * The ticks use `Handler.postDelayed`, which counts uptime: while the CPU sleeps (deep Doze) they are
 * late, and they catch up when something wakes it. The host's 60 s keepalive frame is such a wake.
 * `AlarmManager` is the next step if the A22 run shows ticks stalling that long.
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
    startTicks()
  }

  private var tickThread: HandlerThread? = null
  @Volatile private var tickHandler: Handler? = null
  private var ticks = 0L
  private val debuggable get() = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

  private val tick = object : Runnable {
    override fun run() {
      try { tickSink?.invoke() } catch (error: RuntimeException) { Log.w(TAG, "tick failed") }
      if (debuggable && ++ticks % TICK_LOG_EVERY == 0L) Log.i(TAG, "connection service: tick")
      tickHandler?.postDelayed(this, TICK_MS)
    }
  }

  private fun startTicks() {
    if (tickThread != null) return
    val thread = HandlerThread("gentle-connection-tick").also { it.start() }
    tickThread = thread
    ticks = 0L
    tickHandler = Handler(thread.looper).also { it.postDelayed(tick, TICK_MS) }
    Log.i(TAG, "connection service: tick started")
  }

  private fun stopTicks() {
    val thread = tickThread ?: return
    tickHandler?.removeCallbacks(tick)
    tickHandler = null
    tickThread = null
    thread.quitSafely()
    Log.i(TAG, "connection service: tick stopped")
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
    stopTicks()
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

    // Where each tick goes: the module sends `onConnectionTick` to JS (set by the module before a start).
    @Volatile
    private var tickSink: (() -> Unit)? = null
    // The module instance that owns the sink: a module recreated after a JS reload takes over, and the old
    // instance's late `detach` must not remove the new one's sink.
    private var tickOwner: Any? = null

    fun attach(owner: Any, sink: () -> Unit) {
      synchronized(lock) { tickOwner = owner; tickSink = sink }
    }

    fun detach(owner: Any) {
      synchronized(lock) {
        if (tickOwner === owner) { tickOwner = null; tickSink = null }
      }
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
