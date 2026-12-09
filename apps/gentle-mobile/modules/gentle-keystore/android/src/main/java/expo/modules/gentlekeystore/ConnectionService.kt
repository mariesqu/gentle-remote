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

private const val TAG = "GentleConnection"
private const val CHANNEL_ID = "gentle-connection"
private const val NOTIFICATION_ID = 4101
private const val EXTRA_TITLE = "title"
private const val EXTRA_TEXT = "text"
private const val DEFAULT_TITLE = "Gentle Mobile"
private const val DEFAULT_TEXT = "Reconnecting to your Mac"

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
 * so Doze and the cached-app freezer do not stop the JS thread when the screen locks. It runs in the
 * app's own process and does no work itself: the connection lives in JS.
 *
 * `startForegroundService` is called once, while the app is visible (Android 12+ refuses it from the
 * background). Afterwards the notification text changes through `update`, which only posts to the same
 * notification id and never starts anything.
 */
class ConnectionService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  // The first thing a started service does, with the smallest notification: Android kills the app if a
  // service started with startForegroundService does not reach startForeground in time (a stop right
  // after a start included). If startForeground itself throws we log, stop and report not running;
  // Android may still report the missed deadline for that start, which this code cannot prevent.
  override fun onCreate() {
    super.onCreate()
    try {
      val minimal = buildNotification(this, DEFAULT_TITLE, DEFAULT_TEXT, false)
      if (Build.VERSION.SDK_INT >= 34) {
        startForeground(NOTIFICATION_ID, minimal, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
      } else {
        startForeground(NOTIFICATION_ID, minimal)
      }
      running = true
    } catch (error: RuntimeException) {
      Log.w(TAG, "startForeground failed")
      running = false
      stopSelf()
    }
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (running) {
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
    running = false
    super.onDestroy()
  }

  companion object {
    /** True from the moment the service reached `startForeground` until it is destroyed. */
    @Volatile
    var running: Boolean = false
      private set

    /** The one `startForegroundService` call. Call it while the app is visible. */
    fun start(context: Context, title: String, text: String) {
      context.startForegroundService(
        Intent(context, ConnectionService::class.java).putExtra(EXTRA_TITLE, title).putExtra(EXTRA_TEXT, text)
      )
    }

    /** Change the text of the running notification on the same id. False when the service is not running. */
    fun update(context: Context, text: String): Boolean {
      if (!running) return false
      notifications(context).notify(NOTIFICATION_ID, buildNotification(context, DEFAULT_TITLE, text, true))
      return true
    }

    fun stop(context: Context) {
      context.stopService(Intent(context, ConnectionService::class.java))
    }
  }
}
