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

private const val CHANNEL_ID = "gentle-connection"
private const val NOTIFICATION_ID = 4101
private const val EXTRA_TITLE = "title"
private const val EXTRA_TEXT = "text"
private const val DEFAULT_TITLE = "Gentle Mobile"
private const val DEFAULT_TEXT = "Connected to your Mac"

/**
 * Keeps the app's process in the foreground-service state while the phone holds its relay connection,
 * so Doze and the cached-app freezer do not stop the JS thread when the screen locks. It runs in the
 * app's own process and does no work itself: the connection lives in JS. The notification carries
 * only the fixed text the app passes in, never session content.
 */
class ConnectionService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  // Promote at creation, so a stop that follows a start at once never leaves a started service that
  // did not call startForeground (Android kills the app for that).
  override fun onCreate() {
    super.onCreate()
    promote(DEFAULT_TITLE, DEFAULT_TEXT)
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    promote(intent?.getStringExtra(EXTRA_TITLE) ?: DEFAULT_TITLE, intent?.getStringExtra(EXTRA_TEXT) ?: DEFAULT_TEXT)
    // Not sticky: after a process death there is no JS to reconnect, so a bare restart would only
    // leave a notification that claims a connection.
    return START_NOT_STICKY
  }

  // The user swiped the app away: the JS context goes with it, so the notification must too.
  override fun onTaskRemoved(rootIntent: Intent?) {
    stopSelf()
  }

  private fun promote(title: String, text: String) {
    try {
      val notification = notification(title, text)
      if (Build.VERSION.SDK_INT >= 34) {
        startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
      } else {
        startForeground(NOTIFICATION_ID, notification)
      }
    } catch (error: RuntimeException) {
      stopSelf()
    }
  }

  private fun notification(title: String, text: String): Notification {
    val manager = getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(
      NotificationChannel(CHANNEL_ID, "Mac connection", NotificationManager.IMPORTANCE_LOW).apply {
        description = "Shown while Gentle Mobile keeps its connection to your Mac"
        setShowBadge(false)
      }
    )
    val builder = Notification.Builder(this, CHANNEL_ID)
      .setContentTitle(title)
      .setContentText(text)
      .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
      .setCategory(Notification.CATEGORY_SERVICE)
      .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
    packageManager.getLaunchIntentForPackage(packageName)?.let { launch ->
      builder.setContentIntent(
        PendingIntent.getActivity(this, 0, launch, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
      )
    }
    return builder.build()
  }

  companion object {
    /** Start the service, or update the notification text when it already runs. Call it while the app is visible. */
    fun start(context: Context, title: String, text: String) {
      context.startForegroundService(
        Intent(context, ConnectionService::class.java).putExtra(EXTRA_TITLE, title).putExtra(EXTRA_TEXT, text)
      )
    }

    fun stop(context: Context) {
      context.stopService(Intent(context, ConnectionService::class.java))
    }
  }
}
