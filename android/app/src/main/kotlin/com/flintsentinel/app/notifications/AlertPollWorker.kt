package com.flintsentinel.app.notifications

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.flintsentinel.app.MainActivity
import com.flintsentinel.app.R
import com.flintsentinel.app.data.AlertItem
import com.flintsentinel.app.data.SentinelApiClient
import com.flintsentinel.app.data.SettingsStore
import java.util.concurrent.TimeUnit

class AlertPollWorker(
  appContext: Context,
  params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

  override suspend fun doWork(): Result {
    val store = SettingsStore(applicationContext)
    val cfg = store.loadConfig()
    if (!cfg.nativeNotificationsEnabled || cfg.serverUrl.isBlank()) {
      return Result.success()
    }

    AlertNotificationScheduler.ensureChannel(applicationContext)
    val api = SentinelApiClient(store)

    return try {
      val res = api.getAlerts(limit = 30, unackedOnly = true)
      val alerts = res.alerts
      if (alerts.isEmpty()) return Result.success()

      val maxId = alerts.maxOf { it.id }
      val lastSeen = store.getLastNotifiedAlertId()

      // On very first run, baseline the watermark without flooding historical alerts
      if (lastSeen == 0) {
        store.setLastNotifiedAlertId(maxId)
        return Result.success()
      }

      val minRank = SettingsStore.severityRank(cfg.nativeNotificationMinSeverity)
      val fresh = alerts
        .filter { it.id > lastSeen && SettingsStore.severityRank(it.severity) >= minRank }
        .sortedBy { it.id }

      if (maxId > lastSeen) {
        store.setLastNotifiedAlertId(maxId)
      }

      if (fresh.isNotEmpty() && AlertNotificationScheduler.hasNotificationPermission(applicationContext)) {
        if (fresh.size <= 3) {
          fresh.forEach { alert ->
            AlertNotificationScheduler.postAlertNotification(applicationContext, alert)
          }
        } else {
          val latest = fresh.last()
          AlertNotificationScheduler.postSummaryNotification(applicationContext, fresh.size, latest)
        }
      }
      Result.success()
    } catch (_: Throwable) {
      Result.retry()
    }
  }
}

object AlertNotificationScheduler {
  const val CHANNEL_ID = "flint_sentinel_alerts"
  private const val WORK_NAME = "flint_sentinel_alert_poll"

  fun ensureChannel(context: Context) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
      val channel = NotificationChannel(
        CHANNEL_ID,
        "Flint Sentinel Alerts",
        NotificationManager.IMPORTANCE_HIGH,
      ).apply {
        description = "Real-time home network IDS & firewall alerts from your Flint 3"
      }
      mgr.createNotificationChannel(channel)
    }
  }

  fun hasNotificationPermission(context: Context): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED
    } else {
      true
    }
  }

  fun syncWorkSchedule(context: Context, enabled: Boolean) {
    val wm = WorkManager.getInstance(context.applicationContext)
    if (!enabled) {
      wm.cancelUniqueWork(WORK_NAME)
      return
    }
    ensureChannel(context)
    val constraints = Constraints.Builder()
      .setRequiredNetworkType(NetworkType.CONNECTED)
      .build()
    val periodic = PeriodicWorkRequestBuilder<AlertPollWorker>(15, TimeUnit.MINUTES)
      .setConstraints(constraints)
      .build()
    wm.enqueueUniquePeriodicWork(
      WORK_NAME,
      ExistingPeriodicWorkPolicy.UPDATE,
      periodic,
    )
  }

  fun triggerImmediateCheck(context: Context) {
    val req = OneTimeWorkRequestBuilder<AlertPollWorker>().build()
    WorkManager.getInstance(context.applicationContext).enqueue(req)
  }

  private fun launchIntent(context: Context): PendingIntent {
    val intent = Intent(context, MainActivity::class.java).apply {
      flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
    }
    return PendingIntent.getActivity(
      context,
      0,
      intent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )
  }

  fun postAlertNotification(context: Context, alert: AlertItem) {
    if (!hasNotificationPermission(context)) return
    ensureChannel(context)
    val sev = alert.severity.uppercase()
    val source = listOfNotNull(
      alert.deviceName.ifBlank { null },
      alert.srcIp.ifBlank { null },
    ).joinToString(" • ")
    val body = listOfNotNull(
      source.ifBlank { null },
      alert.details.ifBlank { null },
    ).joinToString(" — ")

    val notif = NotificationCompat.Builder(context, CHANNEL_ID)
      .setSmallIcon(R.drawable.ic_launcher_foreground)
      .setContentTitle("[$sev] ${alert.title}")
      .setContentText(body.ifBlank { "Tap to inspect in Flint Sentinel" })
      .setStyle(NotificationCompat.BigTextStyle().bigText(body.ifBlank { alert.title }))
      .setPriority(NotificationCompat.PRIORITY_HIGH)
      .setAutoCancel(true)
      .setContentIntent(launchIntent(context))
      .build()

    NotificationManagerCompat.from(context).notify(10000 + alert.id, notif)
  }

  fun postSummaryNotification(context: Context, count: Int, latest: AlertItem) {
    if (!hasNotificationPermission(context)) return
    ensureChannel(context)
    val notif = NotificationCompat.Builder(context, CHANNEL_ID)
      .setSmallIcon(R.drawable.ic_launcher_foreground)
      .setContentTitle("$count new Flint Sentinel alerts")
      .setContentText("Latest [${latest.severity.uppercase()}]: ${latest.title}")
      .setPriority(NotificationCompat.PRIORITY_HIGH)
      .setAutoCancel(true)
      .setContentIntent(launchIntent(context))
      .build()

    NotificationManagerCompat.from(context).notify(9999, notif)
  }

  fun postLocalTestNotification(context: Context) {
    if (!hasNotificationPermission(context)) return
    ensureChannel(context)
    val notif = NotificationCompat.Builder(context, CHANNEL_ID)
      .setSmallIcon(R.drawable.ic_launcher_foreground)
      .setContentTitle("Flint Sentinel Native Alerts Active")
      .setContentText("Background alert polling is configured on this phone.")
      .setPriority(NotificationCompat.PRIORITY_HIGH)
      .setAutoCancel(true)
      .setContentIntent(launchIntent(context))
      .build()

    NotificationManagerCompat.from(context).notify(9998, notif)
  }
}
