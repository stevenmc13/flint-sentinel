package com.flintsentinel.app.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.flintsentinel.app.data.NotificationConfigPayload
import com.flintsentinel.app.security.BiometricHelper
import com.flintsentinel.app.ui.SentinelUiState
import com.flintsentinel.app.ui.SessionState
import com.flintsentinel.app.ui.components.SentinelCard
import com.flintsentinel.app.ui.components.StatusPill
import com.flintsentinel.app.ui.components.formatBytes
import com.flintsentinel.app.ui.components.formatShortTimestamp
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.BgDark
import com.flintsentinel.app.ui.theme.PanelDark
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.StatusDangerBg
import com.flintsentinel.app.ui.theme.StatusOk
import com.flintsentinel.app.ui.theme.StatusOkBg
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsSheet(
  state: SentinelUiState,
  onDismiss: () -> Unit,
  onReconnect: (url: String, trustSelfSigned: Boolean) -> Unit,
  onToggleBiometricLock: (Boolean) -> Unit,
  onRequestEnableNativeNotifications: () -> Unit,
  onUpdateNativeNotifications: (enabled: Boolean, minSeverity: String) -> Unit,
  onCheckNativeAlertsNow: () -> Unit,
  onSendLocalTestNotification: () -> Unit,
  onSaveServerNotificationConfig: (NotificationConfigPayload) -> Unit,
  onSendServerTestNotification: () -> Unit,
  onRunDbMaintenance: (syslogDays: Int, dnsDays: Int, alertsDays: Int, purgeNoise: Boolean, vacuum: Boolean, saveOnly: Boolean) -> Unit,
  onSignOut: () -> Unit,
) {
  val context = LocalContext.current
  val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
  var url by remember(state.config.serverUrl) { mutableStateOf(state.config.serverUrl) }
  var trustSelfSigned by remember(state.config.trustSelfSigned) { mutableStateOf(state.config.trustSelfSigned) }
  val connectedSession = state.session as? SessionState.Connected
  val canUseBiometrics = remember(context) { BiometricHelper.canAuthenticate(context) }

  // Server Push Notification Config fields
  val srvNotif = state.notificationConfig
  var srvEnabled by remember(srvNotif) { mutableStateOf(srvNotif?.enabled ?: false) }
  var srvMinSev by remember(srvNotif) { mutableStateOf(srvNotif?.minSeverity?.ifBlank { "high" } ?: "high") }
  var ntfyUrl by remember(srvNotif) { mutableStateOf(srvNotif?.ntfyUrl.orEmpty()) }
  var ntfyToken by remember(srvNotif) { mutableStateOf("") }
  var webhookUrl by remember(srvNotif) { mutableStateOf(srvNotif?.webhookUrl.orEmpty()) }
  var pushoverUser by remember(srvNotif) { mutableStateOf(srvNotif?.pushoverUser.orEmpty()) }
  var pushoverToken by remember(srvNotif) { mutableStateOf("") }

  // DB Retention Maintenance fields
  val storage = state.storageStats
  var syslogDays by remember(storage?.retention) { mutableStateOf((storage?.retention?.syslogDays ?: 14).toString()) }
  var dnsDays by remember(storage?.retention) { mutableStateOf((storage?.retention?.dnsDays ?: 14).toString()) }
  var alertsDays by remember(storage?.retention) { mutableStateOf((storage?.retention?.alertsDays ?: 90).toString()) }

  ModalBottomSheet(
    onDismissRequest = onDismiss,
    sheetState = sheetState,
    containerColor = BgDark,
  ) {
    Column(
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 16.dp)
        .padding(bottom = 32.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text("Settings & Maintenance", style = MaterialTheme.typography.titleLarge, color = TextPrimary)
        IconButton(onClick = onDismiss) {
          Icon(Icons.Rounded.Close, contentDescription = "Close", tint = TextMuted)
        }
      }

      if (state.isBusy) {
        LinearProgressIndicator(
          modifier = Modifier
            .fillMaxWidth()
            .padding(bottom = 8.dp),
          color = AccentCyan,
          trackColor = PanelDark,
        )
      }

      val feedback = state.settingsFeedback
      if (!feedback.isNullOrBlank()) {
        SentinelCard(
          containerColor = if (state.settingsFeedbackIsError) StatusDangerBg else StatusOkBg,
          borderColor = if (state.settingsFeedbackIsError) StatusDanger.copy(alpha = 0.5f) else StatusOk.copy(alpha = 0.5f),
          modifier = Modifier.padding(bottom = 10.dp),
        ) {
          Text(
            text = feedback,
            style = MaterialTheme.typography.bodySmall,
            color = if (state.settingsFeedbackIsError) StatusDanger else StatusOk,
          )
        }
      }

      Column(
        modifier = Modifier
          .fillMaxWidth()
          .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        // 1. App Security: Biometric / Device Lock
        SentinelCard {
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = AccentCyan)
            Text("App Security", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
          }
          Spacer(Modifier.height(6.dp))
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("Biometric / PIN App Lock", style = MaterialTheme.typography.bodyMedium, color = TextPrimary)
              Text(
                if (canUseBiometrics) "Require fingerprint, face unlock, or PIN when opening Flint Sentinel."
                else "Set a screen lock in Android Settings to enable app lock.",
                style = MaterialTheme.typography.bodySmall,
                color = TextMuted,
              )
            }
            Spacer(Modifier.width(8.dp))
            Switch(
              checked = state.config.biometricLockEnabled,
              enabled = canUseBiometrics || state.config.biometricLockEnabled,
              onCheckedChange = onToggleBiometricLock,
              colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
            )
          }
        }

        // 2. Native Android Background Alert Notifications
        SentinelCard {
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Rounded.NotificationsActive, contentDescription = null, tint = AccentCyan)
            Text("Phone Alert Notifications", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
          }
          Spacer(Modifier.height(6.dp))
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("Background Alert Polling", style = MaterialTheme.typography.bodyMedium, color = TextPrimary)
              Text(
                "Polls Flint Sentinel every 15 min via WorkManager and alerts you natively on Android.",
                style = MaterialTheme.typography.bodySmall,
                color = TextMuted,
              )
            }
            Spacer(Modifier.width(8.dp))
            Switch(
              checked = state.config.nativeNotificationsEnabled,
              onCheckedChange = { wantEnable ->
                if (wantEnable) {
                  onRequestEnableNativeNotifications()
                } else {
                  onUpdateNativeNotifications(false, state.config.nativeNotificationMinSeverity)
                }
              },
              colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = StatusOk),
            )
          }
          Spacer(Modifier.height(8.dp))
          Text("Minimum Severity", style = MaterialTheme.typography.labelSmall, color = TextMuted)
          Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            listOf("critical", "high", "medium", "low").forEach { sev ->
              FilterChip(
                selected = state.config.nativeNotificationMinSeverity == sev,
                onClick = { onUpdateNativeNotifications(state.config.nativeNotificationsEnabled, sev) },
                label = { Text(sev.uppercase(), style = MaterialTheme.typography.labelSmall) },
              )
            }
          }
          Spacer(Modifier.height(6.dp))
          Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
              onClick = onCheckNativeAlertsNow,
              modifier = Modifier.weight(1f),
              shape = RoundedCornerShape(10.dp),
            ) { Text("Check Now", color = AccentCyan, style = MaterialTheme.typography.labelSmall) }
            OutlinedButton(
              onClick = onSendLocalTestNotification,
              modifier = Modifier.weight(1f),
              shape = RoundedCornerShape(10.dp),
            ) { Text("Test Phone Alert", color = StatusOk, style = MaterialTheme.typography.labelSmall) }
          }
        }

        // 3. Server Connection
        SentinelCard {
          Text("Flint Sentinel Server", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
          Spacer(Modifier.height(8.dp))
          OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("Server URL") },
            shape = RoundedCornerShape(10.dp),
          )
          Spacer(Modifier.height(10.dp))
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("Trust self-signed HTTPS", style = MaterialTheme.typography.bodyMedium, color = TextPrimary)
              Text("Allow local Flint Sentinel self-signed TLS certs", style = MaterialTheme.typography.bodySmall, color = TextMuted)
            }
            Switch(
              checked = trustSelfSigned,
              onCheckedChange = { trustSelfSigned = it },
              colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
            )
          }
          Spacer(Modifier.height(10.dp))
          Button(
            onClick = { onReconnect(url, trustSelfSigned) },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
          ) {
            Text("Save & Reconnect", fontWeight = FontWeight.Bold)
          }
        }

        // 4. Server Push Notification Channels (ntfy / Discord / Slack / Pushover)
        SentinelCard {
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("Server Push Channels", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
              Text("ntfy, Discord, Slack, Webhook, or Pushover", style = MaterialTheme.typography.bodySmall, color = TextMuted)
            }
            Switch(
              checked = srvEnabled,
              onCheckedChange = { srvEnabled = it },
              colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
            )
          }
          if (srvNotif != null && srvNotif.configuredChannels.isNotEmpty()) {
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
              srvNotif.configuredChannels.forEach { ch ->
                StatusPill(ch.uppercase(), StatusOk, StatusOkBg)
              }
            }
          }
          Spacer(Modifier.height(8.dp))
          Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            listOf("critical", "high", "medium", "low").forEach { sev ->
              FilterChip(
                selected = srvMinSev == sev,
                onClick = { srvMinSev = sev },
                label = { Text(sev.uppercase(), style = MaterialTheme.typography.labelSmall) },
              )
            }
          }
          Spacer(Modifier.height(8.dp))
          OutlinedTextField(
            value = ntfyUrl,
            onValueChange = { ntfyUrl = it },
            label = { Text("ntfy Topic URL") },
            placeholder = { Text("https://ntfy.sh/my-flint-alerts") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          Spacer(Modifier.height(6.dp))
          OutlinedTextField(
            value = ntfyToken,
            onValueChange = { ntfyToken = it },
            label = { Text(if (srvNotif?.hasNtfyToken == true) "ntfy Token (saved — leave blank to keep)" else "ntfy Access Token (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          Spacer(Modifier.height(6.dp))
          OutlinedTextField(
            value = webhookUrl,
            onValueChange = { webhookUrl = it },
            label = { Text("Discord / Slack / JSON Webhook URL") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
          )
          Spacer(Modifier.height(6.dp))
          Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
              value = pushoverUser,
              onValueChange = { pushoverUser = it },
              label = { Text("Pushover User") },
              singleLine = true,
              modifier = Modifier.weight(1f),
            )
            OutlinedTextField(
              value = pushoverToken,
              onValueChange = { pushoverToken = it },
              label = { Text(if (srvNotif?.hasPushoverToken == true) "App Token (saved)" else "App Token") },
              singleLine = true,
              modifier = Modifier.weight(1f),
            )
          }
          Spacer(Modifier.height(10.dp))
          Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
              onClick = {
                onSaveServerNotificationConfig(
                  NotificationConfigPayload(
                    enabled = srvEnabled,
                    minSeverity = srvMinSev,
                    ntfyUrl = ntfyUrl.trim(),
                    ntfyToken = ntfyToken.trim().ifBlank { null },
                    webhookUrl = webhookUrl.trim(),
                    pushoverUser = pushoverUser.trim(),
                    pushoverToken = pushoverToken.trim().ifBlank { null },
                  ),
                )
                ntfyToken = ""
                pushoverToken = ""
              },
              modifier = Modifier.weight(1f),
              shape = RoundedCornerShape(10.dp),
              colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
            ) { Text("Save Channels", fontWeight = FontWeight.Bold) }
            OutlinedButton(
              onClick = onSendServerTestNotification,
              modifier = Modifier.weight(1f),
              shape = RoundedCornerShape(10.dp),
            ) { Text("Test Server Push", color = AccentCyan, style = MaterialTheme.typography.labelSmall) }
          }
        }

        // 5. Server Database Storage & Retention Cleanup
        if (storage != null) {
          SentinelCard {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Icon(Icons.Rounded.CleaningServices, contentDescription = null, tint = AccentCyan)
              Text("Database Storage & Retention", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
            }
            Spacer(Modifier.height(6.dp))
            Text(
              text = "Total: ${formatBytes(storage.totalBytes)} (DB ${formatBytes(storage.dbBytes)} + WAL ${formatBytes(storage.walBytes)})",
              style = MaterialTheme.typography.bodySmall,
              color = TextMuted,
            )
            if (storage.lastCleanup.isNotBlank()) {
              Text(
                text = "Last cleanup: ${formatShortTimestamp(storage.lastCleanup)} • Noisy rows: ${storage.noisySyslogRows}",
                style = MaterialTheme.typography.labelSmall,
                color = TextMuted,
              )
            }
            Spacer(Modifier.height(6.dp))
            Row(
              modifier = Modifier.horizontalScroll(rememberScrollState()),
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              StatusPill("Devices: ${storage.counts["devices"] ?: 0}", AccentCyan, AccentCyanContainer)
              StatusPill("Alerts: ${storage.counts["alerts"] ?: 0}", AccentCyan, AccentCyanContainer)
              StatusPill("DNS: ${storage.counts["dns_events"] ?: 0}", AccentCyan, AccentCyanContainer)
              StatusPill("Syslog: ${storage.counts["syslog_events"] ?: 0}", AccentCyan, AccentCyanContainer)
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              OutlinedTextField(
                value = syslogDays,
                onValueChange = { syslogDays = it.filter(Char::isDigit) },
                label = { Text("Syslog (d)") },
                singleLine = true,
                modifier = Modifier.weight(1f),
              )
              OutlinedTextField(
                value = dnsDays,
                onValueChange = { dnsDays = it.filter(Char::isDigit) },
                label = { Text("DNS (d)") },
                singleLine = true,
                modifier = Modifier.weight(1f),
              )
              OutlinedTextField(
                value = alertsDays,
                onValueChange = { alertsDays = it.filter(Char::isDigit) },
                label = { Text("Alerts (d)") },
                singleLine = true,
                modifier = Modifier.weight(1f),
              )
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              OutlinedButton(
                onClick = {
                  onRunDbMaintenance(
                    syslogDays.toIntOrNull() ?: 14,
                    dnsDays.toIntOrNull() ?: 14,
                    alertsDays.toIntOrNull() ?: 90,
                    false,
                    false,
                    true,
                  )
                },
                enabled = !state.isRunningMaintenance,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
              ) { Text("Save Days", color = AccentCyan, style = MaterialTheme.typography.labelSmall) }
              Button(
                onClick = {
                  onRunDbMaintenance(
                    syslogDays.toIntOrNull() ?: 14,
                    dnsDays.toIntOrNull() ?: 14,
                    alertsDays.toIntOrNull() ?: 90,
                    true,
                    true,
                    false,
                  )
                },
                enabled = !state.isRunningMaintenance,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
              ) {
                if (state.isRunningMaintenance) {
                  CircularProgressIndicator(modifier = Modifier.size(16.dp), color = BgDark, strokeWidth = 2.dp)
                  Spacer(Modifier.width(6.dp))
                  Text("Cleaning...", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelSmall)
                } else {
                  Text("Clean + VACUUM", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelSmall)
                }
              }
            }
          }
        }

        if (connectedSession?.authEnabled == true) {
          OutlinedButton(
            onClick = onSignOut,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
          ) {
            Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, tint = StatusDanger)
            Spacer(Modifier.width(8.dp))
            Text("Sign Out (${connectedSession.username.ifBlank { "admin" }})", color = StatusDanger)
          }
        }
      }
    }
  }
}
