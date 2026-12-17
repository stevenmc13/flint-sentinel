package com.flintsentinel.app.ui

import android.Manifest
import android.content.Intent
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.flintsentinel.app.notifications.AlertNotificationScheduler
import com.flintsentinel.app.security.BiometricHelper
import com.flintsentinel.app.ui.components.BrandBadge
import com.flintsentinel.app.ui.screens.CheckingConnectionScreen
import com.flintsentinel.app.ui.screens.DeviceDetailSheet
import com.flintsentinel.app.ui.screens.DevicesScreen
import com.flintsentinel.app.ui.screens.FirewallScreen
import com.flintsentinel.app.ui.screens.LiveScreen
import com.flintsentinel.app.ui.screens.LoginScreen
import com.flintsentinel.app.ui.screens.OverviewScreen
import com.flintsentinel.app.ui.screens.SecurityScreen
import com.flintsentinel.app.ui.screens.ServerSetupScreen
import com.flintsentinel.app.ui.screens.SettingsSheet
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.BgDark
import com.flintsentinel.app.ui.theme.PanelDark
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FlintSentinelApp(
  activity: FragmentActivity,
  viewModel: SentinelViewModel = viewModel(),
) {
  val state by viewModel.uiState.collectAsStateWithLifecycle()
  val snackbarHostState = remember { SnackbarHostState() }
  val lifecycleOwner = LocalLifecycleOwner.current

  val notifPermissionLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.RequestPermission(),
  ) { granted ->
    if (granted) {
      viewModel.setNativeNotifications(true, state.config.nativeNotificationMinSeverity)
    } else {
      viewModel.reportSettingsError("Notification permission denied. Enable notifications for Flint Sentinel in Android Settings.")
    }
  }

  // Biometric app lock state: starts locked if enabled, re-locks when app moves to background
  var isAppLocked by remember { mutableStateOf(state.config.biometricLockEnabled) }
  var lockError by remember { mutableStateOf<String?>(null) }

  fun triggerBiometricUnlock() {
    lockError = null
    BiometricHelper.authenticate(
      activity = activity,
      onSuccess = {
        isAppLocked = false
        lockError = null
      },
      onError = { err ->
        lockError = err
      },
    )
  }

  DisposableEffect(lifecycleOwner, state.config.biometricLockEnabled) {
    val observer = LifecycleEventObserver { _, event ->
      if (event == Lifecycle.Event.ON_STOP && state.config.biometricLockEnabled) {
        isAppLocked = true
      }
    }
    lifecycleOwner.lifecycle.addObserver(observer)
    onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
  }

  LaunchedEffect(isAppLocked) {
    if (isAppLocked && state.config.biometricLockEnabled && BiometricHelper.canAuthenticate(activity)) {
      triggerBiometricUnlock()
    } else if (isAppLocked && !BiometricHelper.canAuthenticate(activity)) {
      isAppLocked = false
    }
  }

  LaunchedEffect(Unit) {
    viewModel.messages.collect { message ->
      snackbarHostState.showSnackbar(message)
    }
  }

  LaunchedEffect(Unit) {
    viewModel.shareExports.collect { export ->
      val sendIntent = Intent(Intent.ACTION_SEND).apply {
        type = export.mimeType
        putExtra(Intent.EXTRA_SUBJECT, export.title)
        putExtra(Intent.EXTRA_TEXT, export.content)
      }
      activity.startActivity(Intent.createChooser(sendIntent, export.title))
    }
  }

  Box(modifier = Modifier.fillMaxSize()) {
    when (val session = state.session) {
      SessionState.Checking -> {
        CheckingConnectionScreen(serverUrl = state.config.serverUrl)
      }

      is SessionState.Setup -> {
        ServerSetupScreen(
          config = state.config,
          error = session.error,
          isConnecting = state.isConnecting,
          onConnect = { url, trust -> viewModel.connectToServer(url, trust) },
        )
      }

      is SessionState.NeedsLogin -> {
        LoginScreen(
          state = session,
          savedUsername = state.config.savedUsername,
          isConnecting = state.isConnecting,
          onSignIn = { u, p -> viewModel.signIn(u, p) },
          onChangeServer = { viewModel.switchServer() },
        )
      }

      is SessionState.Connected -> {
        val openAlertCount = state.overview?.stats?.unackedAlerts ?: 0
        Scaffold(
          containerColor = BgDark,
          snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
          topBar = {
            Column {
              TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                  containerColor = PanelDark,
                  titleContentColor = TextPrimary,
                ),
                title = {
                  Row(verticalAlignment = Alignment.CenterVertically) {
                    BrandBadge()
                    Spacer(Modifier.width(10.dp))
                    Column {
                      Text("Flint Sentinel", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                      Text(
                        text = state.activeTab.label,
                        style = MaterialTheme.typography.bodySmall,
                        color = TextMuted,
                      )
                    }
                  }
                },
                actions = {
                  IconButton(onClick = { viewModel.pollRouterNow() }, enabled = !state.isBusy) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Poll Router Now", tint = AccentCyan)
                  }
                  IconButton(onClick = { viewModel.openSettings() }) {
                    Icon(Icons.Rounded.Settings, contentDescription = "Settings", tint = TextMuted)
                  }
                },
              )
              if (state.isBusy) {
                LinearProgressIndicator(
                  modifier = Modifier.fillMaxWidth(),
                  color = AccentCyan,
                  trackColor = PanelDark,
                )
              }
            }
          },
          bottomBar = {
            NavigationBar(containerColor = PanelDark) {
              MainTab.entries.forEach { tab ->
                val icon = when (tab) {
                  MainTab.Overview -> Icons.Rounded.Shield
                  MainTab.Devices -> Icons.Rounded.Devices
                  MainTab.Firewall -> Icons.Rounded.Security
                  MainTab.Security -> Icons.Rounded.Dns
                  MainTab.Live -> Icons.Rounded.Terminal
                }
                NavigationBarItem(
                  selected = state.activeTab == tab,
                  onClick = { viewModel.selectTab(tab) },
                  icon = {
                    if (tab == MainTab.Overview && openAlertCount > 0) {
                      BadgedBox(
                        badge = {
                          Badge(containerColor = StatusDanger, contentColor = TextPrimary) {
                            Text(if (openAlertCount > 99) "99+" else openAlertCount.toString())
                          }
                        },
                      ) {
                        Icon(icon, contentDescription = tab.label)
                      }
                    } else {
                      Icon(icon, contentDescription = tab.label)
                    }
                  },
                  label = { Text(tab.label, style = MaterialTheme.typography.labelSmall, maxLines = 1) },
                  colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = AccentCyan,
                    selectedTextColor = AccentCyan,
                    indicatorColor = AccentCyanContainer,
                    unselectedIconColor = TextMuted,
                    unselectedTextColor = TextMuted,
                  ),
                )
              }
            }
          },
        ) { innerPadding ->
          Box(
            modifier = Modifier
              .fillMaxSize()
              .padding(innerPadding),
          ) {
            when (state.activeTab) {
              MainTab.Overview -> OverviewScreen(
                state = state,
                onRefresh = { viewModel.loadOverviewAndAlerts() },
                onTrendHoursChange = { viewModel.setTrendHours(it) },
                onFilterChange = { sev, cat, unacked, q -> viewModel.setAlertFilter(sev, cat, unacked, q) },
                onAckAlert = { viewModel.acknowledgeAlert(it) },
                onAckLow = { viewModel.acknowledgeAlertsBulk(severity = "low") },
                onAckMatching = {
                  viewModel.acknowledgeAlertsBulk(
                    severity = state.alertSeverityFilter,
                    category = state.alertCategoryFilter,
                    search = state.alertSearch,
                  )
                },
                onExportAlerts = { viewModel.exportAlerts(it) },
                onOpenDevice = { viewModel.openDeviceDetail(it) },
              )

              MainTab.Devices -> DevicesScreen(
                state = state,
                onRefresh = { viewModel.loadDevices() },
                onFilterChange = { viewModel.setDeviceFilter(it) },
                onSearchChange = { viewModel.setDeviceSearch(it) },
                onPruneStale = { viewModel.pruneStaleDevices() },
                onOpenDevice = { viewModel.openDeviceDetail(it) },
                onToggleQuarantine = { mac, q -> viewModel.toggleQuarantine(mac, q) },
              )

              MainTab.Firewall -> FirewallScreen(
                state = state,
                onRefresh = { viewModel.loadFirewallData() },
                onSetGlobalVpnMode = { viewModel.setGlobalVpnMode(it) },
                onSetDeviceVpnPolicy = { mac, p -> viewModel.updateDeviceFirewallPolicy(mac, vpnPolicy = p) },
                onDropDeviceVpn = { viewModel.dropDeviceVpn(it) },
                onSyncPolicies = { viewModel.syncFirewallPoliciesNow() },
                onCreateCustomRule = { viewModel.createCustomRule(it) },
                onUpdateCustomRule = { id, p -> viewModel.updateCustomRule(id, p) },
                onMoveCustomRule = { idx, delta -> viewModel.moveCustomRule(idx, delta) },
                onToggleRule = { id, en -> viewModel.toggleFirewallRule(id, en) },
                onDeleteRule = { viewModel.deleteFirewallRule(it) },
                onApplyTemplate = { viewModel.applyRuleTemplate(it) },
                onCreateCurfew = { n, s, e, d, m -> viewModel.createCurfew(n, s, e, d, m) },
                onBlockIp = { viewModel.blockIp(it) },
                onUnblockIp = { viewModel.unblockIp(it) },
                onLoadRuleset = { viewModel.loadFirewallRuleset(it) },
                onCopiedToast = { msg -> viewModel.checkClipboardNotice(msg) },
              )

              MainTab.Security -> SecurityScreen(
                state = state,
                onRefresh = { viewModel.loadSecurityData() },
                onDnsFilterChange = { q, blk -> viewModel.setDnsFilter(q, blk) },
                onBlockDomain = { viewModel.blockDomainGlobal(it) },
                onUnblockDomain = { viewModel.unblockDomainGlobal(it) },
                onToggleAntiBypass = { id, en -> viewModel.toggleAntiBypassRule(id, en) },
                onRefreshThreatFeeds = { viewModel.refreshThreatFeeds() },
                onToggleThreatFeed = { id, en, ips -> viewModel.updateThreatFeed(id, en, ips) },
                onSyncThreatIps = { viewModel.syncThreatIntelToRouter() },
                onClearThreatIps = { viewModel.clearThreatIntelOnRouter() },
                onLookupThreat = { viewModel.lookupThreat(it) },
                onLoadAttackMap = { sc, win -> viewModel.loadAttackMap(sc, win) },
                onUpdateAttackMapHome = { auto, lat, lon, lbl -> viewModel.updateAttackMapHome(auto, lat, lon, lbl) },
                onBlockAttackerIp = { viewModel.blockIp(it) },
              )

              MainTab.Live -> LiveScreen(
                state = state,
                onRefresh = { viewModel.loadLiveData() },
                onConnectionsSearch = { viewModel.setConnectionsSearch(it) },
                onSyslogFilterChange = { q, t -> viewModel.setSyslogFilter(q, t) },
                onBlockRemoteIp = { viewModel.blockIp(it) },
              )
            }
          }
        }

        if (state.selectedDeviceMac != null) {
          DeviceDetailSheet(
            state = state,
            onDismiss = { viewModel.closeDeviceDetail() },
            onUpdateDevice = { mac, name, grp, known, notes ->
              viewModel.updateDeviceMetadata(mac, name, grp, known, notes)
            },
            onToggleQuarantine = { mac, q -> viewModel.toggleQuarantine(mac, q) },
            onUpdateFirewallPolicy = { mac, vpn, admin -> viewModel.updateDeviceFirewallPolicy(mac, vpn, admin) },
            onDropVpn = { viewModel.dropDeviceVpn(it) },
            onUpdateFiltering = { mac, payload -> viewModel.updateDeviceFiltering(mac, payload) },
            onTogglePreset = { mac, pid, en -> viewModel.toggleDevicePreset(mac, pid, en) },
            onBlockDomain = { mac, dom -> viewModel.blockDomainForDevice(mac, dom) },
            onUnblockDomain = { mac, dom -> viewModel.unblockDomainForDevice(mac, dom) },
            onExportTimeline = { mac, fmt -> viewModel.exportDeviceTimeline(mac, fmt) },
          )
        }

        if (state.showSettingsSheet) {
          SettingsSheet(
            state = state,
            onDismiss = { viewModel.closeSettings() },
            onReconnect = { url, trust -> viewModel.connectToServer(url, trust) },
            onToggleBiometricLock = { enable ->
              if (enable && BiometricHelper.canAuthenticate(activity)) {
                BiometricHelper.authenticate(
                  activity = activity,
                  title = "Enable Biometric Lock",
                  subtitle = "Confirm identity to protect Flint Sentinel",
                  onSuccess = { viewModel.setBiometricLockEnabled(true) },
                  onError = { /* cancelled */ },
                )
              } else {
                viewModel.setBiometricLockEnabled(false)
              }
            },
            onRequestEnableNativeNotifications = {
              if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                !AlertNotificationScheduler.hasNotificationPermission(activity)
              ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
              } else {
                viewModel.setNativeNotifications(true, state.config.nativeNotificationMinSeverity)
              }
            },
            onUpdateNativeNotifications = { en, sev -> viewModel.setNativeNotifications(en, sev) },
            onCheckNativeAlertsNow = { viewModel.checkNativeAlertsNow() },
            onSendLocalTestNotification = { viewModel.sendLocalTestNotification() },
            onSaveServerNotificationConfig = { viewModel.updateServerNotificationConfig(it) },
            onSendServerTestNotification = { viewModel.sendTestNotification() },
            onRunDbMaintenance = { s, d, a, p, v, saveOnly ->
              viewModel.runDbMaintenance(s, d, a, p, v, saveOnly)
            },
            onSignOut = { viewModel.signOut() },
          )
        }
      }
    }

    // Biometric Lock Overlay
    if (isAppLocked) {
      Column(
        modifier = Modifier
          .fillMaxSize()
          .background(BgDark)
          .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
      ) {
        BrandBadge(Modifier.size(64.dp))
        Spacer(Modifier.height(16.dp))
        Text("Flint Sentinel Locked", style = MaterialTheme.typography.headlineSmall, color = TextPrimary)
        Spacer(Modifier.height(6.dp))
        Text(
          lockError ?: "Authenticate with biometrics or your device PIN to continue.",
          style = MaterialTheme.typography.bodySmall,
          color = if (lockError != null) StatusDanger else TextMuted,
        )
        Spacer(Modifier.height(20.dp))
        Button(
          onClick = { triggerBiometricUnlock() },
          shape = RoundedCornerShape(12.dp),
          colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
        ) {
          Icon(Icons.Rounded.Fingerprint, contentDescription = null)
          Spacer(Modifier.width(8.dp))
          Text("Unlock", fontWeight = FontWeight.Bold)
        }
      }
    }
  }
}
