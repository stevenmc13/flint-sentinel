package com.flintsentinel.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.flintsentinel.app.data.ActivityTrendsResponse
import com.flintsentinel.app.data.AdGuardServiceItem
import com.flintsentinel.app.data.AlertCategoryCount
import com.flintsentinel.app.data.AlertItem
import com.flintsentinel.app.data.AntiBypassPayload
import com.flintsentinel.app.data.AntiBypassResponse
import com.flintsentinel.app.data.AttackMapResponse
import com.flintsentinel.app.data.BlockedIpItem
import com.flintsentinel.app.data.ConnectionConfig
import com.flintsentinel.app.data.CustomFirewallRulePayload
import com.flintsentinel.app.data.DeviceFilteringPayload
import com.flintsentinel.app.data.DeviceFilteringResponse
import com.flintsentinel.app.data.DeviceFirewallPolicyPayload
import com.flintsentinel.app.data.DeviceItem
import com.flintsentinel.app.data.DeviceTimelineResponse
import com.flintsentinel.app.data.DeviceUpdatePayload
import com.flintsentinel.app.data.DnsEvent
import com.flintsentinel.app.data.FirewallPoliciesResponse
import com.flintsentinel.app.data.FirewallRuleTemplate
import com.flintsentinel.app.data.FirewallRulesResponse
import com.flintsentinel.app.data.FirewallRulesetResponse
import com.flintsentinel.app.data.HomeLocationPayload
import com.flintsentinel.app.data.LiveConnection
import com.flintsentinel.app.data.MaintenanceCleanupPayload
import com.flintsentinel.app.data.NotificationConfigPayload
import com.flintsentinel.app.data.NotificationConfigResponse
import com.flintsentinel.app.data.OverviewResponse
import com.flintsentinel.app.data.ScheduledCurfewPayload
import com.flintsentinel.app.data.SentinelApiClient
import com.flintsentinel.app.data.SentinelApiException
import com.flintsentinel.app.data.SettingsStore
import com.flintsentinel.app.data.StorageStatsResponse
import com.flintsentinel.app.data.SyslogEvent
import com.flintsentinel.app.data.ThreatFeedUpdatePayload
import com.flintsentinel.app.data.ThreatIntelResponse
import com.flintsentinel.app.data.ThreatLookupResponse
import com.flintsentinel.app.notifications.AlertNotificationScheduler
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class MainTab(val label: String) {
  Overview("Overview"),
  Devices("Devices"),
  Firewall("Firewall"),
  Security("DNS & IPS"),
  Live("Live"),
}

data class ShareExportPayload(
  val title: String,
  val content: String,
  val mimeType: String,
)

sealed interface SessionState {
  data object Checking : SessionState
  data class Setup(val error: String? = null) : SessionState
  data class NeedsLogin(
    val serverUrl: String,
    val routerHost: String = "",
    val error: String? = null,
  ) : SessionState
  data class Connected(
    val serverUrl: String,
    val authEnabled: Boolean,
    val username: String,
  ) : SessionState
}

data class SentinelUiState(
  val config: ConnectionConfig = ConnectionConfig(),
  val session: SessionState = SessionState.Checking,
  val activeTab: MainTab = MainTab.Overview,
  val isBusy: Boolean = false,
  val isRefreshing: Boolean = false,
  val isConnecting: Boolean = false,
  val showSettingsSheet: Boolean = false,
  // Overview & Alerts
  val overview: OverviewResponse? = null,
  val activityTrends: ActivityTrendsResponse? = null,
  val trendHours: Int = 24,
  val alerts: List<AlertItem> = emptyList(),
  val alertCategories: List<AlertCategoryCount> = emptyList(),
  val alertSeverityFilter: String = "",
  val alertCategoryFilter: String = "",
  val alertUnackedOnly: Boolean = true,
  val alertSearch: String = "",
  // Devices & Inspector
  val devices: List<DeviceItem> = emptyList(),
  val deviceFilter: String = "all",
  val deviceSearch: String = "",
  val selectedDeviceMac: String? = null,
  val selectedDeviceTimeline: DeviceTimelineResponse? = null,
  val selectedDeviceFiltering: DeviceFilteringResponse? = null,
  val adguardServices: List<AdGuardServiceItem> = emptyList(),
  val isLoadingDeviceDetail: Boolean = false,
  // Firewall, VPN & Ruleset
  val firewallPolicies: FirewallPoliciesResponse? = null,
  val firewallRules: FirewallRulesResponse? = null,
  val blockedIps: List<BlockedIpItem> = emptyList(),
  val firewallRuleset: FirewallRulesetResponse? = null,
  val rulesetSource: String = "nft_compact",
  val isLoadingRuleset: Boolean = false,
  // DNS, Threat Intel & Attack Map
  val dnsEvents: List<DnsEvent> = emptyList(),
  val dnsSearch: String = "",
  val dnsBlockedOnly: Boolean = false,
  val dnsUserRules: List<String> = emptyList(),
  val antiBypass: AntiBypassResponse? = null,
  val threatIntel: ThreatIntelResponse? = null,
  val threatLookup: ThreatLookupResponse? = null,
  val attackMap: AttackMapResponse? = null,
  val attackMapScope: String = "ips",
  val attackMapWindow: String = "24h",
  val isLoadingAttackMap: Boolean = false,
  // Live Connections & Syslog
  val connections: List<LiveConnection> = emptyList(),
  val connectionsTotal: Int = 0,
  val connectionsSearch: String = "",
  val syslogEvents: List<SyslogEvent> = emptyList(),
  val syslogSearch: String = "",
  val syslogEventType: String = "",
  // Settings, Notifications & Maintenance
  val storageStats: StorageStatsResponse? = null,
  val notificationConfig: NotificationConfigResponse? = null,
  val settingsFeedback: String? = null,
  val settingsFeedbackIsError: Boolean = false,
  val isRunningMaintenance: Boolean = false,
)

class SentinelViewModel(application: Application) : AndroidViewModel(application) {
  private val settingsStore = SettingsStore(application)
  private val api = SentinelApiClient(settingsStore)

  private val _uiState = MutableStateFlow(SentinelUiState(config = settingsStore.loadConfig()))
  val uiState: StateFlow<SentinelUiState> = _uiState.asStateFlow()

  private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 8)
  val messages: SharedFlow<String> = _messages.asSharedFlow()

  private val _shareExports = MutableSharedFlow<ShareExportPayload>(extraBufferCapacity = 4)
  val shareExports: SharedFlow<ShareExportPayload> = _shareExports.asSharedFlow()

  init {
    val cfg = settingsStore.loadConfig()
    AlertNotificationScheduler.syncWorkSchedule(application, cfg.nativeNotificationsEnabled)
    bootstrapSession()
  }

  private fun notify(msg: String) {
    _messages.tryEmit(msg)
  }

  fun checkClipboardNotice(msg: String) {
    notify(msg)
  }

  private fun handleApiError(err: Throwable, fallback: String) {
    if (err is SentinelApiException && err.isUnauthorized) {
      val cfg = settingsStore.loadConfig()
      _uiState.update {
        it.copy(
          isBusy = false,
          isRefreshing = false,
          isConnecting = false,
          session = SessionState.NeedsLogin(
            serverUrl = cfg.serverUrl,
            error = "Session expired. Please sign in again.",
          ),
        )
      }
      return
    }
    notify(err.message?.ifBlank { fallback } ?: fallback)
  }

  fun bootstrapSession() {
    val cfg = settingsStore.loadConfig()
    _uiState.update { it.copy(config = cfg) }
    if (cfg.serverUrl.isBlank()) {
      _uiState.update { it.copy(session = SessionState.Setup()) }
      return
    }
    connectToServer(cfg.serverUrl, cfg.trustSelfSigned, silent = true)
  }

  fun connectToServer(rawUrl: String, trustSelfSigned: Boolean, silent: Boolean = false) {
    val normalized = SettingsStore.normalizeServerUrl(rawUrl)
    if (normalized.isBlank()) {
      _uiState.update { it.copy(session = SessionState.Setup("Enter your Flint Sentinel server URL (e.g. http://192.168.8.100:8080)")) }
      return
    }

    viewModelScope.launch {
      _uiState.update {
        it.copy(
          isConnecting = true,
          session = if (silent) SessionState.Checking else it.session,
        )
      }
      try {
        val health = api.checkHealth(normalized, trustSelfSigned)
        val auth = api.getAuthStatus(normalized, trustSelfSigned)
        settingsStore.saveConfig(normalized, trustSelfSigned)
        val updatedCfg = settingsStore.loadConfig()

        if (auth.authEnabled && !auth.authenticated) {
          _uiState.update {
            it.copy(
              config = updatedCfg,
              isConnecting = false,
              showSettingsSheet = false,
              session = SessionState.NeedsLogin(
                serverUrl = normalized,
                routerHost = health.routerHost,
              ),
            )
          }
        } else {
          _uiState.update {
            it.copy(
              config = updatedCfg,
              isConnecting = false,
              showSettingsSheet = false,
              session = SessionState.Connected(
                serverUrl = normalized,
                authEnabled = auth.authEnabled,
                username = auth.username,
              ),
            )
          }
          refreshActiveTab()
        }
      } catch (e: Throwable) {
        val hint = buildConnectionErrorMessage(e, normalized, trustSelfSigned)
        _uiState.update {
          it.copy(
            isConnecting = false,
            session = SessionState.Setup(hint),
          )
        }
      }
    }
  }

  private fun buildConnectionErrorMessage(err: Throwable, url: String, trustSelfSigned: Boolean): String {
    val msg = err.message.orEmpty()
    return when {
      msg.contains("CLEARTEXT", ignoreCase = true) ->
        "Cleartext HTTP blocked by Android policy."
      msg.contains("CertPathValidatorException", ignoreCase = true) ||
        msg.contains("Handshake", ignoreCase = true) ||
        msg.contains("SSL", ignoreCase = true) ->
        if (!trustSelfSigned) {
          "TLS verification failed for $url. Enable 'Trust self-signed HTTPS' if using Flint Sentinel's local cert."
        } else {
          "TLS connection failed ($msg). Check whether your server uses http:// or https://."
        }
      msg.contains("Failed to connect", ignoreCase = true) ||
        msg.contains("Unable to resolve", ignoreCase = true) ||
        msg.contains("timeout", ignoreCase = true) ->
        "Could not reach $url. Verify APP_HOST=0.0.0.0 on your Flint Sentinel host and that your phone is on the same LAN or VPN."
      else -> msg.ifBlank { "Unable to connect to $url" }
    }
  }

  fun signIn(username: String, password: String) {
    val cfg = settingsStore.loadConfig()
    viewModelScope.launch {
      _uiState.update { it.copy(isConnecting = true) }
      try {
        val res = api.login(username.trim(), password, cfg.serverUrl, cfg.trustSelfSigned)
        settingsStore.saveConfig(cfg.serverUrl, cfg.trustSelfSigned, username.trim())
        _uiState.update {
          it.copy(
            config = settingsStore.loadConfig(),
            isConnecting = false,
            session = SessionState.Connected(
              serverUrl = cfg.serverUrl,
              authEnabled = res.authEnabled,
              username = res.username.ifBlank { username.trim() },
            ),
          )
        }
        refreshActiveTab()
      } catch (e: Throwable) {
        _uiState.update {
          it.copy(
            isConnecting = false,
            session = SessionState.NeedsLogin(
              serverUrl = cfg.serverUrl,
              error = e.message?.ifBlank { "Invalid credentials" } ?: "Invalid credentials",
            ),
          )
        }
      }
    }
  }

  fun switchServer() {
    _uiState.update {
      it.copy(
        showSettingsSheet = false,
        session = SessionState.Setup(),
      )
    }
  }

  fun signOut() {
    viewModelScope.launch {
      api.logout()
      val cfg = settingsStore.loadConfig()
      _uiState.update {
        it.copy(
          showSettingsSheet = false,
          selectedDeviceMac = null,
          session = SessionState.NeedsLogin(cfg.serverUrl),
        )
      }
      notify("Signed out")
    }
  }

  fun selectTab(tab: MainTab) {
    _uiState.update { it.copy(activeTab = tab) }
    refreshTab(tab)
  }

  fun refreshActiveTab() {
    refreshTab(_uiState.value.activeTab)
  }

  fun refreshTab(tab: MainTab) {
    when (tab) {
      MainTab.Overview -> loadOverviewAndAlerts()
      MainTab.Devices -> loadDevices()
      MainTab.Firewall -> loadFirewallData()
      MainTab.Security -> loadSecurityData()
      MainTab.Live -> loadLiveData()
    }
  }

  fun pollRouterNow() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.pollNow()
        notify("Polled router & AdGuard Home")
        refreshActiveTab()
      } catch (e: Throwable) {
        handleApiError(e, "Failed to poll router")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  // --- Overview, Trends & Alerts ---

  fun loadOverviewAndAlerts() {
    viewModelScope.launch {
      _uiState.update { it.copy(isRefreshing = true) }
      try {
        val state = _uiState.value
        coroutineScope {
          val ovDeferred = async { api.getOverview() }
          val trendsDeferred = async { runCatching { api.getOverviewTrends(state.trendHours) }.getOrNull() }
          val alertsDeferred = async {
            api.getAlerts(
              limit = 120,
              unackedOnly = state.alertUnackedOnly,
              severity = state.alertSeverityFilter,
              category = state.alertCategoryFilter,
              search = state.alertSearch,
            )
          }
          val ov = ovDeferred.await()
          val trends = trendsDeferred.await()
          val alertsRes = alertsDeferred.await()
          _uiState.update {
            it.copy(
              overview = ov,
              activityTrends = trends ?: it.activityTrends,
              alerts = alertsRes.alerts,
              alertCategories = alertsRes.categories,
              isRefreshing = false,
            )
          }
        }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isRefreshing = false) }
        handleApiError(e, "Failed to load overview")
      }
    }
  }

  fun setTrendHours(hours: Int) {
    _uiState.update { it.copy(trendHours = hours) }
    viewModelScope.launch {
      runCatching { api.getOverviewTrends(hours) }.onSuccess { trends ->
        _uiState.update { it.copy(activityTrends = trends) }
      }.onFailure { handleApiError(it, "Failed to load activity trends") }
    }
  }

  fun setAlertFilter(
    severity: String? = null,
    category: String? = null,
    unackedOnly: Boolean? = null,
    search: String? = null,
  ) {
    _uiState.update {
      it.copy(
        alertSeverityFilter = severity ?: it.alertSeverityFilter,
        alertCategoryFilter = category ?: it.alertCategoryFilter,
        alertUnackedOnly = unackedOnly ?: it.alertUnackedOnly,
        alertSearch = search ?: it.alertSearch,
      )
    }
    loadOverviewAndAlerts()
  }

  fun acknowledgeAlert(alertId: Int) {
    viewModelScope.launch {
      try {
        api.ackAlert(alertId)
        loadOverviewAndAlerts()
      } catch (e: Throwable) {
        handleApiError(e, "Failed to acknowledge alert")
      }
    }
  }

  fun acknowledgeAlertsBulk(severity: String = "", category: String = "", search: String = "") {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.ackAlertsBulk(severity = severity, category = category, search = search)
        notify("Acknowledged ${res.acknowledged} alert(s)")
        loadOverviewAndAlerts()
      } catch (e: Throwable) {
        handleApiError(e, "Bulk acknowledge failed")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun exportAlerts(format: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val s = _uiState.value
        val content = api.exportAlerts(
          format = format,
          unackedOnly = s.alertUnackedOnly,
          severity = s.alertSeverityFilter,
          category = s.alertCategoryFilter,
          search = s.alertSearch,
        )
        _shareExports.tryEmit(
          ShareExportPayload(
            title = "Flint Sentinel Alerts (${format.uppercase()})",
            content = content,
            mimeType = if (format == "json") "application/json" else "text/csv",
          ),
        )
      } catch (e: Throwable) {
        handleApiError(e, "Failed to export alerts")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  // --- Devices & Inspector ---

  fun loadDevices() {
    viewModelScope.launch {
      _uiState.update { it.copy(isRefreshing = true) }
      try {
        val s = _uiState.value
        val groupTag = when (s.deviceFilter) {
          "all", "online" -> ""
          else -> s.deviceFilter
        }
        val activeOnly = s.deviceFilter == "online"
        val res = api.getDevices(groupTag = groupTag, search = s.deviceSearch, activeOnly = activeOnly)
        _uiState.update { it.copy(devices = res.devices, isRefreshing = false) }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isRefreshing = false) }
        handleApiError(e, "Failed to load devices")
      }
    }
  }

  fun pruneStaleDevices() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.pruneStaleDevices()
        notify("Pruned ${res.removed} stale unnamed device(s)")
        loadDevices()
      } catch (e: Throwable) {
        handleApiError(e, "Failed to prune stale devices")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun setDeviceFilter(filter: String) {
    _uiState.update { it.copy(deviceFilter = filter) }
    loadDevices()
  }

  fun setDeviceSearch(search: String) {
    _uiState.update { it.copy(deviceSearch = search) }
    loadDevices()
  }

  fun openDeviceDetail(mac: String) {
    _uiState.update {
      it.copy(
        selectedDeviceMac = mac,
        selectedDeviceTimeline = null,
        selectedDeviceFiltering = null,
        isLoadingDeviceDetail = true,
      )
    }
    refreshSelectedDevice(mac)
  }

  fun closeDeviceDetail() {
    _uiState.update {
      it.copy(
        selectedDeviceMac = null,
        selectedDeviceTimeline = null,
        selectedDeviceFiltering = null,
      )
    }
  }

  fun refreshSelectedDevice(mac: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isLoadingDeviceDetail = true) }
      try {
        coroutineScope {
          val timelineDef = async { api.getDeviceTimeline(mac, limit = 80) }
          val filteringDef = async { runCatching { api.getDeviceFiltering(mac) }.getOrNull() }
          val servicesDef = async {
            if (_uiState.value.adguardServices.isEmpty()) {
              runCatching { api.getAdGuardServices() }.getOrNull()?.services
            } else {
              null
            }
          }
          val timeline = timelineDef.await()
          val filtering = filteringDef.await()
          val services = servicesDef.await()
          _uiState.update {
            it.copy(
              selectedDeviceTimeline = timeline,
              selectedDeviceFiltering = filtering,
              adguardServices = services ?: it.adguardServices,
              isLoadingDeviceDetail = false,
            )
          }
        }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isLoadingDeviceDetail = false) }
        handleApiError(e, "Failed to load device details")
      }
    }
  }

  fun exportDeviceTimeline(mac: String, format: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val content = api.exportDeviceTimeline(mac, format)
        _shareExports.tryEmit(
          ShareExportPayload(
            title = "Flint Sentinel Device Timeline ($mac - ${format.uppercase()})",
            content = content,
            mimeType = if (format == "json") "application/json" else "text/csv",
          ),
        )
      } catch (e: Throwable) {
        handleApiError(e, "Failed to export device timeline")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun updateDeviceMetadata(
    mac: String,
    friendlyName: String?,
    groupTag: String?,
    isKnown: Boolean?,
    notes: String? = null,
  ) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.updateDevice(
          mac,
          DeviceUpdatePayload(
            isKnown = isKnown,
            friendlyName = friendlyName,
            groupTag = groupTag,
            notes = notes,
          ),
        )
        notify("Device updated")
        loadDevices()
        if (_uiState.value.selectedDeviceMac == mac) refreshSelectedDevice(mac)
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update device")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun toggleQuarantine(mac: String, quarantine: Boolean) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        if (quarantine) {
          api.quarantineDevice(mac)
          notify("Device quarantined via nftables")
        } else {
          api.unquarantineDevice(mac)
          notify("Device released from quarantine")
        }
        loadDevices()
        if (_uiState.value.selectedDeviceMac == mac) refreshSelectedDevice(mac)
      } catch (e: Throwable) {
        handleApiError(e, "Quarantine action failed")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun updateDeviceFiltering(mac: String, payload: DeviceFilteringPayload) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.updateDeviceFiltering(mac, payload)
        _uiState.update { it.copy(selectedDeviceFiltering = updated) }
        notify("AdGuard device policy saved")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update AdGuard filtering")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun toggleDevicePreset(mac: String, presetId: String, enable: Boolean) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.toggleDevicePreset(mac, presetId, enable)
        _uiState.update { it.copy(selectedDeviceFiltering = updated) }
        notify(if (enable) "Security preset enabled" else "Security preset disabled")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to toggle preset")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun blockDomainForDevice(mac: String, domain: String) {
    if (domain.isBlank()) return
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.blockDeviceDomain(mac, domain.trim())
        _uiState.update { it.copy(selectedDeviceFiltering = updated) }
        notify("Blocked $domain for device")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to block domain")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun unblockDomainForDevice(mac: String, domain: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.unblockDeviceDomain(mac, domain)
        _uiState.update { it.copy(selectedDeviceFiltering = updated) }
        notify("Unblocked $domain for device")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to unblock domain")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  // --- Firewall, VPN, Custom Rules, Curfews & Ruleset ---

  fun loadFirewallData() {
    viewModelScope.launch {
      _uiState.update { it.copy(isRefreshing = true) }
      try {
        coroutineScope {
          val polDef = async { api.getFirewallPolicies() }
          val rulesDef = async { api.getFirewallRules() }
          val ipsDef = async { runCatching { api.getBlockedIps() }.getOrNull() }
          val policies = polDef.await()
          val rules = rulesDef.await()
          val ips = ipsDef.await()
          _uiState.update {
            it.copy(
              firewallPolicies = policies,
              firewallRules = rules,
              blockedIps = ips?.ips ?: it.blockedIps,
              isRefreshing = false,
            )
          }
        }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isRefreshing = false) }
        handleApiError(e, "Failed to load firewall policies")
      }
    }
  }

  fun loadFirewallRuleset(source: String = _uiState.value.rulesetSource) {
    _uiState.update { it.copy(rulesetSource = source, isLoadingRuleset = true) }
    viewModelScope.launch {
      try {
        val res = api.getFirewallRuleset(source)
        _uiState.update { it.copy(firewallRuleset = res, isLoadingRuleset = false) }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isLoadingRuleset = false) }
        handleApiError(e, "Failed to load router firewall ruleset")
      }
    }
  }

  fun setGlobalVpnMode(mode: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.setGlobalVpnMode(mode)
        notify("Global VPN mode set to $mode")
        loadFirewallData()
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update global VPN mode")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun updateDeviceFirewallPolicy(mac: String, vpnPolicy: String? = null, blockRouterAdmin: Boolean? = null) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.updateDeviceFirewallPolicy(
          mac,
          DeviceFirewallPolicyPayload(
            vpnPolicy = vpnPolicy,
            blockRouterAdmin = blockRouterAdmin,
            syncVpnDomains = true,
          ),
        )
        notify("Device policy synced to Flint 3")
        loadFirewallData()
        if (_uiState.value.selectedDeviceMac == mac) refreshSelectedDevice(mac)
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update firewall policy")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun dropDeviceVpn(mac: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.dropDeviceVpn(mac)
        notify("Terminated active VPN flows")
        loadFirewallData()
      } catch (e: Throwable) {
        handleApiError(e, "Failed to drop VPN tunnel")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun syncFirewallPoliciesNow() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.syncFirewallPolicies()
        notify("Firewall policies synced to Flint 3")
        loadFirewallData()
      } catch (e: Throwable) {
        handleApiError(e, "Firewall sync failed")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun createCustomRule(payload: CustomFirewallRulePayload) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.createCustomRule(payload)
        _uiState.update { cur ->
          cur.copy(
            firewallRules = cur.firewallRules?.copy(
              customRules = updated.customRules,
              scheduledRules = updated.scheduledRules,
            ) ?: updated,
          )
        }
        notify("Custom rule '${payload.name}' created on Flint 3")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to create custom rule")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun updateCustomRule(sectionId: String, payload: CustomFirewallRulePayload) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.updateCustomRule(sectionId, payload)
        _uiState.update { cur ->
          cur.copy(
            firewallRules = cur.firewallRules?.copy(
              customRules = updated.customRules,
              scheduledRules = updated.scheduledRules,
            ) ?: updated,
          )
        }
        notify("Updated rule '${payload.name}'")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update custom rule")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun moveCustomRule(index: Int, delta: Int) {
    val current = _uiState.value.firewallRules?.customRules ?: return
    val targetIdx = index + delta
    if (index !in current.indices || targetIdx !in current.indices) return
    val reordered = current.toMutableList()
    val moved = reordered.removeAt(index)
    reordered.add(targetIdx, moved)

    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.reorderFirewallRules(reordered.map { it.id })
        _uiState.update { cur ->
          cur.copy(
            firewallRules = cur.firewallRules?.copy(
              customRules = updated.customRules,
              scheduledRules = updated.scheduledRules,
            ) ?: updated,
          )
        }
        notify("Rule priority updated on Flint 3")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to reorder rules")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun toggleFirewallRule(sectionId: String, enabled: Boolean) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.toggleFirewallRule(sectionId, enabled)
        _uiState.update { current ->
          current.copy(
            firewallRules = current.firewallRules?.copy(
              customRules = updated.customRules,
              scheduledRules = updated.scheduledRules,
            ) ?: updated,
          )
        }
        notify(if (enabled) "Rule enabled" else "Rule paused")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to toggle firewall rule")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun deleteFirewallRule(sectionId: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.deleteFirewallRule(sectionId)
        _uiState.update { current ->
          current.copy(
            firewallRules = current.firewallRules?.copy(
              customRules = updated.customRules,
              scheduledRules = updated.scheduledRules,
            ) ?: updated,
          )
        }
        notify("Rule deleted from Flint 3")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to delete rule")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun applyRuleTemplate(template: FirewallRuleTemplate) {
    createCustomRule(
      CustomFirewallRulePayload(
        name = template.name,
        src = template.src,
        dest = template.dest,
        target = template.target,
        proto = template.proto,
        destPort = template.destPort,
        log = true,
        enabled = true,
      ),
    )
  }

  fun createCurfew(
    name: String,
    startTime: String,
    stopTime: String,
    weekdays: List<String>,
    srcMac: String,
  ) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val updated = api.createSchedule(
          ScheduledCurfewPayload(
            name = name.trim(),
            startTime = startTime.trim(),
            stopTime = stopTime.trim(),
            weekdays = weekdays,
            srcMac = srcMac.trim(),
          ),
        )
        _uiState.update { current ->
          current.copy(
            firewallRules = current.firewallRules?.copy(
              customRules = updated.customRules,
              scheduledRules = updated.scheduledRules,
            ) ?: updated,
          )
        }
        notify("Curfew '${name.trim()}' saved to Flint 3")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to create curfew")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun blockIp(ip: String) {
    val clean = ip.trim()
    if (clean.isEmpty()) return
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.blockIp(clean)
        notify("Blocked IP $clean on Flint 3")
        val ips = api.getBlockedIps()
        _uiState.update { it.copy(blockedIps = ips.ips) }
      } catch (e: Throwable) {
        handleApiError(e, "Failed to block IP")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun unblockIp(ip: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.unblockIp(ip)
        notify("Unblocked IP $ip")
        val ips = api.getBlockedIps()
        _uiState.update { it.copy(blockedIps = ips.ips) }
      } catch (e: Throwable) {
        handleApiError(e, "Failed to unblock IP")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  // --- DNS, Anti-Bypass, Threat Intel & Attack Map ---

  fun loadSecurityData() {
    viewModelScope.launch {
      _uiState.update { it.copy(isRefreshing = true) }
      try {
        val s = _uiState.value
        coroutineScope {
          val dnsDef = async { api.getDnsEvents(limit = 100, search = s.dnsSearch, blockedOnly = s.dnsBlockedOnly) }
          val rulesDef = async { runCatching { api.getDnsRules() }.getOrNull() }
          val abDef = async { runCatching { api.getAntiBypass() }.getOrNull() }
          val tiDef = async { runCatching { api.getThreatIntel() }.getOrNull() }

          val dns = dnsDef.await()
          val rules = rulesDef.await()
          val ab = abDef.await()
          val ti = tiDef.await()
          _uiState.update {
            it.copy(
              dnsEvents = dns.events,
              dnsUserRules = rules?.rules ?: it.dnsUserRules,
              antiBypass = ab ?: it.antiBypass,
              threatIntel = ti ?: it.threatIntel,
              isRefreshing = false,
            )
          }
        }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isRefreshing = false) }
        handleApiError(e, "Failed to load DNS & threat data")
      }
    }
  }

  fun loadAttackMap(
    scope: String = _uiState.value.attackMapScope,
    window: String = _uiState.value.attackMapWindow,
  ) {
    _uiState.update { it.copy(attackMapScope = scope, attackMapWindow = window, isLoadingAttackMap = true) }
    viewModelScope.launch {
      try {
        val map = api.getAttackMap(scope = scope, window = window, limit = 100)
        _uiState.update { it.copy(attackMap = map, isLoadingAttackMap = false) }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isLoadingAttackMap = false) }
        handleApiError(e, "Failed to load attack map")
      }
    }
  }

  fun updateAttackMapHome(autoDetect: Boolean, lat: Double?, lon: Double?, label: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.updateAttackMapHome(
          HomeLocationPayload(autoDetect = autoDetect, lat = lat, lon = lon, label = label),
        )
        _uiState.update { cur ->
          cur.copy(attackMap = cur.attackMap?.copy(home = res.home))
        }
        notify("Home location updated (${res.home.label.ifBlank { "${res.home.lat}, ${res.home.lon}" }})")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update home location")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun setDnsFilter(search: String? = null, blockedOnly: Boolean? = null) {
    _uiState.update {
      it.copy(
        dnsSearch = search ?: it.dnsSearch,
        dnsBlockedOnly = blockedOnly ?: it.dnsBlockedOnly,
      )
    }
    loadSecurityData()
  }

  fun blockDomainGlobal(domain: String) {
    val clean = domain.trim()
    if (clean.isEmpty()) return
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.blockDomainGlobal(clean)
        _uiState.update { it.copy(dnsUserRules = res.rules) }
        notify("Blocked $clean globally")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to block domain")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun unblockDomainGlobal(domain: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.unblockDomainGlobal(domain)
        _uiState.update { it.copy(dnsUserRules = res.rules) }
        notify("Unblocked $domain")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to unblock domain")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun toggleAntiBypassRule(ruleId: String, enable: Boolean) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val payload = when (ruleId) {
          "force_dns" -> AntiBypassPayload(forceDns = enable)
          "block_dot" -> AntiBypassPayload(blockDot = enable)
          "block_doh_ips" -> AntiBypassPayload(blockDohIps = enable)
          "block_dns_v6" -> AntiBypassPayload(blockDnsV6 = enable)
          else -> return@launch
        }
        val res = api.updateAntiBypass(payload)
        _uiState.update { it.copy(antiBypass = res) }
        notify("Anti-bypass rule updated on Flint 3")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update anti-bypass rule")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun refreshThreatFeeds() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.refreshThreatIntel()
        _uiState.update { it.copy(threatIntel = res) }
        notify("Threat intelligence feeds refreshed")
      } catch (e: Throwable) {
        handleApiError(e, "Failed to refresh feeds")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun updateThreatFeed(feedId: String, enabled: Boolean? = null, enforceIps: Boolean? = null) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.updateThreatFeed(feedId, ThreatFeedUpdatePayload(enabled = enabled, enforceIps = enforceIps))
        _uiState.update { cur ->
          cur.copy(
            threatIntel = ThreatIntelResponse(
              feeds = res.feeds,
              summary = res.summary.copy(
                routerEnforcedIps = cur.threatIntel?.summary?.routerEnforcedIps ?: res.summary.routerEnforcedIps,
              ),
            ),
          )
        }
      } catch (e: Throwable) {
        handleApiError(e, "Failed to update feed")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun syncThreatIntelToRouter() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.syncThreatIntelToRouter()
        notify("Pushed ${res.pushedEntries} threat CIDRs to Flint 3")
        val ti = api.getThreatIntel()
        _uiState.update { it.copy(threatIntel = ti) }
      } catch (e: Throwable) {
        handleApiError(e, "Router IPS sync failed")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun clearThreatIntelOnRouter() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.clearThreatIntelOnRouter()
        notify("Cleared Threat Intel IPS set on router")
        val ti = api.getThreatIntel()
        _uiState.update { it.copy(threatIntel = ti) }
      } catch (e: Throwable) {
        handleApiError(e, "Failed to clear threat set")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun lookupThreat(query: String) {
    val clean = query.trim()
    if (clean.length < 2) return
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.lookupThreatIntel(clean)
        _uiState.update { it.copy(threatLookup = res) }
      } catch (e: Throwable) {
        handleApiError(e, "Lookup failed")
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  // --- Live Connections & Syslog ---

  fun loadLiveData() {
    viewModelScope.launch {
      _uiState.update { it.copy(isRefreshing = true) }
      try {
        val s = _uiState.value
        coroutineScope {
          val connsDef = async { api.getConnections(search = s.connectionsSearch) }
          val sysDef = async { api.getSyslog(limit = 150, search = s.syslogSearch, eventType = s.syslogEventType) }
          val conns = connsDef.await()
          val sys = sysDef.await()
          _uiState.update {
            it.copy(
              connections = conns.connections,
              connectionsTotal = conns.total,
              syslogEvents = sys.events,
              isRefreshing = false,
            )
          }
        }
      } catch (e: Throwable) {
        _uiState.update { it.copy(isRefreshing = false) }
        handleApiError(e, "Failed to load live telemetry")
      }
    }
  }

  fun setConnectionsSearch(search: String) {
    _uiState.update { it.copy(connectionsSearch = search) }
    loadLiveData()
  }

  fun setSyslogFilter(search: String? = null, eventType: String? = null) {
    _uiState.update {
      it.copy(
        syslogSearch = search ?: it.syslogSearch,
        syslogEventType = eventType ?: it.syslogEventType,
      )
    }
    loadLiveData()
  }

  // --- Settings, Security Lock, Notifications & Maintenance ---

  private fun setSettingsFeedback(msg: String, isError: Boolean = false) {
    _uiState.update { it.copy(settingsFeedback = msg, settingsFeedbackIsError = isError) }
    notify(msg)
  }

  fun openSettings() {
    _uiState.update {
      it.copy(
        showSettingsSheet = true,
        config = settingsStore.loadConfig(),
        settingsFeedback = null,
        settingsFeedbackIsError = false,
      )
    }
    viewModelScope.launch {
      coroutineScope {
        val storageDef = async { runCatching { api.getStorageStats() }.getOrNull() }
        val notifDef = async { runCatching { api.getNotificationConfig() }.getOrNull() }
        val storage = storageDef.await()
        val notif = notifDef.await()
        _uiState.update {
          it.copy(
            storageStats = storage ?: it.storageStats,
            notificationConfig = notif ?: it.notificationConfig,
          )
        }
      }
    }
  }

  fun closeSettings() {
    _uiState.update { it.copy(showSettingsSheet = false, settingsFeedback = null) }
  }

  fun reportSettingsError(msg: String) {
    setSettingsFeedback(msg, isError = true)
  }

  fun setBiometricLockEnabled(enabled: Boolean) {
    settingsStore.setBiometricLockEnabled(enabled)
    _uiState.update { it.copy(config = settingsStore.loadConfig()) }
    setSettingsFeedback(if (enabled) "Biometric app lock enabled" else "Biometric app lock disabled")
  }

  fun setNativeNotifications(enabled: Boolean, minSeverity: String) {
    settingsStore.setNativeNotifications(enabled, minSeverity)
    AlertNotificationScheduler.syncWorkSchedule(getApplication(), enabled)
    _uiState.update { it.copy(config = settingsStore.loadConfig()) }
    setSettingsFeedback(
      if (enabled) "Background alert notifications enabled (min: ${minSeverity.uppercase()})"
      else "Background alert notifications paused",
    )
  }

  fun checkNativeAlertsNow() {
    AlertNotificationScheduler.triggerImmediateCheck(getApplication())
    setSettingsFeedback("Checking Flint Sentinel for new alerts...")
  }

  fun sendLocalTestNotification() {
    val ctx = getApplication<Application>()
    if (!AlertNotificationScheduler.hasNotificationPermission(ctx)) {
      setSettingsFeedback("Notification permission is not granted. Enable Background Alert Polling first.", isError = true)
      return
    }
    AlertNotificationScheduler.postLocalTestNotification(ctx)
    setSettingsFeedback("Sent local Android test notification")
  }

  fun updateServerNotificationConfig(payload: NotificationConfigPayload) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        val res = api.updateNotificationConfig(payload)
        _uiState.update { it.copy(notificationConfig = res.config) }
        setSettingsFeedback("Server push notification settings saved")
      } catch (e: Throwable) {
        val msg = e.message?.ifBlank { "Failed to save notification settings" } ?: "Failed to save notification settings"
        setSettingsFeedback(msg, isError = true)
        handleApiError(e, msg)
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun sendTestNotification() {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true) }
      try {
        api.sendTestNotification()
        setSettingsFeedback("Server test push notification dispatched")
      } catch (e: Throwable) {
        val msg = e.message?.ifBlank { "Test notification failed" } ?: "Test notification failed"
        setSettingsFeedback(msg, isError = true)
        handleApiError(e, msg)
      } finally {
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun runDbMaintenance(
    syslogDays: Int,
    dnsDays: Int,
    alertsDays: Int,
    purgeNoise: Boolean,
    vacuum: Boolean,
    saveOnly: Boolean,
  ) {
    viewModelScope.launch {
      _uiState.update { it.copy(isBusy = true, isRunningMaintenance = true, settingsFeedback = null) }
      try {
        val res = api.runMaintenanceCleanup(
          MaintenanceCleanupPayload(
            syslogDays = syslogDays,
            dnsDays = dnsDays,
            alertsDays = alertsDays,
            purgeNoise = purgeNoise,
            vacuum = vacuum,
            saveOnly = saveOnly,
          ),
        )
        _uiState.update { it.copy(storageStats = res.storage) }
        if (saveOnly) {
          setSettingsFeedback("Retention saved: Syslog ${res.retention.syslogDays}d, DNS ${res.retention.dnsDays}d, Alerts ${res.retention.alertsDays}d")
        } else {
          val vacTag = if (res.vacuumed) "VACUUM complete" else "WAL checkpointed"
          val reclaimedMb = String.format(java.util.Locale.US, "%.2f MB", res.reclaimedBytes / (1024.0 * 1024.0))
          val afterMb = String.format(java.util.Locale.US, "%.2f MB", res.afterBytes / (1024.0 * 1024.0))
          val summary = if (res.totalDeleted > 0) {
            "Cleaned ${res.totalDeleted} rows (noise: ${res.deletedNoise}, syslog: ${res.deletedSyslog}, DNS: ${res.deletedDns}, alerts: ${res.deletedAlerts}) • $vacTag • Reclaimed $reclaimedMb (now $afterMb)"
          } else {
            "No rows older than retention (${res.retention.syslogDays}d/${res.retention.dnsDays}d/${res.retention.alertsDays}d) • $vacTag • DB size $afterMb"
          }
          setSettingsFeedback(summary)
        }
      } catch (e: Throwable) {
        val msg = e.message?.ifBlank { "Database maintenance failed" } ?: "Database maintenance failed"
        setSettingsFeedback(msg, isError = true)
        handleApiError(e, msg)
      } finally {
        _uiState.update { it.copy(isBusy = false, isRunningMaintenance = false) }
      }
    }
  }
}
