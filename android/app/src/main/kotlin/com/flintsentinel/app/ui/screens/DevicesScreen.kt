package com.flintsentinel.app.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.flintsentinel.app.data.DeviceFilteringPayload
import com.flintsentinel.app.data.DeviceItem
import com.flintsentinel.app.ui.SentinelUiState
import com.flintsentinel.app.ui.components.EmptyStateCard
import com.flintsentinel.app.ui.components.OnlineDot
import com.flintsentinel.app.ui.components.SearchInput
import com.flintsentinel.app.ui.components.SentinelCard
import com.flintsentinel.app.ui.components.SeverityBadge
import com.flintsentinel.app.ui.components.StatusPill
import com.flintsentinel.app.ui.components.formatShortTimestamp
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.BgDark
import com.flintsentinel.app.ui.theme.BorderDark
import com.flintsentinel.app.ui.theme.PanelAlt
import com.flintsentinel.app.ui.theme.PanelDark
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.StatusDangerBg
import com.flintsentinel.app.ui.theme.StatusOk
import com.flintsentinel.app.ui.theme.StatusOkBg
import com.flintsentinel.app.ui.theme.StatusWarn
import com.flintsentinel.app.ui.theme.StatusWarnBg
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DevicesScreen(
  state: SentinelUiState,
  onRefresh: () -> Unit,
  onFilterChange: (String) -> Unit,
  onSearchChange: (String) -> Unit,
  onPruneStale: () -> Unit,
  onOpenDevice: (String) -> Unit,
  onToggleQuarantine: (mac: String, quarantine: Boolean) -> Unit,
) {
  var confirmQuarantineDevice by remember { mutableStateOf<DeviceItem?>(null) }

  PullToRefreshBox(
    isRefreshing = state.isRefreshing,
    onRefresh = onRefresh,
    modifier = Modifier.fillMaxSize(),
  ) {
    LazyColumn(
      modifier = Modifier.fillMaxSize(),
      contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      item {
        SearchInput(
          value = state.deviceSearch,
          onValueChange = onSearchChange,
          placeholder = "Search name, IP, MAC, or vendor...",
        )
        Spacer(Modifier.height(8.dp))
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          listOf(
            "all" to "All",
            "online" to "Online",
            "watchlist" to "Watchlist",
            "unknown" to "Unknown",
            "quarantined" to "Quarantined",
            "trusted" to "Trusted",
            "iot" to "IoT",
          ).forEach { (key, label) ->
            FilterChip(
              selected = state.deviceFilter == key,
              onClick = { onFilterChange(key) },
              label = { Text(label) },
              colors = FilterChipDefaults.filterChipColors(
                selectedContainerColor = AccentCyanContainer,
                selectedLabelColor = AccentCyan,
              ),
            )
          }
        }
        Spacer(Modifier.height(4.dp))
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text("${state.devices.size} device(s)", style = MaterialTheme.typography.labelSmall, color = TextMuted)
          TextButton(
            onClick = onPruneStale,
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
          ) {
            Icon(Icons.Rounded.CleaningServices, contentDescription = null, modifier = Modifier.size(14.dp), tint = TextMuted)
            Spacer(Modifier.width(4.dp))
            Text("Prune Stale Unnamed", style = MaterialTheme.typography.labelSmall, color = TextMuted)
          }
        }
      }

      if (state.devices.isEmpty()) {
        item {
          EmptyStateCard(
            title = "No devices matched",
            subtitle = "Try clearing the filter or pull down to refresh from the Flint 3.",
          )
        }
      } else {
        items(state.devices, key = { it.mac }) { dev ->
          DeviceRowCard(
            device = dev,
            onClick = { onOpenDevice(dev.mac) },
            onQuarantineClick = { confirmQuarantineDevice = dev },
          )
        }
      }

      item { Spacer(Modifier.height(16.dp)) }
    }
  }

  val target = confirmQuarantineDevice
  if (target != null) {
    val willQuarantine = !target.isQuarantined
    AlertDialog(
      onDismissRequest = { confirmQuarantineDevice = null },
      containerColor = PanelDark,
      title = {
        Text(
          if (willQuarantine) "Quarantine Device?" else "Release Device?",
          color = TextPrimary,
        )
      },
      text = {
        Text(
          if (willQuarantine) {
            "Drop all outbound and forwarded network traffic for ${target.displayName.ifBlank { target.mac }} (${target.ip}) immediately via nftables on your Flint 3?"
          } else {
            "Restore normal internet & LAN traffic for ${target.displayName.ifBlank { target.mac }}?"
          },
          color = TextMuted,
        )
      },
      confirmButton = {
        Button(
          onClick = {
            onToggleQuarantine(target.mac, willQuarantine)
            confirmQuarantineDevice = null
          },
          colors = ButtonDefaults.buttonColors(
            containerColor = if (willQuarantine) StatusDanger else StatusOk,
            contentColor = BgDark,
          ),
        ) {
          Text(if (willQuarantine) "Quarantine" else "Release", fontWeight = FontWeight.Bold)
        }
      },
      dismissButton = {
        TextButton(onClick = { confirmQuarantineDevice = null }) {
          Text("Cancel", color = TextMuted)
        }
      },
    )
  }
}

@Composable
private fun DeviceRowCard(
  device: DeviceItem,
  onClick: () -> Unit,
  onQuarantineClick: () -> Unit,
) {
  SentinelCard(
    onClick = onClick,
    borderColor = when {
      device.isQuarantined -> StatusDanger.copy(alpha = 0.55f)
      device.groupTag == "watchlist" -> StatusWarn.copy(alpha = 0.45f)
      else -> BorderDark
    },
  ) {
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Row(
        modifier = Modifier.weight(1f),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        OnlineDot(device.isOnline)
        Column(modifier = Modifier.weight(1f)) {
          Text(
            text = device.displayName.ifBlank { device.mac },
            style = MaterialTheme.typography.titleMedium,
            color = TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
          Text(
            text = listOfNotNull(
              device.ip.ifBlank { null },
              device.vendor.ifBlank { null },
            ).joinToString(" • ").ifBlank { device.mac },
            style = MaterialTheme.typography.bodySmall,
            color = TextMuted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
      }
      if (!device.isSentinelHost) {
        OutlinedButton(
          onClick = onQuarantineClick,
          contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
          shape = RoundedCornerShape(10.dp),
        ) {
          Text(
            text = if (device.isQuarantined) "Release" else "Quarantine",
            style = MaterialTheme.typography.labelSmall,
            color = if (device.isQuarantined) StatusOk else StatusDanger,
          )
        }
      } else {
        StatusPill(text = "This Host", color = AccentCyan, bgColor = AccentCyanContainer)
      }
    }

    Spacer(Modifier.height(8.dp))
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .horizontalScroll(rememberScrollState()),
      horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
      StatusPill(text = device.mac, color = TextMuted, bgColor = PanelAlt)
      if (device.isQuarantined) {
        StatusPill(text = "QUARANTINED", color = StatusDanger, bgColor = StatusDangerBg)
      }
      if (!device.isKnown) {
        StatusPill(text = "UNKNOWN", color = StatusWarn, bgColor = StatusWarnBg)
      }
      if (device.groupTag.isNotBlank() && device.groupTag != "general") {
        StatusPill(
          text = device.groupTag.uppercase(),
          color = if (device.groupTag == "watchlist") StatusWarn else AccentCyan,
          bgColor = if (device.groupTag == "watchlist") StatusWarnBg else AccentCyanContainer,
        )
      }
      if (device.isRandomizedMac) {
        StatusPill(text = "PRIVATE MAC", color = StatusWarn, bgColor = StatusWarnBg)
      }
      if (device.vpnPolicy != "inherit") {
        StatusPill(
          text = "VPN: ${device.vpnPolicy}",
          color = if (device.vpnPolicy == "allow") StatusOk else StatusDanger,
          bgColor = if (device.vpnPolicy == "allow") StatusOkBg else StatusDangerBg,
        )
      }
      if (device.blockRouterAdmin) {
        StatusPill(text = "ADMIN LOCKED", color = StatusWarn, bgColor = StatusWarnBg)
      }
    }
  }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun DeviceDetailSheet(
  state: SentinelUiState,
  onDismiss: () -> Unit,
  onUpdateDevice: (mac: String, friendlyName: String?, groupTag: String?, isKnown: Boolean?, notes: String?) -> Unit,
  onToggleQuarantine: (mac: String, quarantine: Boolean) -> Unit,
  onUpdateFirewallPolicy: (mac: String, vpnPolicy: String?, blockRouterAdmin: Boolean?) -> Unit,
  onDropVpn: (mac: String) -> Unit,
  onUpdateFiltering: (mac: String, DeviceFilteringPayload) -> Unit,
  onTogglePreset: (mac: String, presetId: String, enable: Boolean) -> Unit,
  onBlockDomain: (mac: String, domain: String) -> Unit,
  onUnblockDomain: (mac: String, domain: String) -> Unit,
  onExportTimeline: (mac: String, format: String) -> Unit,
) {
  val mac = state.selectedDeviceMac ?: return
  val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
  val timeline = state.selectedDeviceTimeline
  val device = timeline?.device ?: state.devices.firstOrNull { it.mac == mac }
  val filtering = state.selectedDeviceFiltering

  var subTab by remember { mutableIntStateOf(0) }
  var friendlyName by remember(device?.mac, device?.friendlyName) {
    mutableStateOf(device?.friendlyName.orEmpty())
  }
  var notes by remember(device?.mac, device?.notes) {
    mutableStateOf(device?.notes.orEmpty())
  }
  var selectedGroup by remember(device?.mac, device?.groupTag) {
    mutableStateOf(device?.groupTag ?: "general")
  }
  var domainInput by remember { mutableStateOf("") }
  var serviceSearch by remember { mutableStateOf("") }

  ModalBottomSheet(
    onDismissRequest = onDismiss,
    sheetState = sheetState,
    containerColor = BgDark,
  ) {
    Column(
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 16.dp)
        .padding(bottom = 24.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Column(modifier = Modifier.weight(1f)) {
          Text(
            text = device?.displayName?.ifBlank { mac } ?: mac,
            style = MaterialTheme.typography.titleLarge,
            color = TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
          Text(
            text = listOfNotNull(device?.ip?.ifBlank { null }, mac, device?.vendor?.ifBlank { null }).joinToString(" • "),
            style = MaterialTheme.typography.bodySmall,
            color = TextMuted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
        IconButton(onClick = onDismiss) {
          Icon(Icons.Rounded.Close, contentDescription = "Close", tint = TextMuted)
        }
      }

      Spacer(Modifier.height(10.dp))
      PrimaryTabRow(
        selectedTabIndex = subTab,
        containerColor = PanelDark,
        contentColor = AccentCyan,
      ) {
        listOf("Controls", "DNS Filter", "Activity").forEachIndexed { idx, title ->
          Tab(
            selected = subTab == idx,
            onClick = { subTab = idx },
            text = { Text(title, style = MaterialTheme.typography.labelMedium) },
          )
        }
      }
      Spacer(Modifier.height(12.dp))

      if (state.isLoadingDeviceDetail && timeline == null) {
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .padding(32.dp),
          horizontalArrangement = Arrangement.Center,
        ) {
          CircularProgressIndicator(color = AccentCyan)
        }
      } else {
        Column(
          modifier = Modifier
            .fillMaxWidth()
            .height(500.dp)
            .verticalScroll(rememberScrollState()),
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          when (subTab) {
            0 -> {
              if (device != null && !device.isSentinelHost) {
                SentinelCard {
                  Text("Router Enforcement", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(10.dp))
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                  ) {
                    Button(
                      onClick = { onToggleQuarantine(mac, !device.isQuarantined) },
                      modifier = Modifier.weight(1f),
                      shape = RoundedCornerShape(10.dp),
                      colors = ButtonDefaults.buttonColors(
                        containerColor = if (device.isQuarantined) StatusOk else StatusDanger,
                        contentColor = BgDark,
                      ),
                    ) {
                      Icon(
                        if (device.isQuarantined) Icons.Rounded.CheckCircle else Icons.Rounded.Block,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                      )
                      Spacer(Modifier.width(6.dp))
                      Text(if (device.isQuarantined) "Release" else "Quarantine", fontWeight = FontWeight.Bold)
                    }
                    OutlinedButton(
                      onClick = { onDropVpn(mac) },
                      modifier = Modifier.weight(1f),
                      shape = RoundedCornerShape(10.dp),
                    ) {
                      Icon(Icons.Rounded.VpnLock, contentDescription = null, modifier = Modifier.size(16.dp), tint = StatusWarn)
                      Spacer(Modifier.width(6.dp))
                      Text("Drop VPN", color = StatusWarn)
                    }
                  }
                  Spacer(Modifier.height(12.dp))
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Column(modifier = Modifier.weight(1f)) {
                      Text("Block Router Admin Access", style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                      Text("Prevents access to Flint 3 web UI / SSH / AdGuard", style = MaterialTheme.typography.bodySmall, color = TextMuted)
                    }
                    Switch(
                      checked = device.blockRouterAdmin,
                      onCheckedChange = { onUpdateFirewallPolicy(mac, null, it) },
                      colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = StatusWarn),
                    )
                  }
                }
              }

              if (device != null) {
                SentinelCard {
                  Text("VPN Policy", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  Row(
                    modifier = Modifier
                      .fillMaxWidth()
                      .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                  ) {
                    listOf(
                      "inherit" to "Inherit",
                      "allow" to "Allow",
                      "block" to "Block",
                      "block_strict" to "Strict Block",
                    ).forEach { (policy, label) ->
                      FilterChip(
                        selected = device.vpnPolicy == policy,
                        onClick = { onUpdateFirewallPolicy(mac, policy, null) },
                        label = { Text(label) },
                        colors = FilterChipDefaults.filterChipColors(
                          selectedContainerColor = AccentCyanContainer,
                          selectedLabelColor = AccentCyan,
                        ),
                      )
                    }
                  }
                }

                SentinelCard {
                  Text("Device Profile", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(10.dp))
                  OutlinedTextField(
                    value = friendlyName,
                    onValueChange = { friendlyName = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Friendly Name") },
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                      focusedBorderColor = AccentCyan,
                      unfocusedBorderColor = BorderDark,
                      focusedContainerColor = PanelAlt,
                      unfocusedContainerColor = PanelAlt,
                      focusedTextColor = TextPrimary,
                      unfocusedTextColor = TextPrimary,
                    ),
                  )
                  Spacer(Modifier.height(8.dp))
                  OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 3,
                    label = { Text("Notes") },
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                      focusedBorderColor = AccentCyan,
                      unfocusedBorderColor = BorderDark,
                      focusedContainerColor = PanelAlt,
                      unfocusedContainerColor = PanelAlt,
                      focusedTextColor = TextPrimary,
                      unfocusedTextColor = TextPrimary,
                    ),
                  )
                  Spacer(Modifier.height(10.dp))
                  Text("Group", style = MaterialTheme.typography.labelMedium, color = TextMuted)
                  Spacer(Modifier.height(6.dp))
                  Row(
                    modifier = Modifier
                      .fillMaxWidth()
                      .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                  ) {
                    listOf("trusted", "watchlist", "iot", "guest", "general").forEach { grp ->
                      FilterChip(
                        selected = selectedGroup == grp,
                        onClick = { selectedGroup = grp },
                        label = { Text(grp.replaceFirstChar { it.uppercase() }) },
                      )
                    }
                  }
                  Spacer(Modifier.height(10.dp))
                  Button(
                    onClick = { onUpdateDevice(mac, friendlyName, selectedGroup, true, notes) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                  ) {
                    Text("Save & Mark Known", fontWeight = FontWeight.Bold)
                  }
                }
              }
            }

            1 -> {
              if (filtering == null || !filtering.ok) {
                EmptyStateCard(
                  title = "AdGuard policy unavailable",
                  subtitle = filtering?.error?.ifBlank { "AdGuard Home integration is not reachable." }
                    ?: "Loading AdGuard policy...",
                )
              } else {
                val p = filtering.policy
                fun savePolicy(
                  useGlobal: Boolean = p.useGlobalSettings,
                  filteringEn: Boolean = p.filteringEnabled,
                  safeBrowsing: Boolean = p.safebrowsingEnabled,
                  parental: Boolean = p.parentalEnabled,
                  safeSearch: Boolean = p.safesearchEnabled,
                  useGlobalServices: Boolean = p.useGlobalBlockedServices,
                  blockedServices: List<String> = p.blockedServices,
                ) {
                  onUpdateFiltering(
                    mac,
                    DeviceFilteringPayload(
                      useGlobalSettings = useGlobal,
                      filteringEnabled = filteringEn,
                      safebrowsingEnabled = safeBrowsing,
                      parentalEnabled = parental,
                      safesearchEnabled = safeSearch,
                      useGlobalBlockedServices = useGlobalServices,
                      blockedServices = blockedServices,
                    ),
                  )
                }

                SentinelCard {
                  Text("AdGuard Home Per-Device Policy", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  ToggleRow("Use Global Settings", p.useGlobalSettings) { savePolicy(useGlobal = it) }
                  if (!p.useGlobalSettings) {
                    ToggleRow("DNS Filtering", p.filteringEnabled) { savePolicy(useGlobal = false, filteringEn = it) }
                    ToggleRow("Safe Browsing", p.safebrowsingEnabled) { savePolicy(useGlobal = false, safeBrowsing = it) }
                    ToggleRow("Parental Control", p.parentalEnabled) { savePolicy(useGlobal = false, parental = it) }
                    ToggleRow("Safe Search", p.safesearchEnabled) { savePolicy(useGlobal = false, safeSearch = it) }
                  }
                }

                // AdGuard Blocked Services Picker
                SentinelCard {
                  Text("Blocked Apps & Services", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  ToggleRow(
                    title = "Use Global Blocked Services",
                    checked = p.useGlobalBlockedServices,
                    onCheckedChange = { savePolicy(useGlobalServices = it) },
                  )
                  if (!p.useGlobalBlockedServices) {
                    Spacer(Modifier.height(6.dp))
                    SearchInput(
                      value = serviceSearch,
                      onValueChange = { serviceSearch = it },
                      placeholder = "Filter services (TikTok, YouTube, Gaming...)",
                    )
                    Spacer(Modifier.height(8.dp))
                    val selectedSet = p.blockedServices.toSet()
                    val filteredServices = state.adguardServices.filter {
                      serviceSearch.isBlank() ||
                        it.name.contains(serviceSearch, ignoreCase = true) ||
                        it.id.contains(serviceSearch, ignoreCase = true)
                    }.take(36)
                    if (filteredServices.isEmpty()) {
                      Text("No matching AdGuard services.", style = MaterialTheme.typography.bodySmall, color = TextMuted)
                    } else {
                      FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                      ) {
                        filteredServices.forEach { svc ->
                          val blocked = svc.id in selectedSet
                          FilterChip(
                            selected = blocked,
                            onClick = {
                              val next = if (blocked) selectedSet - svc.id else selectedSet + svc.id
                              savePolicy(useGlobalServices = false, blockedServices = next.sorted())
                            },
                            label = { Text(svc.name, style = MaterialTheme.typography.labelSmall) },
                            colors = FilterChipDefaults.filterChipColors(
                              selectedContainerColor = StatusDangerBg,
                              selectedLabelColor = StatusDanger,
                            ),
                          )
                        }
                      }
                    }
                  }
                }

                if (filtering.presets.isNotEmpty()) {
                  SentinelCard {
                    Text("Security Packs", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                    Spacer(Modifier.height(6.dp))
                    filtering.presets.forEach { preset ->
                      ToggleRow(
                        title = preset.name,
                        subtitle = "${preset.domainCount} domains",
                        checked = preset.active,
                        onCheckedChange = { onTogglePreset(mac, preset.id, it) },
                      )
                    }
                  }
                }

                SentinelCard {
                  Text("Block Domain for Device", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                      value = domainInput,
                      onValueChange = { domainInput = it },
                      modifier = Modifier.weight(1f),
                      singleLine = true,
                      placeholder = { Text("example.com") },
                      shape = RoundedCornerShape(10.dp),
                    )
                    Button(
                      onClick = {
                        if (domainInput.isNotBlank()) {
                          onBlockDomain(mac, domainInput)
                          domainInput = ""
                        }
                      },
                      shape = RoundedCornerShape(10.dp),
                      colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                    ) {
                      Text("Block", fontWeight = FontWeight.Bold)
                    }
                  }
                  if (filtering.deviceDomains.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    filtering.deviceDomains.forEach { dom ->
                      Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                      ) {
                        Text(dom, style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                        IconButton(onClick = { onUnblockDomain(mac, dom) }) {
                          Icon(Icons.Rounded.Delete, contentDescription = "Unblock", tint = StatusDanger, modifier = Modifier.size(18.dp))
                        }
                      }
                    }
                  }
                }
              }
            }

            2 -> {
              val sum = timeline?.summary
              if (sum != null) {
                Row(
                  modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  StatusPill("DNS: ${sum.dnsTotal} (${sum.dnsBlocked} blk)", AccentCyan, AccentCyanContainer)
                  StatusPill("Flows: ${sum.activeConnections}", StatusOk, StatusOkBg)
                  StatusPill("Alerts: ${sum.alertsOpen}", if (sum.alertsOpen > 0) StatusDanger else TextMuted, PanelAlt)
                  StatusPill("Syslog: ${sum.syslogCount}", TextMuted, PanelAlt)
                }
              }

              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                  onClick = { onExportTimeline(mac, "csv") },
                  contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                  shape = RoundedCornerShape(10.dp),
                ) {
                  Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(14.dp), tint = AccentCyan)
                  Spacer(Modifier.width(4.dp))
                  Text("Export CSV", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                }
                OutlinedButton(
                  onClick = { onExportTimeline(mac, "json") },
                  contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                  shape = RoundedCornerShape(10.dp),
                ) {
                  Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(14.dp), tint = AccentCyan)
                  Spacer(Modifier.width(4.dp))
                  Text("Export JSON", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                }
              }

              if (!timeline?.recentAlerts.isNullOrEmpty()) {
                SentinelCard {
                  Text("Recent Device Alerts", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  timeline.recentAlerts.take(8).forEach { a ->
                    Row(
                      modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                      verticalAlignment = Alignment.CenterVertically,
                      horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                      SeverityBadge(a.severity)
                      Text(a.title, style = MaterialTheme.typography.bodySmall, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                  }
                }
              }

              if (!timeline?.recentDns.isNullOrEmpty()) {
                SentinelCard {
                  Text("Recent DNS Queries", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  timeline.recentDns.take(20).forEach { d ->
                    Row(
                      modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp),
                      horizontalArrangement = Arrangement.SpaceBetween,
                      verticalAlignment = Alignment.CenterVertically,
                    ) {
                      Column(modifier = Modifier.weight(1f)) {
                        Text(d.domain, style = MaterialTheme.typography.bodySmall, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(formatShortTimestamp(d.ts), style = MaterialTheme.typography.labelSmall, color = TextMuted)
                      }
                      val blocked = d.status == "blocked"
                      StatusPill(
                        text = if (blocked) "BLOCKED" else d.qtype,
                        color = if (blocked) StatusDanger else TextMuted,
                        bgColor = if (blocked) StatusDangerBg else PanelAlt,
                      )
                    }
                    HorizontalDivider(color = BorderDark.copy(alpha = 0.5f))
                  }
                }
              }

              if (!timeline?.activeConnections.isNullOrEmpty()) {
                SentinelCard {
                  Text("Live Connections", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  timeline.activeConnections.take(15).forEach { c ->
                    Row(
                      modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp),
                      horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                      Text(
                        text = "${c.proto.uppercase()} ${c.dstIp}:${c.dstPort ?: 0}",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextPrimary,
                      )
                      Text(c.state, style = MaterialTheme.typography.labelSmall, color = TextMuted)
                    }
                  }
                }
              }

              if (!timeline?.recentSyslog.isNullOrEmpty()) {
                SentinelCard {
                  Text("Recent Device Syslog", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  timeline.recentSyslog.take(15).forEach { s ->
                    Column(modifier = Modifier.padding(vertical = 3.dp)) {
                      Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        SeverityBadge(s.severity)
                        Text(formatShortTimestamp(s.ts), style = MaterialTheme.typography.labelSmall, color = TextMuted)
                      }
                      Text(s.message, style = MaterialTheme.typography.bodySmall, color = TextPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    HorizontalDivider(color = BorderDark.copy(alpha = 0.5f))
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}

@Composable
private fun ToggleRow(
  title: String,
  checked: Boolean,
  subtitle: String? = null,
  onCheckedChange: (Boolean) -> Unit,
) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .padding(vertical = 4.dp),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.SpaceBetween,
  ) {
    Column(modifier = Modifier.weight(1f)) {
      Text(title, style = MaterialTheme.typography.bodyMedium, color = TextPrimary)
      if (!subtitle.isNullOrBlank()) {
        Text(subtitle, style = MaterialTheme.typography.bodySmall, color = TextMuted)
      }
    }
    Switch(
      checked = checked,
      onCheckedChange = onCheckedChange,
      colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
    )
  }
}
