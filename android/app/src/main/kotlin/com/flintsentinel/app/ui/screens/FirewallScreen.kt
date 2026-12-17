package com.flintsentinel.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.flintsentinel.app.data.CustomFirewallRulePayload
import com.flintsentinel.app.data.DeviceItem
import com.flintsentinel.app.data.FirewallRuleItem
import com.flintsentinel.app.data.FirewallRuleTemplate
import com.flintsentinel.app.ui.SentinelUiState
import com.flintsentinel.app.ui.components.EmptyStateCard
import com.flintsentinel.app.ui.components.OnlineDot
import com.flintsentinel.app.ui.components.SearchInput
import com.flintsentinel.app.ui.components.SectionHeader
import com.flintsentinel.app.ui.components.SentinelCard
import com.flintsentinel.app.ui.components.StatusPill
import com.flintsentinel.app.ui.components.formatBytes
import com.flintsentinel.app.ui.components.vpnBadgeColors
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.BgDark
import com.flintsentinel.app.ui.theme.PanelAlt
import com.flintsentinel.app.ui.theme.PanelDark
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.StatusDangerBg
import com.flintsentinel.app.ui.theme.StatusOk
import com.flintsentinel.app.ui.theme.StatusOkBg
import com.flintsentinel.app.ui.theme.StatusWarn
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FirewallScreen(
  state: SentinelUiState,
  onRefresh: () -> Unit,
  onSetGlobalVpnMode: (String) -> Unit,
  onSetDeviceVpnPolicy: (mac: String, policy: String) -> Unit,
  onDropDeviceVpn: (mac: String) -> Unit,
  onSyncPolicies: () -> Unit,
  onCreateCustomRule: (CustomFirewallRulePayload) -> Unit,
  onUpdateCustomRule: (sectionId: String, CustomFirewallRulePayload) -> Unit,
  onMoveCustomRule: (index: Int, delta: Int) -> Unit,
  onToggleRule: (sectionId: String, enabled: Boolean) -> Unit,
  onDeleteRule: (sectionId: String) -> Unit,
  onApplyTemplate: (FirewallRuleTemplate) -> Unit,
  onCreateCurfew: (name: String, start: String, stop: String, days: List<String>, mac: String) -> Unit,
  onBlockIp: (String) -> Unit,
  onUnblockIp: (String) -> Unit,
  onLoadRuleset: (source: String) -> Unit,
  onCopiedToast: (String) -> Unit,
) {
  var subTab by remember { mutableIntStateOf(0) }
  var showAddCurfew by remember { mutableStateOf(false) }
  var showRuleEditor by remember { mutableStateOf(false) }
  var editingRule by remember { mutableStateOf<FirewallRuleItem?>(null) }
  var ipInput by remember { mutableStateOf("") }
  var rulesetSearch by remember { mutableStateOf("") }
  var selectedTableId by remember { mutableStateOf("") }
  val context = LocalContext.current

  LaunchedEffect(subTab) {
    if (subTab == 4 && state.firewallRuleset == null && !state.isLoadingRuleset) {
      onLoadRuleset(state.rulesetSource)
    }
  }

  Column(modifier = Modifier.fillMaxSize()) {
    PrimaryScrollableTabRow(
      selectedTabIndex = subTab,
      containerColor = PanelDark,
      contentColor = AccentCyan,
      edgePadding = 8.dp,
    ) {
      listOf("VPN Policy", "Curfews", "Rules", "Blocked IPs", "Ruleset").forEachIndexed { idx, label ->
        Tab(
          selected = subTab == idx,
          onClick = { subTab = idx },
          text = { Text(label, style = MaterialTheme.typography.labelMedium, maxLines = 1) },
        )
      }
    }

    PullToRefreshBox(
      isRefreshing = state.isRefreshing || (subTab == 4 && state.isLoadingRuleset),
      onRefresh = { if (subTab == 4) onLoadRuleset(state.rulesetSource) else onRefresh() },
      modifier = Modifier.fillMaxSize(),
    ) {
      LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        when (subTab) {
          0 -> {
            val policies = state.firewallPolicies
            val mode = policies?.defaultVpnMode ?: "allow"
            item {
              SentinelCard {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Column(modifier = Modifier.weight(1f)) {
                    Text("Global VPN Mode", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                    Text("Default policy for devices set to Inherit", style = MaterialTheme.typography.bodySmall, color = TextMuted)
                  }
                  OutlinedButton(
                    onClick = onSyncPolicies,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    shape = RoundedCornerShape(10.dp),
                  ) {
                    Icon(Icons.Rounded.Sync, contentDescription = null, modifier = Modifier.size(16.dp), tint = AccentCyan)
                    Spacer(Modifier.width(4.dp))
                    Text("Sync", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                  }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                  modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  listOf(
                    "allow" to "Allow Default",
                    "deny" to "Deny Default",
                    "deny_strict" to "Strict Deny",
                  ).forEach { (key, label) ->
                    FilterChip(
                      selected = mode == key,
                      onClick = { onSetGlobalVpnMode(key) },
                      label = { Text(label) },
                      colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = if (key == "allow") StatusOkBg else StatusDangerBg,
                        selectedLabelColor = if (key == "allow") StatusOk else StatusDanger,
                      ),
                    )
                  }
                }
              }
            }

            val vpnDevices = policies?.devices.orEmpty()
            if (vpnDevices.isEmpty()) {
              item {
                EmptyStateCard(
                  title = "No devices loaded",
                  subtitle = "Pull down to fetch per-device VPN policy status from Flint 3.",
                )
              }
            } else {
              items(vpnDevices, key = { it.mac }) { dev ->
                VpnDeviceCard(
                  device = dev,
                  onSelectPolicy = { onSetDeviceVpnPolicy(dev.mac, it) },
                  onDropTunnel = { onDropDeviceVpn(dev.mac) },
                )
              }
            }
          }

          1 -> {
            val curfews = state.firewallRules?.scheduledRules.orEmpty()
            item {
              SectionHeader(
                title = "Scheduled Internet Curfews",
                subtitle = "Runs natively in Flint 3 kernel (fw4)",
                action = {
                  Button(
                    onClick = { showAddCurfew = true },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                  ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Add Curfew", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
                  }
                },
              )
            }
            if (curfews.isEmpty()) {
              item {
                EmptyStateCard(
                  title = "No curfews configured",
                  subtitle = "Tap Add Curfew to schedule bedtime or device-specific internet pauses.",
                )
              }
            } else {
              items(curfews, key = { it.id }) { rule ->
                FirewallRuleCard(
                  rule = rule,
                  onToggle = { onToggleRule(rule.id, it) },
                  onDelete = { onDeleteRule(rule.id) },
                )
              }
            }
          }

          2 -> {
            val customRules = state.firewallRules?.customRules.orEmpty()
            val templates = state.firewallRules?.templates.orEmpty()
            item {
              SectionHeader(
                title = "Custom Firewall Rules",
                subtitle = "${customRules.size} OpenWrt fw4 rule(s) in priority order",
                action = {
                  Button(
                    onClick = {
                      editingRule = null
                      showRuleEditor = true
                    },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                  ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("New Rule", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
                  }
                },
              )
            }
            if (customRules.isEmpty()) {
              item {
                EmptyStateCard(
                  title = "No custom rules yet",
                  subtitle = "Tap New Rule above or apply a quick security template below.",
                )
              }
            } else {
              itemsIndexed(customRules, key = { _, r -> r.id }) { idx, rule ->
                FirewallRuleCard(
                  rule = rule,
                  canMoveUp = idx > 0,
                  canMoveDown = idx < customRules.lastIndex,
                  onMoveUp = { onMoveCustomRule(idx, -1) },
                  onMoveDown = { onMoveCustomRule(idx, 1) },
                  onEdit = {
                    editingRule = rule
                    showRuleEditor = true
                  },
                  onToggle = { onToggleRule(rule.id, it) },
                  onDelete = { onDeleteRule(rule.id) },
                )
              }
            }

            if (templates.isNotEmpty()) {
              item {
                Spacer(Modifier.height(6.dp))
                SectionHeader(title = "Quick Security Templates", subtitle = "One-tap OpenWrt fw4 rules")
              }
              items(templates, key = { it.id }) { tpl ->
                SentinelCard {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                  ) {
                    Column(modifier = Modifier.weight(1f)) {
                      Text(tpl.name, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                      Spacer(Modifier.height(2.dp))
                      Text(tpl.description, style = MaterialTheme.typography.bodySmall, color = TextMuted)
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                      onClick = { onApplyTemplate(tpl) },
                      contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                      shape = RoundedCornerShape(10.dp),
                    ) {
                      Text("Apply", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                    }
                  }
                }
              }
            }
          }

          3 -> {
            item {
              SentinelCard {
                Text("Block Remote IP on Flint 3", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                Spacer(Modifier.height(8.dp))
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  OutlinedTextField(
                    value = ipInput,
                    onValueChange = { ipInput = it },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    placeholder = { Text("e.g. 185.220.101.4") },
                    shape = RoundedCornerShape(10.dp),
                  )
                  Button(
                    onClick = {
                      if (ipInput.isNotBlank()) {
                        onBlockIp(ipInput)
                        ipInput = ""
                      }
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = StatusDanger, contentColor = BgDark),
                  ) {
                    Text("Block", fontWeight = FontWeight.Bold)
                  }
                }
              }
            }
            if (state.blockedIps.isEmpty()) {
              item {
                EmptyStateCard(
                  title = "No manually blocked IPs",
                  subtitle = "Any IP you block manually or from Live Connections will appear here.",
                )
              }
            } else {
              items(state.blockedIps, key = { it.ip }) { item ->
                SentinelCard {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Column {
                      Text(item.ip, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                      Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (item.activeOnRouter) StatusPill("Active on Router", StatusDanger, StatusDangerBg)
                        if (item.persisted) StatusPill("Auto-Restore", AccentCyan, AccentCyanContainer)
                      }
                    }
                    TextButton(onClick = { onUnblockIp(item.ip) }) {
                      Text("Unblock", color = StatusOk)
                    }
                  }
                }
              }
            }
          }

          4 -> {
            val ruleset = state.firewallRuleset
            item {
              SentinelCard {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Column(modifier = Modifier.weight(1f)) {
                    Text("Flint 3 Firewall Ruleset Viewer", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                    Text(
                      ruleset?.command?.ifBlank { "Live nftables & persistent UCI firewall" } ?: "Live nftables & persistent UCI firewall",
                      style = MaterialTheme.typography.bodySmall,
                      color = TextMuted,
                    )
                  }
                  if (ruleset != null && ruleset.raw.isNotBlank()) {
                    OutlinedButton(
                      onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val textToCopy = if (selectedTableId.isNotBlank()) {
                          ruleset.tables.firstOrNull { it.id == selectedTableId }?.text ?: ruleset.raw
                        } else {
                          ruleset.raw
                        }
                        cm.setPrimaryClip(ClipData.newPlainText("Flint Sentinel Ruleset", textToCopy))
                        onCopiedToast("Ruleset copied to clipboard")
                      },
                      contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                      shape = RoundedCornerShape(10.dp),
                    ) {
                      Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp), tint = AccentCyan)
                      Spacer(Modifier.width(4.dp))
                      Text("Copy", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                    }
                  }
                }
                Spacer(Modifier.height(8.dp))
                Row(
                  modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                  horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                  listOf(
                    "nft_compact" to "nftables Compact",
                    "nft_full" to "nftables Full",
                    "uci" to "/etc/config/firewall",
                  ).forEach { (src, label) ->
                    FilterChip(
                      selected = state.rulesetSource == src,
                      onClick = {
                        selectedTableId = ""
                        onLoadRuleset(src)
                      },
                      label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                      colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AccentCyanContainer,
                        selectedLabelColor = AccentCyan,
                      ),
                    )
                  }
                }
                if (ruleset != null && ruleset.tables.isNotEmpty()) {
                  Spacer(Modifier.height(6.dp))
                  Row(
                    modifier = Modifier
                      .fillMaxWidth()
                      .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                  ) {
                    FilterChip(
                      selected = selectedTableId.isEmpty(),
                      onClick = { selectedTableId = "" },
                      label = { Text("All (${ruleset.lineCount} lines)", style = MaterialTheme.typography.labelSmall) },
                    )
                    ruleset.tables.forEach { tbl ->
                      FilterChip(
                        selected = selectedTableId == tbl.id,
                        onClick = { selectedTableId = tbl.id },
                        label = { Text("${tbl.id} (${tbl.rules}r/${tbl.sets}s)", style = MaterialTheme.typography.labelSmall) },
                      )
                    }
                  }
                }
                Spacer(Modifier.height(8.dp))
                SearchInput(
                  value = rulesetSearch,
                  onValueChange = { rulesetSearch = it },
                  placeholder = "Search ruleset lines (e.g. flint_sentinel, drop, 853)...",
                )
              }
            }

            if (state.isLoadingRuleset && ruleset == null) {
              item {
                Row(
                  modifier = Modifier
                    .fillMaxWidth()
                    .padding(24.dp),
                  horizontalArrangement = Arrangement.Center,
                ) {
                  CircularProgressIndicator(color = AccentCyan)
                }
              }
            } else if (ruleset == null || !ruleset.ok) {
              item {
                EmptyStateCard(
                  title = "Ruleset unavailable",
                  subtitle = ruleset?.error?.ifBlank { "Pull down to fetch from Flint 3." } ?: "Pull down to fetch.",
                )
              }
            } else {
              val sourceText = if (selectedTableId.isNotBlank()) {
                ruleset.tables.firstOrNull { it.id == selectedTableId }?.text ?: ruleset.raw
              } else {
                ruleset.raw
              }
              val allLines = sourceText.lines()
              val displayText = if (rulesetSearch.isBlank()) {
                allLines.take(400).joinToString("\n") +
                  if (allLines.size > 400) "\n\n... (${allLines.size - 400} more lines — filter by table or search to narrow)" else ""
              } else {
                val q = rulesetSearch.trim()
                val matched = allLines.mapIndexedNotNull { idx, line ->
                  if (line.contains(q, ignoreCase = true)) "${idx + 1}: $line" else null
                }
                if (matched.isEmpty()) "No lines matched '$q'."
                else matched.take(300).joinToString("\n")
              }

              item {
                SentinelCard(containerColor = PanelAlt) {
                  Text(
                    text = displayText,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                    color = TextPrimary,
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                  )
                }
              }
            }
          }
        }
        item { Spacer(Modifier.height(16.dp)) }
      }
    }
  }

  if (showAddCurfew) {
    AddCurfewDialog(
      devices = state.firewallRules?.devices ?: state.devices,
      onDismiss = { showAddCurfew = false },
      onCreate = { name, start, stop, days, mac ->
        onCreateCurfew(name, start, stop, days, mac)
        showAddCurfew = false
      },
    )
  }

  if (showRuleEditor) {
    CustomRuleEditorDialog(
      existing = editingRule,
      devices = state.firewallRules?.devices ?: state.devices,
      onDismiss = { showRuleEditor = false },
      onSave = { payload ->
        val edit = editingRule
        if (edit != null) {
          onUpdateCustomRule(edit.id, payload)
        } else {
          onCreateCustomRule(payload)
        }
        showRuleEditor = false
      },
    )
  }
}

@Composable
private fun VpnDeviceCard(
  device: DeviceItem,
  onSelectPolicy: (String) -> Unit,
  onDropTunnel: () -> Unit,
) {
  val (effLabel, effFg, effBg) = vpnBadgeColors(device.effectiveVpn)
  SentinelCard {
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
          Text(device.ip.ifBlank { device.mac }, style = MaterialTheme.typography.bodySmall, color = TextMuted)
        }
      }
      StatusPill(effLabel, effFg, effBg)
    }

    if (device.activeVpnTunnels.isNotEmpty()) {
      Spacer(Modifier.height(6.dp))
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(
          text = "Active: ${device.activeVpnTunnels.joinToString(", ")}",
          style = MaterialTheme.typography.labelSmall,
          color = StatusWarn,
          modifier = Modifier.weight(1f),
          maxLines = 2,
        )
        TextButton(onClick = onDropTunnel) {
          Icon(Icons.Rounded.VpnLock, contentDescription = null, modifier = Modifier.size(16.dp), tint = StatusDanger)
          Spacer(Modifier.width(4.dp))
          Text("Drop", color = StatusDanger)
        }
      }
    }

    Spacer(Modifier.height(8.dp))
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .horizontalScroll(rememberScrollState()),
      horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
      listOf("inherit" to "Inherit", "allow" to "Allow", "block" to "Block", "block_strict" to "Strict").forEach { (key, label) ->
        FilterChip(
          selected = device.vpnPolicy == key,
          onClick = { onSelectPolicy(key) },
          label = { Text(label, style = MaterialTheme.typography.labelSmall) },
        )
      }
    }
  }
}

@Composable
private fun FirewallRuleCard(
  rule: FirewallRuleItem,
  canMoveUp: Boolean = false,
  canMoveDown: Boolean = false,
  onMoveUp: (() -> Unit)? = null,
  onMoveDown: (() -> Unit)? = null,
  onEdit: (() -> Unit)? = null,
  onToggle: (Boolean) -> Unit,
  onDelete: () -> Unit,
) {
  SentinelCard {
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Column(modifier = Modifier.weight(1f)) {
        Text(rule.name.ifBlank { rule.id }, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
        val details = buildString {
          append("${rule.src} → ${rule.dest.ifBlank { "router" }}")
          if (rule.proto.isNotBlank() && rule.proto != "all") append(" • ${rule.proto}")
          if (rule.destPort.isNotBlank()) append(":${rule.destPort}")
          if (rule.srcMacs.isNotEmpty()) append(" • ${rule.srcMacs.size} device(s)")
          if (rule.startTime.isNotBlank() && rule.stopTime.isNotBlank()) {
            append(" • ${rule.startTime}–${rule.stopTime}")
          }
          if (rule.weekdays.isNotBlank()) append(" (${rule.weekdays})")
        }
        Text(details, style = MaterialTheme.typography.bodySmall, color = TextMuted)
      }
      Switch(
        checked = rule.enabled,
        onCheckedChange = onToggle,
        colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
      )
    }
    Spacer(Modifier.height(6.dp))
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        StatusPill(
          text = rule.target.ifBlank { "RULE" },
          color = if (rule.target.equals("ACCEPT", true)) StatusOk else StatusDanger,
          bgColor = if (rule.target.equals("ACCEPT", true)) StatusOkBg else StatusDangerBg,
        )
        StatusPill(
          text = "${rule.hitPackets} pkts (${formatBytes(rule.hitBytes)})",
          color = TextMuted,
          bgColor = PanelAlt,
        )
      }
      Row(verticalAlignment = Alignment.CenterVertically) {
        if (onMoveUp != null) {
          IconButton(onClick = onMoveUp, enabled = canMoveUp, modifier = Modifier.size(32.dp)) {
            Icon(
              Icons.Rounded.ArrowUpward,
              contentDescription = "Move up",
              tint = if (canMoveUp) AccentCyan else TextMuted.copy(alpha = 0.35f),
              modifier = Modifier.size(18.dp),
            )
          }
        }
        if (onMoveDown != null) {
          IconButton(onClick = onMoveDown, enabled = canMoveDown, modifier = Modifier.size(32.dp)) {
            Icon(
              Icons.Rounded.ArrowDownward,
              contentDescription = "Move down",
              tint = if (canMoveDown) AccentCyan else TextMuted.copy(alpha = 0.35f),
              modifier = Modifier.size(18.dp),
            )
          }
        }
        if (onEdit != null) {
          IconButton(onClick = onEdit, modifier = Modifier.size(32.dp)) {
            Icon(Icons.Rounded.Edit, contentDescription = "Edit rule", tint = AccentCyan, modifier = Modifier.size(18.dp))
          }
        }
        IconButton(onClick = onDelete, modifier = Modifier.size(32.dp)) {
          Icon(Icons.Rounded.Delete, contentDescription = "Delete rule", tint = StatusDanger, modifier = Modifier.size(18.dp))
        }
      }
    }
  }
}

@Composable
private fun CustomRuleEditorDialog(
  existing: FirewallRuleItem?,
  devices: List<DeviceItem>,
  onDismiss: () -> Unit,
  onSave: (CustomFirewallRulePayload) -> Unit,
) {
  var name by remember { mutableStateOf(existing?.name.orEmpty()) }
  var src by remember { mutableStateOf(existing?.src?.ifBlank { "lan" } ?: "lan") }
  var dest by remember { mutableStateOf(existing?.dest ?: "wan") }
  var target by remember { mutableStateOf(existing?.target?.ifBlank { "REJECT" } ?: "REJECT") }
  var proto by remember { mutableStateOf(existing?.proto?.ifBlank { "tcp udp" } ?: "tcp udp") }
  var srcIp by remember { mutableStateOf(existing?.srcIp.orEmpty()) }
  var destIp by remember { mutableStateOf(existing?.destIp.orEmpty()) }
  var destPort by remember { mutableStateOf(existing?.destPort.orEmpty()) }
  var selectedMacs by remember { mutableStateOf(existing?.srcMacs?.toSet() ?: emptySet()) }
  var logEnabled by remember { mutableStateOf(existing?.log ?: true) }

  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = PanelDark,
    title = { Text(if (existing != null) "Edit Firewall Rule" else "New OpenWrt fw4 Rule", color = TextPrimary) },
    text = {
      Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        OutlinedTextField(
          value = name,
          onValueChange = { name = it },
          label = { Text("Rule Name") },
          placeholder = { Text("Block Outbound SSH") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
        Text("Action", style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
          listOf("REJECT", "DROP", "ACCEPT").forEach { act ->
            FilterChip(
              selected = target.equals(act, ignoreCase = true),
              onClick = { target = act },
              label = { Text(act, style = MaterialTheme.typography.labelSmall) },
            )
          }
        }
        Text("Source → Destination Zone", style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          listOf("lan" to "wan", "lan" to "router", "wan" to "lan", "guest" to "wan").forEach { (s, d) ->
            FilterChip(
              selected = src == s && dest == d,
              onClick = {
                src = s
                dest = d
              },
              label = { Text("$s → $d", style = MaterialTheme.typography.labelSmall) },
            )
          }
        }
        Text("Protocol", style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          listOf("tcp udp", "tcp", "udp", "icmp", "all").forEach { p ->
            FilterChip(
              selected = proto == p,
              onClick = { proto = p },
              label = { Text(p.uppercase(), style = MaterialTheme.typography.labelSmall) },
            )
          }
        }
        OutlinedTextField(
          value = destPort,
          onValueChange = { destPort = it },
          label = { Text("Dest Port(s) (optional)") },
          placeholder = { Text("e.g. 22 or 6881-6889") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          OutlinedTextField(
            value = srcIp,
            onValueChange = { srcIp = it },
            label = { Text("Src IP") },
            singleLine = true,
            modifier = Modifier.weight(1f),
          )
          OutlinedTextField(
            value = destIp,
            onValueChange = { destIp = it },
            label = { Text("Dst IP") },
            singleLine = true,
            modifier = Modifier.weight(1f),
          )
        }
        Text("Limit to Source Devices (optional)", style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          devices.filter { !it.isSentinelHost }.take(14).forEach { dev ->
            val picked = dev.mac in selectedMacs
            FilterChip(
              selected = picked,
              onClick = {
                selectedMacs = if (picked) selectedMacs - dev.mac else selectedMacs + dev.mac
              },
              label = { Text(dev.displayName.ifBlank { dev.ip }, maxLines = 1, style = MaterialTheme.typography.labelSmall) },
            )
          }
        }
        Row(
          modifier = Modifier.fillMaxWidth(),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Text("Log matched packets to Syslog", style = MaterialTheme.typography.bodySmall, color = TextPrimary)
          Switch(checked = logEnabled, onCheckedChange = { logEnabled = it })
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          if (name.isNotBlank()) {
            onSave(
              CustomFirewallRulePayload(
                name = name.trim(),
                src = src,
                dest = dest,
                target = target,
                proto = proto,
                srcIp = srcIp.trim(),
                srcMacs = selectedMacs.toList(),
                destIp = destIp.trim(),
                destPort = destPort.trim(),
                log = logEnabled,
                enabled = existing?.enabled ?: true,
              ),
            )
          }
        },
        enabled = name.isNotBlank(),
        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
      ) {
        Text(if (existing != null) "Save Changes" else "Create Rule", fontWeight = FontWeight.Bold)
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel", color = TextMuted) }
    },
  )
}

@Composable
private fun AddCurfewDialog(
  devices: List<DeviceItem>,
  onDismiss: () -> Unit,
  onCreate: (name: String, start: String, stop: String, days: List<String>, mac: String) -> Unit,
) {
  var name by remember { mutableStateOf("School Night Curfew") }
  var startTime by remember { mutableStateOf("22:00") }
  var stopTime by remember { mutableStateOf("06:30") }
  var selectedDays by remember { mutableStateOf(setOf("Sun", "Mon", "Tue", "Wed", "Thu")) }
  var selectedMac by remember { mutableStateOf("") }

  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = PanelDark,
    title = { Text("New Scheduled Curfew", color = TextPrimary) },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          OutlinedButton(
            onClick = {
              name = "School Night Curfew"
              startTime = "22:00"
              stopTime = "06:30"
              selectedDays = setOf("Sun", "Mon", "Tue", "Wed", "Thu")
            },
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
          ) { Text("School Night", style = MaterialTheme.typography.labelSmall) }
          OutlinedButton(
            onClick = {
              name = "Weekend Curfew"
              startTime = "23:30"
              stopTime = "07:00"
              selectedDays = setOf("Fri", "Sat")
            },
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
          ) { Text("Weekend", style = MaterialTheme.typography.labelSmall) }
        }

        OutlinedTextField(
          value = name,
          onValueChange = { name = it },
          label = { Text("Curfew Name") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          OutlinedTextField(
            value = startTime,
            onValueChange = { startTime = it },
            label = { Text("Start (HH:MM)") },
            singleLine = true,
            modifier = Modifier.weight(1f),
          )
          OutlinedTextField(
            value = stopTime,
            onValueChange = { stopTime = it },
            label = { Text("Stop (HH:MM)") },
            singleLine = true,
            modifier = Modifier.weight(1f),
          )
        }
        Text("Weekdays", style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
          listOf("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun").forEach { d ->
            FilterChip(
              selected = d in selectedDays,
              onClick = {
                selectedDays = if (d in selectedDays) selectedDays - d else selectedDays + d
              },
              label = { Text(d, style = MaterialTheme.typography.labelSmall) },
            )
          }
        }
        Text("Target Device (optional)", style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Row(
          modifier = Modifier.horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          FilterChip(
            selected = selectedMac.isEmpty(),
            onClick = { selectedMac = "" },
            label = { Text("All LAN") },
          )
          devices.filter { !it.isSentinelHost }.take(12).forEach { dev ->
            FilterChip(
              selected = selectedMac == dev.mac,
              onClick = { selectedMac = dev.mac },
              label = { Text(dev.displayName.ifBlank { dev.ip }, maxLines = 1) },
            )
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          if (name.isNotBlank() && selectedDays.isNotEmpty()) {
            onCreate(name, startTime, stopTime, selectedDays.toList(), selectedMac)
          }
        },
        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
      ) {
        Text("Save Curfew", fontWeight = FontWeight.Bold)
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel", color = TextMuted) }
    },
  )
}
