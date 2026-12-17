package com.flintsentinel.app.ui.screens

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.MyLocation
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.flintsentinel.app.data.AttackMapResponse
import com.flintsentinel.app.data.AttackOriginItem
import com.flintsentinel.app.ui.SentinelUiState
import com.flintsentinel.app.ui.components.EmptyStateCard
import com.flintsentinel.app.ui.components.SearchInput
import com.flintsentinel.app.ui.components.SectionHeader
import com.flintsentinel.app.ui.components.SentinelCard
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
import kotlin.math.abs

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecurityScreen(
  state: SentinelUiState,
  onRefresh: () -> Unit,
  onDnsFilterChange: (search: String?, blockedOnly: Boolean?) -> Unit,
  onBlockDomain: (String) -> Unit,
  onUnblockDomain: (String) -> Unit,
  onToggleAntiBypass: (ruleId: String, enabled: Boolean) -> Unit,
  onRefreshThreatFeeds: () -> Unit,
  onToggleThreatFeed: (feedId: String, enabled: Boolean?, enforceIps: Boolean?) -> Unit,
  onSyncThreatIps: () -> Unit,
  onClearThreatIps: () -> Unit,
  onLookupThreat: (String) -> Unit,
  onLoadAttackMap: (scope: String, window: String) -> Unit,
  onUpdateAttackMapHome: (autoDetect: Boolean, lat: Double?, lon: Double?, label: String) -> Unit,
  onBlockAttackerIp: (String) -> Unit,
) {
  var subTab by remember { mutableIntStateOf(0) }
  var domainInput by remember { mutableStateOf("") }
  var lookupQuery by remember { mutableStateOf("") }
  var showHomeDialog by remember { mutableStateOf(false) }
  var selectedAttacker by remember { mutableStateOf<AttackOriginItem?>(null) }

  LaunchedEffect(subTab) {
    if (subTab == 3 && state.attackMap == null && !state.isLoadingAttackMap) {
      onLoadAttackMap(state.attackMapScope, state.attackMapWindow)
    }
  }

  Column(modifier = Modifier.fillMaxSize()) {
    PrimaryScrollableTabRow(
      selectedTabIndex = subTab,
      containerColor = PanelDark,
      contentColor = AccentCyan,
      edgePadding = 8.dp,
    ) {
      listOf("DNS Log", "Anti-Bypass", "Threat IPS", "Attack Map").forEachIndexed { idx, label ->
        Tab(
          selected = subTab == idx,
          onClick = { subTab = idx },
          text = { Text(label, style = MaterialTheme.typography.labelMedium, maxLines = 1) },
        )
      }
    }

    PullToRefreshBox(
      isRefreshing = state.isRefreshing || (subTab == 3 && state.isLoadingAttackMap),
      onRefresh = { if (subTab == 3) onLoadAttackMap(state.attackMapScope, state.attackMapWindow) else onRefresh() },
      modifier = Modifier.fillMaxSize(),
    ) {
      LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        when (subTab) {
          0 -> {
            item {
              SearchInput(
                value = state.dnsSearch,
                onValueChange = { onDnsFilterChange(it, null) },
                placeholder = "Search domain or client...",
              )
              Spacer(Modifier.height(8.dp))
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
              ) {
                FilterChip(
                  selected = state.dnsBlockedOnly,
                  onClick = { onDnsFilterChange(null, !state.dnsBlockedOnly) },
                  label = { Text("Blocked Only") },
                  colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = StatusDangerBg,
                    selectedLabelColor = StatusDanger,
                  ),
                )
              }
            }

            if (state.dnsEvents.isEmpty()) {
              item {
                EmptyStateCard(
                  title = "No DNS queries found",
                  subtitle = "Pull down to refresh AdGuard Home query log.",
                )
              }
            } else {
              items(state.dnsEvents, key = { "${it.id}_${it.ts}_${it.domain}" }) { ev ->
                val isBlocked = ev.status == "blocked"
                SentinelCard {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Column(modifier = Modifier.weight(1f)) {
                      Text(
                        text = ev.domain,
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                      )
                      Text(
                        text = "${ev.deviceName.ifBlank { ev.clientIp }} • ${ev.qtype} • ${formatShortTimestamp(ev.ts)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                      )
                    }
                    Spacer(Modifier.width(8.dp))
                    if (isBlocked) {
                      TextButton(onClick = { onUnblockDomain(ev.domain) }) {
                        Text("Unblock", color = StatusOk, style = MaterialTheme.typography.labelSmall)
                      }
                    } else {
                      TextButton(onClick = { onBlockDomain(ev.domain) }) {
                        Text("Block", color = StatusDanger, style = MaterialTheme.typography.labelSmall)
                      }
                    }
                  }
                  if (isBlocked && ev.reason.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    StatusPill(text = "BLOCKED • ${ev.reason}", color = StatusDanger, bgColor = StatusDangerBg)
                  }
                }
              }
            }
          }

          1 -> {
            val ab = state.antiBypass
            item {
              SectionHeader(
                title = "Router DNS Anti-Bypass (fw4)",
                subtitle = if (ab != null && ab.ok) "AdGuard target port :${ab.targetDnsPort} • ${ab.dohIpCount} DoH IPs" else "Native OpenWrt DNS leak protection",
              )
            }
            if (ab == null || !ab.ok) {
              item {
                EmptyStateCard(
                  title = "Anti-bypass status unavailable",
                  subtitle = ab?.error?.ifBlank { "Pull down to query Flint 3 firewall." } ?: "Loading...",
                )
              }
            } else {
              items(ab.rules, key = { it.id }) { rule ->
                SentinelCard {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Column(modifier = Modifier.weight(1f)) {
                      Text(rule.name, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                      Spacer(Modifier.height(2.dp))
                      Text(rule.description, style = MaterialTheme.typography.bodySmall, color = TextMuted)
                    }
                    Spacer(Modifier.width(10.dp))
                    Switch(
                      checked = rule.active,
                      onCheckedChange = { onToggleAntiBypass(rule.id, it) },
                      colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = StatusOk),
                    )
                  }
                }
              }
            }

            item {
              Spacer(Modifier.height(6.dp))
              SentinelCard {
                Text("Global AdGuard Blocklist Rule", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                Spacer(Modifier.height(8.dp))
                Row(
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    placeholder = { Text("domain-to-block.com") },
                    shape = RoundedCornerShape(10.dp),
                  )
                  Button(
                    onClick = {
                      if (domainInput.isNotBlank()) {
                        onBlockDomain(domainInput)
                        domainInput = ""
                      }
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                  ) {
                    Text("Block", fontWeight = FontWeight.Bold)
                  }
                }
                if (state.dnsUserRules.isNotEmpty()) {
                  Spacer(Modifier.height(10.dp))
                  Text("Active Custom Rules (${state.dnsUserRules.size})", style = MaterialTheme.typography.labelMedium, color = TextMuted)
                  Spacer(Modifier.height(4.dp))
                  state.dnsUserRules.take(25).forEach { rawRule ->
                    val cleaned = rawRule.removePrefix("||").substringBefore("^")
                    Row(
                      modifier = Modifier.fillMaxWidth(),
                      verticalAlignment = Alignment.CenterVertically,
                      horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                      Text(rawRule, style = MaterialTheme.typography.bodySmall, color = TextPrimary, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                      IconButton(onClick = { onUnblockDomain(cleaned) }) {
                        Icon(Icons.Rounded.Delete, contentDescription = "Remove", tint = StatusDanger, modifier = Modifier.size(18.dp))
                      }
                    }
                  }
                }
              }
            }
          }

          2 -> {
            val ti = state.threatIntel
            item {
              SentinelCard {
                Text("Threat Intelligence & Router IPS", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  StatusPill("IPs: ${ti?.summary?.loadedIpEntries ?: 0}", AccentCyan, AccentCyanContainer)
                  StatusPill("Domains: ${ti?.summary?.loadedDomainEntries ?: 0}", AccentCyan, AccentCyanContainer)
                  StatusPill(
                    "Router IPS: ${ti?.summary?.routerEnforcedIps ?: 0}",
                    if ((ti?.summary?.routerEnforcedIps ?: 0) > 0) StatusOk else StatusWarn,
                    if ((ti?.summary?.routerEnforcedIps ?: 0) > 0) StatusOkBg else StatusWarnBg,
                  )
                }
                Spacer(Modifier.height(12.dp))
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  OutlinedButton(
                    onClick = onRefreshThreatFeeds,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                  ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp), tint = AccentCyan)
                    Spacer(Modifier.width(4.dp))
                    Text("Update Feeds", color = AccentCyan, style = MaterialTheme.typography.labelMedium)
                  }
                  Button(
                    onClick = onSyncThreatIps,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                  ) {
                    Icon(Icons.Rounded.Shield, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Sync to Router", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
                  }
                }
                if ((ti?.summary?.routerEnforcedIps ?: 0) > 0) {
                  Spacer(Modifier.height(6.dp))
                  TextButton(onClick = onClearThreatIps) {
                    Text("Clear Router Threat IPS Set", color = StatusDanger, style = MaterialTheme.typography.labelSmall)
                  }
                }
              }
            }

            item {
              SentinelCard {
                Text("Check IP or Domain Reputation", style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                  OutlinedTextField(
                    value = lookupQuery,
                    onValueChange = { lookupQuery = it },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    placeholder = { Text("IP or domain...") },
                    shape = RoundedCornerShape(10.dp),
                  )
                  Button(
                    onClick = { onLookupThreat(lookupQuery) },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
                  ) {
                    Icon(Icons.Rounded.Search, contentDescription = "Lookup")
                  }
                }
                val res = state.threatLookup
                if (res != null) {
                  Spacer(Modifier.height(8.dp))
                  if (res.matched) {
                    val feeds = (res.ipFeeds + res.domainFeeds).joinToString(", ")
                    StatusPill("MATCHED: $feeds", StatusDanger, StatusDangerBg)
                  } else {
                    StatusPill("${res.query} not listed in loaded feeds", StatusOk, StatusOkBg)
                  }
                }
              }
            }

            val feeds = ti?.feeds.orEmpty()
            items(feeds, key = { it.id }) { feed ->
              SentinelCard {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                  Column(modifier = Modifier.weight(1f)) {
                    Text(feed.name, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                    Text("${feed.kind.uppercase()} • ${feed.entryCount} entries", style = MaterialTheme.typography.bodySmall, color = TextMuted)
                  }
                  Switch(
                    checked = feed.enabled,
                    onCheckedChange = { onToggleThreatFeed(feed.id, it, null) },
                    colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
                  )
                }
                if (feed.kind.equals("ip", ignoreCase = true)) {
                  Spacer(Modifier.height(6.dp))
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                  ) {
                    Text("Enforce in Router IPS (nftables)", style = MaterialTheme.typography.bodySmall, color = TextMuted)
                    Switch(
                      checked = feed.enforceIps,
                      onCheckedChange = { onToggleThreatFeed(feed.id, null, it) },
                      colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = StatusDanger),
                    )
                  }
                }
              }
            }
          }

          3 -> {
            val map = state.attackMap
            item {
              SentinelCard {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Column(modifier = Modifier.weight(1f)) {
                    Text("Live Blocked Attacks Map", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                    val homeLabel = map?.home?.let { h ->
                      if (h.detected) "Home: ${h.label.ifBlank { "${h.city} ${h.countryCode}".trim() }}" else "Home: Auto-detecting..."
                    } ?: "Geolocated blocked WAN & IPS hits"
                    Text(homeLabel, style = MaterialTheme.typography.bodySmall, color = TextMuted)
                  }
                  OutlinedButton(
                    onClick = { showHomeDialog = true },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    shape = RoundedCornerShape(10.dp),
                  ) {
                    Icon(Icons.Rounded.MyLocation, contentDescription = null, modifier = Modifier.size(14.dp), tint = AccentCyan)
                    Spacer(Modifier.width(4.dp))
                    Text("Home", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                  }
                }

                Spacer(Modifier.height(8.dp))
                Row(
                  modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                  horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                  listOf("ips" to "IPS Blocks", "all_wan" to "All WAN Drops").forEach { (sc, label) ->
                    FilterChip(
                      selected = state.attackMapScope == sc,
                      onClick = { onLoadAttackMap(sc, state.attackMapWindow) },
                      label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                      colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = StatusDangerBg,
                        selectedLabelColor = StatusDanger,
                      ),
                    )
                  }
                  listOf("1h", "6h", "24h", "7d", "all").forEach { win ->
                    FilterChip(
                      selected = state.attackMapWindow == win,
                      onClick = { onLoadAttackMap(state.attackMapScope, win) },
                      label = { Text(win.uppercase(), style = MaterialTheme.typography.labelSmall) },
                      colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AccentCyanContainer,
                        selectedLabelColor = AccentCyan,
                      ),
                    )
                  }
                }

                Spacer(Modifier.height(10.dp))
                if (state.isLoadingAttackMap && map == null) {
                  Box(
                    modifier = Modifier
                      .fillMaxWidth()
                      .height(190.dp),
                    contentAlignment = Alignment.Center,
                  ) {
                    CircularProgressIndicator(color = AccentCyan)
                  }
                } else {
                  AttackMapCanvas(map = map)
                }

                if (map != null) {
                  Spacer(Modifier.height(10.dp))
                  Row(
                    modifier = Modifier
                      .fillMaxWidth()
                      .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                  ) {
                    StatusPill("Hits: ${map.summary.totalHits}", StatusDanger, StatusDangerBg)
                    StatusPill("IPs: ${map.summary.totalUniqueIps}", AccentCyan, AccentCyanContainer)
                    StatusPill("Countries: ${map.summary.countriesCount}", StatusWarn, StatusWarnBg)
                    StatusPill("In: ${map.summary.inboundHits} / Out: ${map.summary.outboundHits}", TextMuted, PanelAlt)
                  }
                }
              }
            }

            if (map != null && map.topCountries.isNotEmpty()) {
              item {
                val maxHits = map.topCountries.maxOf { it.hits }.coerceAtLeast(1)
                SentinelCard {
                  Text("Top Source Countries", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                  Spacer(Modifier.height(8.dp))
                  map.topCountries.take(8).forEach { cs ->
                    Column(modifier = Modifier.padding(vertical = 4.dp)) {
                      Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                      ) {
                        Text("${cs.country} (${cs.countryCode})", style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                        Text("${cs.hits} hits • ${cs.uniqueIps} IPs", style = MaterialTheme.typography.labelSmall, color = TextMuted)
                      }
                      Spacer(Modifier.height(3.dp))
                      LinearProgressIndicator(
                        progress = { cs.hits.toFloat() / maxHits.toFloat() },
                        modifier = Modifier
                          .fillMaxWidth()
                          .height(5.dp),
                        color = StatusDanger,
                        trackColor = PanelAlt,
                      )
                    }
                  }
                }
              }
            }

            val attacks = map?.attacks.orEmpty()
            if (map != null && attacks.isEmpty()) {
              item {
                EmptyStateCard(
                  title = "No geolocated blocked attacks",
                  subtitle = "Try switching scope to 'All WAN Drops' or expanding the time window to 7D.",
                )
              }
            } else {
              items(attacks.take(40), key = { "${it.ip}_${it.direction}" }) { atk ->
                SentinelCard(onClick = { selectedAttacker = atk }) {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                  ) {
                    Column(modifier = Modifier.weight(1f)) {
                      Text(atk.ip, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                      val loc = listOfNotNull(atk.city.ifBlank { null }, atk.country.ifBlank { null }).joinToString(", ")
                      Text(
                        text = listOfNotNull(loc.ifBlank { null }, atk.isp.ifBlank { null }).joinToString(" • "),
                        style = MaterialTheme.typography.bodySmall,
                        color = TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                      )
                    }
                    StatusPill(
                      text = "${atk.hits} hits",
                      color = if (atk.direction == "outbound") StatusWarn else StatusDanger,
                      bgColor = if (atk.direction == "outbound") StatusWarnBg else StatusDangerBg,
                    )
                  }
                  Spacer(Modifier.height(6.dp))
                  Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                  ) {
                    StatusPill(atk.direction.uppercase(), AccentCyan, AccentCyanContainer)
                    if (atk.ports.isNotEmpty()) {
                      StatusPill("Ports: ${atk.ports.take(4).joinToString(",")}", TextMuted, PanelAlt)
                    }
                    atk.feeds.take(2).forEach { f ->
                      StatusPill(f, StatusDanger, StatusDangerBg)
                    }
                  }
                }
              }
            }
          }
        }
        item { Spacer(Modifier.height(16.dp)) }
      }
    }
  }

  val atkTarget = selectedAttacker
  if (atkTarget != null) {
    AlertDialog(
      onDismissRequest = { selectedAttacker = null },
      containerColor = PanelDark,
      title = { Text(atkTarget.ip, color = TextPrimary) },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
          Text("Location: ${listOfNotNull(atkTarget.city.ifBlank { null }, atkTarget.country.ifBlank { null }).joinToString(", ")}", color = TextPrimary, style = MaterialTheme.typography.bodySmall)
          if (atkTarget.isp.isNotBlank()) Text("ISP / ASN: ${atkTarget.isp} ${atkTarget.asn}", color = TextMuted, style = MaterialTheme.typography.bodySmall)
          Text("Hits: ${atkTarget.hits} (${atkTarget.direction})", color = TextMuted, style = MaterialTheme.typography.bodySmall)
          if (atkTarget.ports.isNotEmpty()) Text("Ports: ${atkTarget.ports.joinToString(", ")}", color = TextMuted, style = MaterialTheme.typography.bodySmall)
          if (atkTarget.lanDevices.isNotEmpty()) Text("LAN Targets: ${atkTarget.lanDevices.joinToString(", ")}", color = AccentCyan, style = MaterialTheme.typography.bodySmall)
          if (atkTarget.feeds.isNotEmpty()) Text("Threat Feeds: ${atkTarget.feeds.joinToString(", ")}", color = StatusDanger, style = MaterialTheme.typography.bodySmall)
        }
      },
      confirmButton = {
        Button(
          onClick = {
            onBlockAttackerIp(atkTarget.ip)
            selectedAttacker = null
          },
          colors = ButtonDefaults.buttonColors(containerColor = StatusDanger, contentColor = BgDark),
        ) { Text("Block IP", fontWeight = FontWeight.Bold) }
      },
      dismissButton = {
        TextButton(onClick = { selectedAttacker = null }) { Text("Close", color = TextMuted) }
      },
    )
  }

  if (showHomeDialog) {
    HomeLocationDialog(
      currentLat = state.attackMap?.home?.lat,
      currentLon = state.attackMap?.home?.lon,
      currentLabel = state.attackMap?.home?.label.orEmpty(),
      onDismiss = { showHomeDialog = false },
      onAutoDetect = {
        onUpdateAttackMapHome(true, null, null, "")
        showHomeDialog = false
      },
      onSaveManual = { lat, lon, label ->
        onUpdateAttackMapHome(false, lat, lon, label)
        showHomeDialog = false
      },
    )
  }
}

@Composable
private fun AttackMapCanvas(map: AttackMapResponse?) {
  val infinite = rememberInfiniteTransition(label = "attackArcs")
  val pulse by infinite.animateFloat(
    initialValue = 0f,
    targetValue = 1f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 2800, easing = LinearEasing),
      repeatMode = RepeatMode.Restart,
    ),
    label = "pulse",
  )

  Canvas(
    modifier = Modifier
      .fillMaxWidth()
      .height(195.dp),
  ) {
    fun project(lat: Double, lon: Double): Offset {
      val x = ((lon + 180.0) / 360.0).coerceIn(0.0, 1.0).toFloat() * size.width
      val y = ((90.0 - lat) / 180.0).coerceIn(0.0, 1.0).toFloat() * size.height
      return Offset(x, y)
    }

    // Dark ocean background + subtle lat/lon grid
    drawRect(color = Color(0xFF070B14))
    for (lon in -120..120 step 60) {
      val x = project(0.0, lon.toDouble()).x
      drawLine(BorderDark.copy(alpha = 0.35f), Offset(x, 0f), Offset(x, size.height), strokeWidth = 1f)
    }
    for (lat in -60..60 step 30) {
      val y = project(lat.toDouble(), 0.0).y
      drawLine(BorderDark.copy(alpha = 0.35f), Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
    }

    // Stylized lightweight continent silhouettes for immediate geographic context
    WORLD_CONTINENTS.forEach { poly ->
      val path = Path()
      poly.forEachIndexed { i, (lat, lon) ->
        val pt = project(lat, lon)
        if (i == 0) path.moveTo(pt.x, pt.y) else path.lineTo(pt.x, pt.y)
      }
      path.close()
      drawPath(path, color = Color(0xFF162238))
      drawPath(path, color = BorderDark.copy(alpha = 0.7f), style = Stroke(width = 1f))
    }

    val home = map?.home
    val homePt = if (home != null && (home.lat != 0.0 || home.lon != 0.0)) {
      project(home.lat, home.lon)
    } else {
      project(39.0, -95.0)
    }

    // Draw animated Bezier attack arcs
    map?.attacks?.take(60)?.forEachIndexed { idx, atk ->
      val origin = project(atk.lat, atk.lon)
      val arcColor = if (atk.direction == "outbound") StatusWarn else StatusDanger
      val midX = (origin.x + homePt.x) / 2f
      val arcLift = (abs(origin.x - homePt.x) * 0.25f).coerceIn(14f, 68f)
      val ctrlY = (minOf(origin.y, homePt.y) - arcLift).coerceAtLeast(6f)
      val ctrl = Offset(midX, ctrlY)

      val arcPath = Path().apply {
        moveTo(origin.x, origin.y)
        quadraticTo(ctrl.x, ctrl.y, homePt.x, homePt.y)
      }
      drawPath(
        path = arcPath,
        color = arcColor.copy(alpha = 0.42f),
        style = Stroke(width = 1.6f, cap = StrokeCap.Round),
      )

      // Origin marker
      drawCircle(color = arcColor, radius = (3f + (atk.hits.coerceAtMost(20) * 0.15f)), center = origin)

      // Traveling pulse dot along quadratic Bezier
      val t = (pulse + idx * 0.13f) % 1f
      val oneMinusT = 1f - t
      val px = oneMinusT * oneMinusT * origin.x + 2 * oneMinusT * t * ctrl.x + t * t * homePt.x
      val py = oneMinusT * oneMinusT * origin.y + 2 * oneMinusT * t * ctrl.y + t * t * homePt.y
      drawCircle(color = Color.White, radius = 2.6f, center = Offset(px, py))
    }

    // Pulsing Home Beacon
    drawCircle(color = AccentCyan.copy(alpha = 0.22f * (1f - pulse)), radius = 6f + pulse * 14f, center = homePt)
    drawCircle(color = AccentCyan, radius = 5f, center = homePt)
    drawCircle(color = Color.White, radius = 2f, center = homePt)
  }
}

private val WORLD_CONTINENTS: List<List<Pair<Double, Double>>> = listOf(
  // North America
  listOf(70.0 to -165.0, 68.0 to -130.0, 58.0 to -62.0, 44.0 to -60.0, 26.0 to -80.0, 15.0 to -85.0, 22.0 to -105.0, 34.0 to -120.0, 58.0 to -138.0),
  // South America
  listOf(12.0 to -75.0, 4.0 to -52.0, -8.0 to -35.0, -23.0 to -42.0, -54.0 to -68.0, -40.0 to -74.0, -15.0 to -76.0, 2.0 to -80.0),
  // Europe
  listOf(36.0 to -9.0, 44.0 to -8.0, 58.0 to 5.0, 70.0 to 25.0, 62.0 to 55.0, 45.0 to 40.0, 38.0 to 24.0, 42.0 to 12.0),
  // Africa
  listOf(35.0 to -6.0, 32.0 to 32.0, 12.0 to 50.0, -12.0 to 41.0, -34.0 to 20.0, -20.0 to 12.0, 5.0 to -10.0, 22.0 to -17.0),
  // Asia
  listOf(62.0 to 55.0, 72.0 to 110.0, 66.0 to 170.0, 40.0 to 140.0, 22.0 to 120.0, 10.0 to 105.0, 8.0 to 77.0, 25.0 to 62.0, 32.0 to 35.0, 45.0 to 40.0),
  // Australia
  listOf(-12.0 to 130.0, -18.0 to 146.0, -37.0 to 150.0, -35.0 to 116.0, -20.0 to 114.0),
)

@Composable
private fun HomeLocationDialog(
  currentLat: Double?,
  currentLon: Double?,
  currentLabel: String,
  onDismiss: () -> Unit,
  onAutoDetect: () -> Unit,
  onSaveManual: (lat: Double, lon: Double, label: String) -> Unit,
) {
  var latStr by remember { mutableStateOf(currentLat?.takeIf { it != 0.0 }?.toString() ?: "") }
  var lonStr by remember { mutableStateOf(currentLon?.takeIf { it != 0.0 }?.toString() ?: "") }
  var label by remember { mutableStateOf(currentLabel) }

  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = PanelDark,
    title = { Text("Attack Map Home Location", color = TextPrimary) },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
          onClick = onAutoDetect,
          modifier = Modifier.fillMaxWidth(),
        ) {
          Icon(Icons.Rounded.MyLocation, contentDescription = null, tint = AccentCyan)
          Spacer(Modifier.width(6.dp))
          Text("Auto-Detect from Router WAN IP", color = AccentCyan)
        }
        OutlinedTextField(
          value = label,
          onValueChange = { label = it },
          label = { Text("Label (e.g. Home)") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          OutlinedTextField(
            value = latStr,
            onValueChange = { latStr = it },
            label = { Text("Latitude") },
            singleLine = true,
            modifier = Modifier.weight(1f),
          )
          OutlinedTextField(
            value = lonStr,
            onValueChange = { lonStr = it },
            label = { Text("Longitude") },
            singleLine = true,
            modifier = Modifier.weight(1f),
          )
        }
      }
    },
    confirmButton = {
      val lat = latStr.toDoubleOrNull()
      val lon = lonStr.toDoubleOrNull()
      Button(
        onClick = { if (lat != null && lon != null) onSaveManual(lat, lon, label) },
        enabled = lat != null && lon != null,
        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
      ) {
        Text("Save", fontWeight = FontWeight.Bold)
      }
    },
    dismissButton = {
      TextButton(onClick = onDismiss) { Text("Cancel", color = TextMuted) }
    },
  )
}
