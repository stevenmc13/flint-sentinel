package com.flintsentinel.app.ui.screens

import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.DoneAll
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.flintsentinel.app.data.ActivityTrendsResponse
import com.flintsentinel.app.data.AlertItem
import com.flintsentinel.app.ui.SentinelUiState
import com.flintsentinel.app.ui.components.EmptyStateCard
import com.flintsentinel.app.ui.components.SearchInput
import com.flintsentinel.app.ui.components.SectionHeader
import com.flintsentinel.app.ui.components.SentinelCard
import com.flintsentinel.app.ui.components.SeverityBadge
import com.flintsentinel.app.ui.components.StatusPill
import com.flintsentinel.app.ui.components.formatBytes
import com.flintsentinel.app.ui.components.formatShortTimestamp
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.BorderDark
import com.flintsentinel.app.ui.theme.PanelAlt
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.StatusDangerBg
import com.flintsentinel.app.ui.theme.StatusOk
import com.flintsentinel.app.ui.theme.StatusOkBg
import com.flintsentinel.app.ui.theme.StatusWarn
import com.flintsentinel.app.ui.theme.StatusWarnBg
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary
import kotlin.math.max

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OverviewScreen(
  state: SentinelUiState,
  onRefresh: () -> Unit,
  onTrendHoursChange: (Int) -> Unit,
  onFilterChange: (severity: String?, category: String?, unackedOnly: Boolean?, search: String?) -> Unit,
  onAckAlert: (Int) -> Unit,
  onAckLow: () -> Unit,
  onAckMatching: () -> Unit,
  onExportAlerts: (String) -> Unit,
  onOpenDevice: (String) -> Unit,
) {
  val overview = state.overview
  val stats = overview?.stats

  PullToRefreshBox(
    isRefreshing = state.isRefreshing,
    onRefresh = onRefresh,
    modifier = Modifier.fillMaxSize(),
  ) {
    LazyColumn(
      modifier = Modifier.fillMaxSize(),
      contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
      verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
      // Telemetry Health Bar
      item {
        SentinelCard {
          Text("Telemetry Health", style = MaterialTheme.typography.titleSmall, color = TextMuted)
          Spacer(Modifier.height(8.dp))
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            val routerOk = overview?.router?.ok == true
            val agOk = overview?.adguard?.ok == true
            val sysOk = overview?.syslog?.running == true
            StatusPill(
              text = if (routerOk) "Router SSH: OK" else "Router SSH: Down",
              color = if (routerOk) StatusOk else StatusDanger,
              bgColor = if (routerOk) StatusOkBg else StatusDangerBg,
            )
            StatusPill(
              text = if (agOk) "AdGuard: OK" else "AdGuard: Down",
              color = if (agOk) StatusOk else StatusDanger,
              bgColor = if (agOk) StatusOkBg else StatusDangerBg,
            )
            StatusPill(
              text = if (sysOk) "Syslog: ${overview.syslog.received}" else "Syslog: Off",
              color = if (sysOk) AccentCyan else StatusWarn,
              bgColor = if (sysOk) AccentCyanContainer else StatusWarnBg,
            )
            if (overview != null && overview.dbBytes > 0) {
              StatusPill(
                text = "DB: ${formatBytes(overview.dbBytes)}",
                color = TextMuted,
                bgColor = PanelAlt,
              )
            }
          }
        }
      }

      // KPI Grid
      if (stats != null) {
        item {
          Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              KpiCard(
                modifier = Modifier.weight(1f),
                label = "Open Alerts",
                value = stats.unackedAlerts.toString(),
                sub = "${stats.criticalAlerts} critical/high",
                accent = if (stats.criticalAlerts > 0) StatusDanger else AccentCyan,
              )
              KpiCard(
                modifier = Modifier.weight(1f),
                label = "Devices",
                value = stats.totalDevices.toString(),
                sub = "${stats.unknownDevices} unknown • ${stats.watchlistDevices} watchlist",
                accent = if (stats.unknownDevices > 0) StatusWarn else StatusOk,
              )
            }
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              KpiCard(
                modifier = Modifier.weight(1f),
                label = "Quarantined",
                value = stats.quarantinedDevices.toString(),
                sub = "MACs dropped on router",
                accent = if (stats.quarantinedDevices > 0) StatusDanger else TextMuted,
              )
              KpiCard(
                modifier = Modifier.weight(1f),
                label = "Blocked DNS",
                value = stats.blockedDnsEvents.toString(),
                sub = "of ${stats.totalDnsEvents} queries",
                accent = AccentCyan,
              )
            }
          }
        }
      }

      // Activity Trends Card
      item {
        ActivityTrendsCard(
          trends = state.activityTrends,
          selectedHours = state.trendHours,
          onSelectHours = onTrendHoursChange,
        )
      }

      // Alerts Section Header & Filters
      item {
        SectionHeader(
          title = "Security Alerts",
          subtitle = "${state.alerts.size} shown",
          action = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
              OutlinedButton(
                onClick = onAckLow,
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                shape = RoundedCornerShape(10.dp),
              ) {
                Text("Ack Low", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
              }
              OutlinedButton(
                onClick = onAckMatching,
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                shape = RoundedCornerShape(10.dp),
              ) {
                Icon(Icons.Rounded.DoneAll, contentDescription = null, modifier = Modifier.size(14.dp), tint = StatusOk)
                Spacer(Modifier.width(4.dp))
                Text("Ack All", style = MaterialTheme.typography.labelSmall, color = StatusOk)
              }
            }
          },
        )
        Spacer(Modifier.height(6.dp))
        SearchInput(
          value = state.alertSearch,
          onValueChange = { onFilterChange(null, null, null, it) },
          placeholder = "Search alerts, IPs, or devices...",
        )
        Spacer(Modifier.height(8.dp))
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          FilterChip(
            selected = state.alertUnackedOnly,
            onClick = { onFilterChange(null, null, !state.alertUnackedOnly, null) },
            label = { Text(if (state.alertUnackedOnly) "Open Only" else "All Alerts") },
            colors = FilterChipDefaults.filterChipColors(
              selectedContainerColor = AccentCyanContainer,
              selectedLabelColor = AccentCyan,
            ),
          )
          listOf("" to "Any Severity", "critical" to "Critical", "high" to "High", "medium" to "Medium", "low" to "Low")
            .forEach { (key, label) ->
              FilterChip(
                selected = state.alertSeverityFilter == key,
                onClick = { onFilterChange(key, null, null, null) },
                label = { Text(label) },
                colors = FilterChipDefaults.filterChipColors(
                  selectedContainerColor = AccentCyanContainer,
                  selectedLabelColor = AccentCyan,
                ),
              )
            }
        }
        if (state.alertCategories.isNotEmpty()) {
          Spacer(Modifier.height(4.dp))
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            FilterChip(
              selected = state.alertCategoryFilter.isEmpty(),
              onClick = { onFilterChange(null, "", null, null) },
              label = { Text("All Categories", style = MaterialTheme.typography.labelSmall) },
            )
            state.alertCategories.take(12).forEach { cat ->
              FilterChip(
                selected = state.alertCategoryFilter == cat.category,
                onClick = { onFilterChange(null, cat.category, null, null) },
                label = { Text("${cat.category} (${cat.unacked})", style = MaterialTheme.typography.labelSmall) },
              )
            }
          }
        }
        Spacer(Modifier.height(4.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
          TextButton(
            onClick = { onExportAlerts("csv") },
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
          ) {
            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(14.dp), tint = TextMuted)
            Spacer(Modifier.width(4.dp))
            Text("Export CSV", style = MaterialTheme.typography.labelSmall, color = TextMuted)
          }
          TextButton(
            onClick = { onExportAlerts("json") },
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
          ) {
            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(14.dp), tint = TextMuted)
            Spacer(Modifier.width(4.dp))
            Text("Export JSON", style = MaterialTheme.typography.labelSmall, color = TextMuted)
          }
        }
      }

      if (state.alerts.isEmpty()) {
        item {
          EmptyStateCard(
            title = "All clear",
            subtitle = "No matching security alerts right now. Pull down to refresh.",
          )
        }
      } else {
        items(state.alerts, key = { it.id }) { alert ->
          AlertCard(
            alert = alert,
            onAck = { onAckAlert(alert.id) },
            onInspectDevice = {
              val mac = alert.resolvedMac.ifBlank { alert.deviceMac }
              if (mac.isNotBlank()) onOpenDevice(mac)
            },
          )
        }
      }

      // Top Blocked Domains Card
      if (stats != null && stats.topBlockedDomains.isNotEmpty()) {
        item {
          Spacer(Modifier.height(4.dp))
          SentinelCard {
            Text("Top Blocked Domains", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
            Spacer(Modifier.height(8.dp))
            stats.topBlockedDomains.take(8).forEach { hit ->
              Row(
                modifier = Modifier
                  .fillMaxWidth()
                  .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = hit.domain,
                  style = MaterialTheme.typography.bodySmall,
                  color = TextPrimary,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                  modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                StatusPill(text = "${hit.hits} hits", color = StatusDanger, bgColor = StatusDangerBg)
              }
            }
          }
        }
      }

      // Top DNS Clients Card
      if (stats != null && stats.topDnsClients.isNotEmpty()) {
        item {
          SentinelCard {
            Text("Top Active DNS Clients", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
            Spacer(Modifier.height(8.dp))
            stats.topDnsClients.take(8).forEach { client ->
              Row(
                modifier = Modifier
                  .fillMaxWidth()
                  .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    text = client.deviceName.ifBlank { client.clientIp },
                    style = MaterialTheme.typography.bodySmall,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                  if (client.deviceName.isNotBlank() && client.clientIp.isNotBlank()) {
                    Text(client.clientIp, style = MaterialTheme.typography.labelSmall, color = TextMuted)
                  }
                }
                Row(
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                  StatusPill(text = "${client.hits} reqs", color = AccentCyan, bgColor = AccentCyanContainer)
                  if (client.resolvedMac.isNotBlank()) {
                    TextButton(
                      onClick = { onOpenDevice(client.resolvedMac) },
                      contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp),
                    ) {
                      Text("Inspect", style = MaterialTheme.typography.labelSmall, color = AccentCyan)
                    }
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

@Composable
private fun ActivityTrendsCard(
  trends: ActivityTrendsResponse?,
  selectedHours: Int,
  onSelectHours: (Int) -> Unit,
) {
  SentinelCard {
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Column {
        Text("Activity Trends", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
        Text("DNS queries, blocks, IPS & alerts", style = MaterialTheme.typography.bodySmall, color = TextMuted)
      }
      Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        listOf(6 to "6h", 24 to "24h", 72 to "3d", 168 to "7d").forEach { (h, label) ->
          FilterChip(
            selected = selectedHours == h,
            onClick = { onSelectHours(h) },
            label = { Text(label, style = MaterialTheme.typography.labelSmall) },
            colors = FilterChipDefaults.filterChipColors(
              selectedContainerColor = AccentCyanContainer,
              selectedLabelColor = AccentCyan,
            ),
          )
        }
      }
    }

    if (trends != null && trends.buckets.isNotEmpty()) {
      Spacer(Modifier.height(8.dp))
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        StatusPill("DNS: ${trends.totals.dnsTotal}", AccentCyan, AccentCyanContainer)
        StatusPill("Blocked: ${trends.totals.dnsBlocked}", StatusWarn, StatusWarnBg)
        StatusPill("IPS: ${trends.totals.ipsBlocks}", StatusDanger, StatusDangerBg)
        StatusPill("Alerts: ${trends.totals.alertsTotal}", StatusOk, StatusOkBg)
      }

      Spacer(Modifier.height(10.dp))
      val buckets = trends.buckets
      val maxVal = max(1, buckets.maxOf { max(it.dnsTotal, max(it.ipsBlocks, it.alertsTotal)) })

      Canvas(
        modifier = Modifier
          .fillMaxWidth()
          .height(110.dp),
      ) {
        val barSlot = size.width / buckets.size.coerceAtLeast(1)
        val barWidth = (barSlot * 0.72f).coerceAtLeast(2f)

        // Subtle baseline & mid grid lines
        drawLine(BorderDark, Offset(0f, size.height), Offset(size.width, size.height), strokeWidth = 1f)
        drawLine(BorderDark.copy(alpha = 0.5f), Offset(0f, size.height * 0.5f), Offset(size.width, size.height * 0.5f), strokeWidth = 1f)

        buckets.forEachIndexed { idx, b ->
          val x = idx * barSlot + (barSlot - barWidth) / 2f
          val dnsH = (b.dnsTotal.toFloat() / maxVal) * (size.height - 6f)
          if (dnsH > 0f) {
            drawRoundRect(
              color = AccentCyan.copy(alpha = 0.35f),
              topLeft = Offset(x, size.height - dnsH),
              size = Size(barWidth, dnsH),
              cornerRadius = CornerRadius(3f, 3f),
            )
          }
          val blkH = (b.dnsBlocked.toFloat() / maxVal) * (size.height - 6f)
          if (blkH > 0f) {
            drawRoundRect(
              color = StatusWarn.copy(alpha = 0.85f),
              topLeft = Offset(x, size.height - blkH),
              size = Size(barWidth, blkH),
              cornerRadius = CornerRadius(3f, 3f),
            )
          }
          val threatCount = b.ipsBlocks + b.alertsHighCrit
          if (threatCount > 0) {
            val ipsH = ((threatCount.toFloat() / maxVal) * (size.height - 6f)).coerceAtLeast(5f)
            drawRoundRect(
              color = StatusDanger,
              topLeft = Offset(x, size.height - ipsH),
              size = Size(barWidth, ipsH),
              cornerRadius = CornerRadius(3f, 3f),
            )
          }
        }
      }

      Spacer(Modifier.height(4.dp))
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(buckets.first().label, style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Text(buckets[buckets.size / 2].label, style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Text(buckets.last().label, style = MaterialTheme.typography.labelSmall, color = TextMuted)
      }
    } else {
      Spacer(Modifier.height(8.dp))
      Text("Loading hourly telemetry trends...", style = MaterialTheme.typography.bodySmall, color = TextMuted)
    }
  }
}

@Composable
private fun KpiCard(
  label: String,
  value: String,
  sub: String,
  accent: Color,
  modifier: Modifier = Modifier,
) {
  SentinelCard(modifier = modifier, borderColor = BorderDark) {
    Text(label, style = MaterialTheme.typography.labelMedium, color = TextMuted)
    Spacer(Modifier.height(4.dp))
    Text(
      text = value,
      style = MaterialTheme.typography.headlineSmall,
      color = accent,
      fontWeight = FontWeight.ExtraBold,
    )
    Spacer(Modifier.height(2.dp))
    Text(sub, style = MaterialTheme.typography.bodySmall, color = TextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
  }
}

@Composable
private fun AlertCard(
  alert: AlertItem,
  onAck: () -> Unit,
  onInspectDevice: () -> Unit,
) {
  val hasDevice = alert.resolvedMac.isNotBlank() || alert.deviceMac.isNotBlank()
  SentinelCard(
    onClick = if (hasDevice) onInspectDevice else null,
    borderColor = when (alert.severity.lowercase()) {
      "critical", "high" -> StatusDanger.copy(alpha = 0.4f)
      "medium" -> StatusWarn.copy(alpha = 0.35f)
      else -> BorderDark
    },
  ) {
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        SeverityBadge(alert.severity)
        if (alert.category.isNotBlank()) {
          StatusPill(text = alert.category, color = TextMuted, bgColor = PanelAlt)
        }
      }
      Text(
        text = formatShortTimestamp(alert.ts),
        style = MaterialTheme.typography.labelSmall,
        color = TextMuted,
      )
    }
    Spacer(Modifier.height(8.dp))
    Text(alert.title, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
    if (alert.details.isNotBlank()) {
      Spacer(Modifier.height(4.dp))
      Text(alert.details, style = MaterialTheme.typography.bodySmall, color = TextMuted, maxLines = 3, overflow = TextOverflow.Ellipsis)
    }
    Spacer(Modifier.height(8.dp))
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      val sourceLabel = buildString {
        if (alert.deviceName.isNotBlank()) append(alert.deviceName)
        if (alert.srcIp.isNotBlank()) {
          if (isNotEmpty()) append(" • ")
          append(alert.srcIp)
        }
      }
      Text(
        text = sourceLabel.ifBlank { alert.deviceMac },
        style = MaterialTheme.typography.labelSmall,
        color = AccentCyan,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier.weight(1f),
      )
      if (!alert.acknowledged) {
        TextButton(
          onClick = onAck,
          contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
          colors = ButtonDefaults.textButtonColors(contentColor = StatusOk),
        ) {
          Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Ack", style = MaterialTheme.typography.labelMedium)
        }
      } else {
        StatusPill(text = "Acked", color = StatusOk, bgColor = StatusOkBg)
      }
    }
  }
}
