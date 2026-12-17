package com.flintsentinel.app.ui.screens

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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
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
import com.flintsentinel.app.ui.SentinelUiState
import com.flintsentinel.app.ui.components.EmptyStateCard
import com.flintsentinel.app.ui.components.SearchInput
import com.flintsentinel.app.ui.components.SentinelCard
import com.flintsentinel.app.ui.components.SeverityBadge
import com.flintsentinel.app.ui.components.StatusPill
import com.flintsentinel.app.ui.components.formatShortTimestamp
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.BgDark
import com.flintsentinel.app.ui.theme.PanelAlt
import com.flintsentinel.app.ui.theme.PanelDark
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LiveScreen(
  state: SentinelUiState,
  onRefresh: () -> Unit,
  onConnectionsSearch: (String) -> Unit,
  onSyslogFilterChange: (search: String?, eventType: String?) -> Unit,
  onBlockRemoteIp: (String) -> Unit,
) {
  var subTab by remember { mutableIntStateOf(0) }
  var ipToBlock by remember { mutableStateOf<String?>(null) }

  Column(modifier = Modifier.fillMaxSize()) {
    PrimaryTabRow(
      selectedTabIndex = subTab,
      containerColor = PanelDark,
      contentColor = AccentCyan,
    ) {
      Tab(
        selected = subTab == 0,
        onClick = { subTab = 0 },
        text = { Text("Connections (${state.connectionsTotal})", style = MaterialTheme.typography.labelMedium) },
      )
      Tab(
        selected = subTab == 1,
        onClick = { subTab = 1 },
        text = { Text("Syslog (${state.syslogEvents.size})", style = MaterialTheme.typography.labelMedium) },
      )
    }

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
        if (subTab == 0) {
          item {
            SearchInput(
              value = state.connectionsSearch,
              onValueChange = onConnectionsSearch,
              placeholder = "Filter IP, device, port, or protocol...",
            )
          }
          if (state.connections.isEmpty()) {
            item {
              EmptyStateCard(
                title = "No live connections",
                subtitle = "Pull down to fetch active conntrack flows from Flint 3.",
              )
            }
          } else {
            items(
              state.connections,
              key = { "${it.proto}_${it.srcIp}_${it.srcPort}_${it.dstIp}_${it.dstPort}_${it.state}" },
            ) { conn ->
              SentinelCard(onClick = { if (conn.dstIp.isNotBlank()) ipToBlock = conn.dstIp }) {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusPill(conn.proto.uppercase().ifBlank { "IP" }, AccentCyan, AccentCyanContainer)
                    if (conn.state.isNotBlank()) {
                      StatusPill(conn.state, TextMuted, PanelAlt)
                    }
                  }
                  Text("Tap to block dst IP", style = MaterialTheme.typography.labelSmall, color = TextMuted)
                }
                Spacer(Modifier.height(6.dp))
                val srcLabel = conn.deviceName.ifBlank { conn.srcIp }
                val dstLabel = buildString {
                  append(conn.dstDeviceName.ifBlank { conn.dstIp })
                  if (conn.dstPort != null) append(":${conn.dstPort}")
                }
                Text(
                  text = "$srcLabel → $dstLabel",
                  style = MaterialTheme.typography.titleSmall,
                  color = TextPrimary,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                )
                Text(
                  text = "${conn.srcIp}:${conn.srcPort ?: 0} → ${conn.dstIp}:${conn.dstPort ?: 0}",
                  style = MaterialTheme.typography.bodySmall,
                  color = TextMuted,
                )
              }
            }
          }
        } else {
          item {
            SearchInput(
              value = state.syslogSearch,
              onValueChange = { onSyslogFilterChange(it, null) },
              placeholder = "Search syslog messages or IPs...",
            )
            Spacer(Modifier.height(8.dp))
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              listOf("" to "All", "firewall" to "Firewall", "auth" to "Auth/SSH", "dhcp" to "DHCP", "dns" to "DNS").forEach { (key, label) ->
                FilterChip(
                  selected = state.syslogEventType == key,
                  onClick = { onSyslogFilterChange(null, key) },
                  label = { Text(label) },
                )
              }
            }
          }
          if (state.syslogEvents.isEmpty()) {
            item {
              EmptyStateCard(
                title = "No syslog events",
                subtitle = "Enable live syslog forwarding to stream Flint 3 kernel & auth logs.",
              )
            }
          } else {
            items(state.syslogEvents, key = { it.id }) { ev ->
              SentinelCard {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    SeverityBadge(ev.severity)
                    if (ev.eventType.isNotBlank()) StatusPill(ev.eventType, TextMuted, PanelAlt)
                  }
                  Text(formatShortTimestamp(ev.ts), style = MaterialTheme.typography.labelSmall, color = TextMuted)
                }
                Spacer(Modifier.height(6.dp))
                Text(ev.message, style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                if (ev.srcIp.isNotBlank() || ev.dstIp.isNotBlank()) {
                  Spacer(Modifier.height(4.dp))
                  Text(
                    text = listOfNotNull(
                      ev.srcIp.ifBlank { null }?.let { "src $it" },
                      ev.dstIp.ifBlank { null }?.let { "dst $it${if (ev.dstPort != null) ":${ev.dstPort}" else ""}" },
                    ).joinToString(" • "),
                    style = MaterialTheme.typography.labelSmall,
                    color = AccentCyan,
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

  val blockTarget = ipToBlock
  if (blockTarget != null) {
    AlertDialog(
      onDismissRequest = { ipToBlock = null },
      containerColor = PanelDark,
      title = { Text("Block Remote IP?", color = TextPrimary) },
      text = {
        Text(
          "Block all traffic to/from $blockTarget on your Flint 3 via nftables?",
          color = TextMuted,
        )
      },
      confirmButton = {
        Button(
          onClick = {
            onBlockRemoteIp(blockTarget)
            ipToBlock = null
          },
          colors = ButtonDefaults.buttonColors(containerColor = StatusDanger, contentColor = BgDark),
        ) {
          Text("Block IP", fontWeight = FontWeight.Bold)
        }
      },
      dismissButton = {
        TextButton(onClick = { ipToBlock = null }) {
          Text("Cancel", color = TextMuted)
        }
      },
    )
  }
}
