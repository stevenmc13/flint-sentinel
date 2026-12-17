package com.flintsentinel.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.AccentCyanContainer
import com.flintsentinel.app.ui.theme.AccentIndigo
import com.flintsentinel.app.ui.theme.BorderDark
import com.flintsentinel.app.ui.theme.PanelAlt
import com.flintsentinel.app.ui.theme.PanelDark
import com.flintsentinel.app.ui.theme.StatusCritical
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.StatusDangerBg
import com.flintsentinel.app.ui.theme.StatusOk
import com.flintsentinel.app.ui.theme.StatusOkBg
import com.flintsentinel.app.ui.theme.StatusWarn
import com.flintsentinel.app.ui.theme.StatusWarnBg
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary
import java.util.Locale

@Composable
fun BrandBadge(modifier: Modifier = Modifier) {
  Box(
    modifier = modifier
      .size(34.dp)
      .clip(RoundedCornerShape(10.dp))
      .background(Brush.linearGradient(listOf(Color(0xFF0EA5E9), AccentIndigo))),
    contentAlignment = Alignment.Center,
  ) {
    Text(
      text = "FS",
      style = MaterialTheme.typography.titleSmall,
      fontWeight = FontWeight.ExtraBold,
      color = Color.White,
    )
  }
}

@Composable
fun SentinelCard(
  modifier: Modifier = Modifier,
  containerColor: Color = PanelDark,
  borderColor: Color = BorderDark,
  onClick: (() -> Unit)? = null,
  content: @Composable ColumnScope.() -> Unit,
) {
  val cardModifier = if (onClick != null) modifier.clickable(onClick = onClick) else modifier
  Card(
    modifier = cardModifier.fillMaxWidth(),
    shape = RoundedCornerShape(14.dp),
    colors = CardDefaults.cardColors(containerColor = containerColor),
    border = BorderStroke(1.dp, borderColor),
  ) {
    Column(
      modifier = Modifier.padding(14.dp),
      content = content,
    )
  }
}

@Composable
fun StatusPill(
  text: String,
  color: Color,
  bgColor: Color,
  modifier: Modifier = Modifier,
) {
  Box(
    modifier = modifier
      .clip(RoundedCornerShape(999.dp))
      .background(bgColor)
      .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(999.dp))
      .padding(horizontal = 8.dp, vertical = 3.dp),
  ) {
    Text(
      text = text,
      style = MaterialTheme.typography.labelSmall,
      color = color,
      maxLines = 1,
      overflow = TextOverflow.Ellipsis,
    )
  }
}

@Composable
fun SeverityBadge(severity: String, modifier: Modifier = Modifier) {
  val (label, fg, bg) = when (severity.lowercase(Locale.US)) {
    "critical" -> Triple("CRITICAL", StatusCritical, StatusDangerBg)
    "high" -> Triple("HIGH", StatusDanger, StatusDangerBg)
    "medium" -> Triple("MEDIUM", StatusWarn, StatusWarnBg)
    "low" -> Triple("LOW", AccentCyan, AccentCyanContainer)
    else -> Triple(severity.uppercase(Locale.US).ifBlank { "INFO" }, TextMuted, PanelAlt)
  }
  StatusPill(text = label, color = fg, bgColor = bg, modifier = modifier)
}

@Composable
fun OnlineDot(isOnline: Boolean, modifier: Modifier = Modifier) {
  Box(
    modifier = modifier
      .size(9.dp)
      .clip(CircleShape)
      .background(if (isOnline) StatusOk else TextMuted.copy(alpha = 0.45f)),
  )
}

@Composable
fun SearchInput(
  value: String,
  onValueChange: (String) -> Unit,
  placeholder: String,
  modifier: Modifier = Modifier,
) {
  OutlinedTextField(
    value = value,
    onValueChange = onValueChange,
    modifier = modifier.fillMaxWidth(),
    singleLine = true,
    placeholder = { Text(placeholder, color = TextMuted) },
    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = TextMuted) },
    trailingIcon = {
      if (value.isNotEmpty()) {
        IconButton(onClick = { onValueChange("") }) {
          Icon(Icons.Rounded.Clear, contentDescription = "Clear", tint = TextMuted)
        }
      }
    },
    shape = RoundedCornerShape(12.dp),
    colors = OutlinedTextFieldDefaults.colors(
      focusedBorderColor = AccentCyan,
      unfocusedBorderColor = BorderDark,
      focusedContainerColor = PanelDark,
      unfocusedContainerColor = PanelDark,
      focusedTextColor = TextPrimary,
      unfocusedTextColor = TextPrimary,
    ),
  )
}

@Composable
fun SectionHeader(
  title: String,
  subtitle: String? = null,
  action: (@Composable () -> Unit)? = null,
) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .padding(vertical = 4.dp),
    horizontalArrangement = Arrangement.SpaceBetween,
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Column(modifier = Modifier.weight(1f)) {
      Text(title, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
      if (!subtitle.isNullOrBlank()) {
        Text(subtitle, style = MaterialTheme.typography.bodySmall, color = TextMuted)
      }
    }
    if (action != null) {
      Spacer(Modifier.width(8.dp))
      action()
    }
  }
}

@Composable
fun EmptyStateCard(title: String, subtitle: String) {
  SentinelCard(containerColor = PanelDark) {
    Column(
      modifier = Modifier
        .fillMaxWidth()
        .padding(vertical = 12.dp),
      horizontalAlignment = Alignment.CenterHorizontally,
    ) {
      Text(title, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
      Spacer(Modifier.height(4.dp))
      Text(subtitle, style = MaterialTheme.typography.bodySmall, color = TextMuted)
    }
  }
}

fun formatBytes(bytes: Long): String {
  if (bytes < 1024) return "$bytes B"
  val kb = bytes / 1024.0
  if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb)
  val mb = kb / 1024.0
  if (mb < 1024) return String.format(Locale.US, "%.1f MB", mb)
  return String.format(Locale.US, "%.2f GB", mb / 1024.0)
}

fun formatShortTimestamp(iso: String): String {
  if (iso.isBlank()) return ""
  val tIdx = iso.indexOf('T')
  if (tIdx > 0 && iso.length >= tIdx + 9) {
    val date = iso.substring(5, tIdx)
    val time = iso.substring(tIdx + 1, tIdx + 9)
    return "$date $time"
  }
  return iso.take(19)
}

fun vpnBadgeColors(effective: String): Triple<String, Color, Color> = when (effective.lowercase(Locale.US)) {
  "blocked_strict" -> Triple("VPN STRICT BLOCK", StatusDanger, StatusDangerBg)
  "blocked" -> Triple("VPN BLOCKED", StatusWarn, StatusWarnBg)
  "allowed" -> Triple("VPN ALLOWED", StatusOk, StatusOkBg)
  else -> Triple(effective.uppercase(Locale.US).ifBlank { "INHERIT" }, TextMuted, PanelAlt)
}
