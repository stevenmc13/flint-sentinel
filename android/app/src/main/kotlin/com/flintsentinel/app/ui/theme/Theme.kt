package com.flintsentinel.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val SentinelDarkScheme = darkColorScheme(
  primary = AccentCyan,
  onPrimary = BgDark,
  primaryContainer = AccentCyanContainer,
  onPrimaryContainer = AccentCyan,
  secondary = AccentIndigo,
  onSecondary = TextPrimary,
  secondaryContainer = PanelElevated,
  onSecondaryContainer = TextPrimary,
  tertiary = StatusOk,
  onTertiary = BgDark,
  background = BgDark,
  onBackground = TextPrimary,
  surface = PanelDark,
  onSurface = TextPrimary,
  surfaceVariant = PanelAlt,
  onSurfaceVariant = TextMuted,
  surfaceContainerLowest = BgDark,
  surfaceContainerLow = PanelDark,
  surfaceContainer = PanelAlt,
  surfaceContainerHigh = PanelElevated,
  surfaceContainerHighest = PanelElevated,
  outline = BorderDark,
  outlineVariant = BorderDark,
  error = StatusDanger,
  onError = TextPrimary,
  errorContainer = StatusDangerBg,
  onErrorContainer = StatusDanger,
)

@Composable
fun FlintSentinelTheme(
  content: @Composable () -> Unit,
) {
  MaterialTheme(
    colorScheme = SentinelDarkScheme,
    typography = Typography,
    content = content,
  )
}
