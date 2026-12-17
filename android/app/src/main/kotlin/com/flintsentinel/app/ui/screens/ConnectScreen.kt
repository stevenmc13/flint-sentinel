package com.flintsentinel.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.flintsentinel.app.data.ConnectionConfig
import com.flintsentinel.app.ui.SessionState
import com.flintsentinel.app.ui.components.BrandBadge
import com.flintsentinel.app.ui.components.SentinelCard
import com.flintsentinel.app.ui.theme.AccentCyan
import com.flintsentinel.app.ui.theme.BgDark
import com.flintsentinel.app.ui.theme.BorderDark
import com.flintsentinel.app.ui.theme.PanelAlt
import com.flintsentinel.app.ui.theme.StatusDanger
import com.flintsentinel.app.ui.theme.StatusDangerBg
import com.flintsentinel.app.ui.theme.TextMuted
import com.flintsentinel.app.ui.theme.TextPrimary

@Composable
fun CheckingConnectionScreen(serverUrl: String) {
  Box(
    modifier = Modifier
      .fillMaxSize()
      .background(BgDark)
      .padding(24.dp),
    contentAlignment = Alignment.Center,
  ) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
      BrandBadge(Modifier.size(56.dp))
      Spacer(Modifier.height(16.dp))
      Text("Flint Sentinel", style = MaterialTheme.typography.headlineSmall, color = TextPrimary)
      Spacer(Modifier.height(8.dp))
      Text(
        text = if (serverUrl.isNotBlank()) "Connecting to $serverUrl..." else "Starting...",
        style = MaterialTheme.typography.bodySmall,
        color = TextMuted,
      )
      Spacer(Modifier.height(20.dp))
      CircularProgressIndicator(color = AccentCyan, strokeWidth = 3.dp)
    }
  }
}

@Composable
fun ServerSetupScreen(
  config: ConnectionConfig,
  error: String?,
  isConnecting: Boolean,
  onConnect: (url: String, trustSelfSigned: Boolean) -> Unit,
) {
  var url by remember(config.serverUrl) {
    mutableStateOf(config.serverUrl.ifBlank { "http://192.168.8." })
  }
  var trustSelfSigned by remember(config.trustSelfSigned) { mutableStateOf(config.trustSelfSigned) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(BgDark)
      .verticalScroll(rememberScrollState())
      .imePadding()
      .padding(horizontal = 20.dp, vertical = 48.dp),
    verticalArrangement = Arrangement.Center,
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    BrandBadge(Modifier.size(56.dp))
    Spacer(Modifier.height(14.dp))
    Text("Flint Sentinel", style = MaterialTheme.typography.headlineSmall, color = TextPrimary)
    Spacer(Modifier.height(4.dp))
    Text(
      "Connect to your GL.iNet Flint 3 security monitor",
      style = MaterialTheme.typography.bodySmall,
      color = TextMuted,
    )
    Spacer(Modifier.height(24.dp))

    SentinelCard {
      Text("Server Address", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
      Spacer(Modifier.height(4.dp))
      Text(
        "Enter the LAN or WireGuard VPN URL of your Flint Sentinel host (port 8080 by default).",
        style = MaterialTheme.typography.bodySmall,
        color = TextMuted,
      )
      Spacer(Modifier.height(12.dp))

      OutlinedTextField(
        value = url,
        onValueChange = { url = it },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        label = { Text("Server URL") },
        placeholder = { Text("https://192.168.8.100:8080") },
        leadingIcon = { Icon(Icons.Rounded.Public, contentDescription = null, tint = AccentCyan) },
        keyboardOptions = KeyboardOptions(
          keyboardType = KeyboardType.Uri,
          imeAction = ImeAction.Go,
        ),
        keyboardActions = KeyboardActions(onGo = { if (!isConnecting) onConnect(url, trustSelfSigned) }),
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(
          focusedBorderColor = AccentCyan,
          unfocusedBorderColor = BorderDark,
          focusedContainerColor = PanelAlt,
          unfocusedContainerColor = PanelAlt,
          focusedTextColor = TextPrimary,
          unfocusedTextColor = TextPrimary,
        ),
      )

      Spacer(Modifier.height(14.dp))
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Column(modifier = Modifier.weight(1f)) {
          Text("Trust self-signed HTTPS", style = MaterialTheme.typography.titleSmall, color = TextPrimary)
          Text(
            "Required when SSL_ENABLED=true uses the local Flint Sentinel certificate.",
            style = MaterialTheme.typography.bodySmall,
            color = TextMuted,
          )
        }
        Spacer(Modifier.width(12.dp))
        Switch(
          checked = trustSelfSigned,
          onCheckedChange = { trustSelfSigned = it },
          colors = SwitchDefaults.colors(checkedThumbColor = BgDark, checkedTrackColor = AccentCyan),
        )
      }

      if (!error.isNullOrBlank()) {
        Spacer(Modifier.height(12.dp))
        SentinelCard(containerColor = StatusDangerBg, borderColor = StatusDanger.copy(alpha = 0.45f)) {
          Text(error, style = MaterialTheme.typography.bodySmall, color = StatusDanger)
        }
      }

      Spacer(Modifier.height(18.dp))
      Button(
        onClick = { onConnect(url, trustSelfSigned) },
        enabled = !isConnecting && url.isNotBlank(),
        modifier = Modifier
          .fillMaxWidth()
          .height(48.dp),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
      ) {
        if (isConnecting) {
          CircularProgressIndicator(modifier = Modifier.size(20.dp), color = BgDark, strokeWidth = 2.5.dp)
          Spacer(Modifier.width(10.dp))
          Text("Connecting...", fontWeight = FontWeight.Bold)
        } else {
          Icon(Icons.Rounded.Security, contentDescription = null)
          Spacer(Modifier.width(8.dp))
          Text("Connect to Flint Sentinel", fontWeight = FontWeight.Bold)
        }
      }
    }

    Spacer(Modifier.height(16.dp))
    Text(
      "Tip: Set APP_HOST=0.0.0.0 in your server's .env so phones on your LAN or WireGuard VPN can reach it.",
      style = MaterialTheme.typography.bodySmall,
      color = TextMuted,
    )
  }
}

@Composable
fun LoginScreen(
  state: SessionState.NeedsLogin,
  savedUsername: String,
  isConnecting: Boolean,
  onSignIn: (username: String, password: String) -> Unit,
  onChangeServer: () -> Unit,
) {
  var username by remember(savedUsername) { mutableStateOf(savedUsername.ifBlank { "admin" }) }
  var password by remember { mutableStateOf("") }
  var showPassword by remember { mutableStateOf(false) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(BgDark)
      .verticalScroll(rememberScrollState())
      .imePadding()
      .padding(horizontal = 20.dp, vertical = 48.dp),
    verticalArrangement = Arrangement.Center,
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    BrandBadge(Modifier.size(56.dp))
    Spacer(Modifier.height(14.dp))
    Text("Sign In", style = MaterialTheme.typography.headlineSmall, color = TextPrimary)
    Spacer(Modifier.height(4.dp))
    Text(state.serverUrl, style = MaterialTheme.typography.bodySmall, color = AccentCyan)
    if (state.routerHost.isNotBlank()) {
      Text("Flint 3 Router: ${state.routerHost}", style = MaterialTheme.typography.bodySmall, color = TextMuted)
    }
    Spacer(Modifier.height(22.dp))

    SentinelCard {
      OutlinedTextField(
        value = username,
        onValueChange = { username = it },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        label = { Text("Username") },
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(
          focusedBorderColor = AccentCyan,
          unfocusedBorderColor = BorderDark,
          focusedContainerColor = PanelAlt,
          unfocusedContainerColor = PanelAlt,
          focusedTextColor = TextPrimary,
          unfocusedTextColor = TextPrimary,
        ),
      )
      Spacer(Modifier.height(12.dp))
      OutlinedTextField(
        value = password,
        onValueChange = { password = it },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        label = { Text("Dashboard Password") },
        leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, tint = AccentCyan) },
        trailingIcon = {
          IconButton(onClick = { showPassword = !showPassword }) {
            Icon(
              imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
              contentDescription = "Toggle password",
              tint = TextMuted,
            )
          }
        },
        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
          keyboardType = KeyboardType.Password,
          imeAction = ImeAction.Done,
        ),
        keyboardActions = KeyboardActions(onDone = { if (!isConnecting) onSignIn(username, password) }),
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(
          focusedBorderColor = AccentCyan,
          unfocusedBorderColor = BorderDark,
          focusedContainerColor = PanelAlt,
          unfocusedContainerColor = PanelAlt,
          focusedTextColor = TextPrimary,
          unfocusedTextColor = TextPrimary,
        ),
      )

      if (!state.error.isNullOrBlank()) {
        Spacer(Modifier.height(12.dp))
        SentinelCard(containerColor = StatusDangerBg, borderColor = StatusDanger.copy(alpha = 0.45f)) {
          Text(state.error, style = MaterialTheme.typography.bodySmall, color = StatusDanger)
        }
      }

      Spacer(Modifier.height(18.dp))
      Button(
        onClick = { onSignIn(username, password) },
        enabled = !isConnecting && username.isNotBlank() && password.isNotBlank(),
        modifier = Modifier
          .fillMaxWidth()
          .height(48.dp),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan, contentColor = BgDark),
      ) {
        if (isConnecting) {
          CircularProgressIndicator(modifier = Modifier.size(20.dp), color = BgDark, strokeWidth = 2.5.dp)
          Spacer(Modifier.width(10.dp))
          Text("Signing in...", fontWeight = FontWeight.Bold)
        } else {
          Text("Sign In", fontWeight = FontWeight.Bold)
        }
      }

      Spacer(Modifier.height(10.dp))
      OutlinedButton(
        onClick = onChangeServer,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      ) {
        Text("Change Server URL", color = TextMuted)
      }
    }
  }
}
