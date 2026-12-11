# Troubleshooting & Operational Notes

## 1. "I blocked VPNs on a phone, why does the VPN app still say Connected?"

Two common mobile behaviors can make a blocked VPN *look* connected:

1. **Android / iOS Cellular Failover:** When the Flint 3 blocks the VPN tunnel over Wi-Fi, Pixel ("Adaptive Connectivity") and iPhone ("Wi-Fi Assist") often silently fail over browsing to 4G/5G mobile data while still displaying the Wi-Fi icon. **Test with Mobile Data turned off** (or Airplane Mode + Wi-Fi on).
2. **Stateless UDP WireGuard UI:** WireGuard is connectionless UDP — some mobile VPN apps keep showing the "Connected" shield/key icon while endlessly retrying failed handshakes. Flint Sentinel uses **`reject`** (ICMP Port Unreachable) on UDP rules, **`reject with tcp reset`** on TCP rules, and runs `conntrack -D` to kill existing sessions immediately. Check **Router Syslog** for `FLINT_SENTINEL_VPN_BLOCK` entries to verify packets are being rejected.
3. **Dynamic / Obfuscated VPN Ports (e.g. Surfshark):** Some apps pivot from standard ports (`51820`, `500`, `1194`) to dynamic UDP ports (like `3433` or random high ports) on the same server IP. Flint Sentinel automatically:
   - Blocks all ports to any server IP that previously triggered `FLINT_SENTINEL_VPN_BLOCK`
   - Detects full-tunnel dynamic-port UDP flows in `conntrack` and auto-drops them on router polls (or immediately via **Drop Tunnel**)
   - Blocks obfuscated provider API domains (e.g. `uymgg1.com` for Surfshark) when **Also sync VPN domains (AdGuard)** is enabled.

## 2. Randomized / Private Wi-Fi MAC Addresses

Modern iOS, Android, and macOS devices rotate Wi-Fi MAC addresses per network.

- Per-device rules match by MAC address (`ether saddr`). If a phone changes its randomized MAC, it appears as a new unknown device.
- **Best defense for VPN blocking:** Use **Deny VPNs by Default (Allowlist)** in the **VPN Policy** tab, and set only your trusted devices to **Allow VPN**. Any device that randomizes its MAC automatically inherits the default Deny policy.

## 3. Accidental Router Admin Lockout (Emergency Recovery)

Flint Sentinel includes automatic **Host Self-Protection** (`This Host`) so it refuses to lock out the machine running Flint Sentinel. If another admin machine is ever locked out:

- **From any non-blocked machine via SSH:**
  ```sh
  nft delete element inet flint_sentinel admin_blocked_macs { aa:bb:cc:dd:ee:ff }
  ```
- **From the GL.iNet Admin Panel GUI on any non-blocked machine:** Uncheck the device in Flint Sentinel first, then reboot the Flint 3 (**System → Reboot**). Since `inet flint_sentinel` is RAM-only, rebooting clears the lockout immediately and Flint Sentinel auto-restores all other policies once back online.

## 4. Database Growing Quickly (`data/sentinel.db`)

GL.iNet's connectivity monitor pings `1.1.1.1`, `8.8.8.8`, `208.67.222.222`, and `208.67.220.220` continuously, and `fw4` logs `drop wan in` ICMP replies.

- Flint Sentinel now drops these repetitive health-check ICMP pings **before** inserting into SQLite and runs automatic retention cleanup every 6 hours.
- To immediately shrink an existing database, open **Router Syslog → Database Storage & Auto-Retention** and click **Purge Noise & Vacuum Now**.

## 5. AdGuard Home Authentication (`Auth Error` in Sidebar)

On stock GL.iNet Flint 3 firmware, AdGuard Home runs with `--glinet` authentication, which requires logging in via the GL.iNet `/rpc` endpoint using your router Admin Panel password:

- In `.env`, set `ADGUARD_USERNAME=root` and `ADGUARD_PASSWORD=<your GL.iNet web admin password>`.
- Restart Flint Sentinel (`./scripts/install_service.sh --restart` or restart `uvicorn`).

## 6. Accessing Flint Sentinel From Another Device on Your LAN (with HTTPS)

By default, Flint Sentinel binds only to `127.0.0.1:8080` (local machine only), so connections to `http://<HOST_LAN_IP>:8080` will be refused until you bind `0.0.0.0`. To safely access it over HTTPS from your phone or another trusted computer:

1. In `.env`, set:
   ```env
   APP_HOST=0.0.0.0
   AUTH_USERNAME=admin
   AUTH_PASSWORD=<strong-password>
   SSL_ENABLED=true
   SSL_CERTFILE=data/certs/sentinel.crt
   SSL_KEYFILE=data/certs/sentinel.key
   ```
2. Generate the self-signed certificate (auto-includes `localhost`, `127.0.0.1`, and your Mac's LAN IP):
   ```bash
   ./scripts/generate_tls_cert.sh
   ```
3. Launch using `./scripts/run.sh` (or `./scripts/install_service.sh --apply` for background service) and open `https://<HOST_LAN_IP>:8080` (accept the self-signed certificate warning on first visit).
4. Session cookies automatically enable the `Secure` flag over HTTPS. If you enable macOS Firewall later, allow incoming connections for `.venv/bin/python`.
