# Flint Sentinel

A lightweight home-network security monitor, per-device DNS/URL filter controller, VPN policy enforcer, scheduled firewall manager, and threat-intelligence IPS built for the **GL.iNet Flint 3 (GL-BE9300)** running stock OpenWrt-based firmware (4.x).

## Key Features

- **Overview, Activity Trends & Bulk Alerts:** Real-time IDS detection (unknown devices, ARP/MAC-IP conflicts, internal & external port scans, DNS/DoT/DoH bypasses, router SSH brute-force attempts, suspicious outbound ports, and threat-intel hits), hourly **Activity Trend** charts (`6h`–`7d`), severity/category/search alert filters, one-click **Ack All Low** / **Ack Matching**, and **CSV / JSON export**.
- **Push Notifications:** Real-time alerts to **ntfy**, **Discord**, **Slack**, **Pushover**, or any JSON webhook with minimum severity thresholds and flood protection.
- **Devices & Per-Device Timeline:** Automatic offline IEEE OUI vendor lookup, Randomized/Private MAC detection, Watchlist group with heightened IDS thresholds, slide-over **Device Inspector** (DNS, Live Connections, Alerts, Syslog + CSV/JSON timeline export), one-click `nftables` MAC quarantine, and **automatic host self-protection** (`This Host` cannot be quarantined or locked out).
- **VPN Policy Manager (with Forced Tunnel Teardown):** Global Allow-by-Default or Deny-by-Default (Allowlist) modes, per-device VPN blocking (WireGuard, OpenVPN, IPSec/IKEv2, L2TP, PPTP, WARP, Tailscale, SSL/DTLS 443, and dynamic-port UDP tunnels like Surfshark), immediate `conntrack -D` flow termination + TCP RST / ICMP Reject rules, automatic ongoing tunnel re-enforcement, and AdGuard Home VPN provider domain blocking.
- **Firewall Policy, Scheduled Curfews & Full Ruleset Viewer:**
  - Plain-English OpenWrt `fw4` custom rule builder (`fs_rule_*`, validated via `fw4 check`, reboot-persistent) with multi-device source selection, in-place rule editing, drag-and-drop priority reordering, live `fw4` packet/byte hit counters, and quick security templates.
  - **Scheduled Internet Curfews** (`fs_sched_*`) with School Night / Weekend presets running natively in the Flint 3 kernel even when your host computer is asleep.
  - Per-device **Router Admin Access Lockout** (with automatic host self-protection).
  - **Full Flint 3 Firewall Ruleset Viewer** supporting live `nftables` (Compact Sets or Full + Set Elements) and persistent `/etc/config/firewall` with table pills, context-preserving line search, and Copy.
- **DNS & URL Filtering + Anti-Bypass + Active IP Blocks:** Full GL.iNet `--glinet` `/rpc` `Admin-Token` integration with AdGuard Home (`:3000`) for per-device policies, Blocked Services, security packs, native OpenWrt `fw4` anti-bypass DNS rules (Force Port 53 → AdGuard, Block DoT 853, Block Public DoH IPs, Block IPv6 DNS), and an **Active Blocked IPs** list with one-click unblock.
- **Threat Intelligence, Router IPS & Live Geolocation Attack Map:** Free high-signal IP & domain feeds (Feodo Tracker C2, Spamhaus DROP, FireHOL Level 1, CINS Army, URLhaus Online, HaGeZi TIF Mini) with private/LAN/CGNAT exclusion guardrails, atomic `nftables` enforcement (`inet flint_sentinel threat_ips`), and an animated **Live Blocked Attacks Geolocation Map** with SQLite-cached GeoIP, custom home location, country breakdown, and hover inspection.
- **Automatic Post-Reboot Recovery & DB Auto-Retention:** Automatically detects when the Flint 3 reboots (missing `inet flint_sentinel` table) and restores VPN policies, Router Admin lockouts, quarantined MACs, manual IP blocks, and Threat Intel IPS CIDRs; filters repetitive WAN ICMP health-check syslog noise and runs scheduled retention + `VACUUM`.
- **Optional Dashboard Login:** Opt-in HMAC-SHA256 signed `HttpOnly` cookie authentication (`AUTH_PASSWORD` in `.env`) when exposing the UI to trusted LAN devices.

## Quick Start

1. **Create a dedicated SSH key** and install it on your Flint 3 (`/etc/dropbear/authorized_keys`):
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/flint3_sentinel_ed25519 -C "flint-sentinel"
   cat ~/.ssh/flint3_sentinel_ed25519.pub | ssh root@192.168.8.1 "mkdir -p /etc/dropbear && cat >> /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys"
   ```
2. **Configure local environment** (never commit `.env`):
   ```bash
   cp .env.example .env
   # Edit .env with your Flint 3 IP, router admin password (for AdGuard --glinet auth),
   # and optionally AUTH_PASSWORD if binding APP_HOST=0.0.0.0 for LAN access.
   ```
3. **Install dependencies & run:**
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -r backend/requirements.txt
   ./scripts/run.sh
   ```
   *(Reads `APP_HOST`, `APP_PORT`, and optional `SSL_ENABLED=true` from `.env`, auto-generating a self-signed TLS cert via `./scripts/generate_tls_cert.sh` when SSL is enabled.)*
4. Open **http://127.0.0.1:8080** (or **https://<HOST_LAN_IP>:8080** when `APP_HOST=0.0.0.0` and `SSL_ENABLED=true`).
5. *(Recommended)* **Enable live syslog forwarding** from the Flint 3:
   ```bash
   ./scripts/enable_syslog.sh <HOST_LAN_IP>          # dry-run preview
   ./scripts/enable_syslog.sh <HOST_LAN_IP> --apply  # apply
   ```
6. *(Optional)* **Run Flint Sentinel automatically in the background** (`launchd` on macOS / `systemd` on Linux):
   ```bash
   ./scripts/install_service.sh          # dry-run preview
   ./scripts/install_service.sh --apply  # install & start on login
   ./scripts/install_service.sh --status # check status & logs
   ```

## Running Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## Documentation

- [Architecture & Persistence Model](docs/architecture.md)
- [Remote Server Operations & Upgrade Guide](docs/remote-operations.md)
- [Troubleshooting & Operational Notes](docs/troubleshooting.md)
- [Flint 3 Security Hardening Checklist](docs/hardening-checklist.md)
