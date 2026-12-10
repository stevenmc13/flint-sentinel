# Flint Sentinel

A lightweight home-network security monitor, per-device URL/category filter, VPN policy controller, firewall manager, and threat-intelligence IPS built for the **GL.iNet Flint 3 (GL-BE9300)** running stock OpenWrt-based firmware (4.x).

## Key Features

- **Overview & IDS Alerts:** Real-time detection for unknown devices, ARP/MAC-IP conflicts, internal & external port scans, DNS/DoT/DoH bypasses, router SSH brute-force attempts, suspicious outbound ports, and threat-intel hits.
- **Devices & Per-Device Timeline:** Automatic offline IEEE OUI vendor lookup, Randomized/Private MAC detection, Watchlist group with heightened IDS thresholds, slide-over **Device Inspector** (DNS, Live Connections, Alerts, Syslog), and one-click `nftables` MAC quarantine.
- **VPN Policy Manager:** Global Allow-by-Default or Deny-by-Default (Allowlist) VPN modes, per-device VPN blocking (WireGuard, OpenVPN, IPSec/IKEv2, L2TP, PPTP, WARP, Tailscale, plus optional Strict UDP/443), and automatic AdGuard Home VPN provider domain blocking.
- **Firewall Policy Manager:** Plain-English OpenWrt `fw4` custom rule builder (validated via `fw4 check`, reboot-persistent `fs_rule_*` sections), quick security templates, per-device Router Admin lockout, and live zone/rule visibility.
- **DNS & URL Filtering + Anti-Bypass:** Full GL.iNet `--glinet` `/rpc` `Admin-Token` integration with AdGuard Home (`:3000`) for per-device policies, Blocked Services, security packs, and native OpenWrt `fw4` anti-bypass DNS rules (Force Port 53 → AdGuard, Block DoT 853, Block Public DoH IPs, Block IPv6 DNS).
- **Threat Intelligence & Router IPS:** Free high-signal IP & domain feeds (Feodo Tracker C2, Spamhaus DROP, FireHOL Level 1, CINS Army, URLhaus Online, HaGeZi TIF Mini) with private/LAN/CGNAT exclusion guardrails and atomic `nftables` enforcement (`inet flint_sentinel threat_ips`).

## Architecture

- **Flint 3 (Sensor & Enforcer):** Stock GL.iNet 4.x (`fw4`/`nftables`, `conntrack`, `logd` remote syslog, AdGuard Home, Dropbear SSH with key-only auth).
- **Flint Sentinel Host (macOS / Ubuntu / Raspberry Pi):**
  - `backend/`: Python 3.14 + FastAPI + `asyncio` + SQLite (WAL mode)
  - `frontend/`: Lightweight dark-mode SOC dashboard served directly by FastAPI
  - `scripts/`: Read-only router audit (`audit_router.sh`), syslog setup (`enable_syslog.sh`), and anti-bypass DNS helper (`anti_bypass_dns.sh`)

## Quick Start

1. **Create a dedicated SSH key** and install it on your Flint 3 (`/etc/dropbear/authorized_keys`):
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/flint3_sentinel_ed25519 -C "flint-sentinel"
   cat ~/.ssh/flint3_sentinel_ed25519.pub | ssh root@192.168.8.1 "mkdir -p /etc/dropbear && cat >> /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys"
   ```
2. **Configure local environment** (never commit `.env`):
   ```bash
   cp .env.example .env
   # Edit .env with your Flint 3 IP and router admin password (for AdGuard Home --glinet auth)
   ```
3. **Install dependencies & run:**
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -r backend/requirements.txt
   .venv/bin/uvicorn backend.app.main:app --host 127.0.0.1 --port 8080
   ```
4. Open **http://127.0.0.1:8080**.
5. *(Optional)* Enable live syslog forwarding from the Flint 3:
   ```bash
   ./scripts/enable_syslog.sh <HOST_LAN_IP>          # dry-run preview
   ./scripts/enable_syslog.sh <HOST_LAN_IP> --apply  # apply
   ```
