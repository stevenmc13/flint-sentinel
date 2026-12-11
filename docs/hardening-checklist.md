# Flint 3 (GL-BE9300) Security Hardening Checklist

Run `./scripts/audit_router.sh` first to inspect your router's current baseline (strictly read-only).

## 1. Router Admin & SSH Lockdown
- [ ] Use a dedicated SSH key (`~/.ssh/flint3_sentinel_ed25519`) in `/etc/dropbear/authorized_keys`.
- [ ] Once key login is verified, disable SSH password authentication (`PasswordAuth=off`, `RootPasswordAuth=off`) in LuCI (`System -> Administration -> SSH Access`) or UCI.
- [ ] Confirm WAN remote administration (HTTP/HTTPS/SSH on WAN) is disabled.
- [ ] Block untrusted, IoT, and kid devices from router management ports (`22, 80, 443, 3000, 8080, 8443`) using **Firewall Policy → Router Admin Access Lockout** *(Flint Sentinel automatically protects `This Host` from accidental lockout)*.
- [ ] Place the Flint 3 where the physical reset button and Ethernet ports aren't casually accessible.

## 2. Internal Network Segmentation & Device Grouping
- [ ] Assign friendly names and groups (**Trusted**, **Watchlist**, **IoT**, **Guest**) in **Devices & IPS** (click any device to open the Device Inspector).
- [ ] Put **Watchlist** devices on heightened IDS thresholds (internal port-scan and DNS-bypass alerts trigger faster and at higher severity).
- [ ] Put IoT and guest devices on isolated Guest/VLAN subnets with **AP/Client Isolation** enabled in the GL.iNet Admin Panel.
- [ ] Configure bedtime/study schedules for managed devices in **Firewall Policy → Scheduled Internet Curfews** (persisted natively in OpenWrt `fw4`).

## 3. Anti-Bypass DNS & Domain Filtering
- [ ] Enable AdGuard Home to handle all client DNS requests so per-client IPs appear in **DNS & URL Filter**.
- [ ] Enable all 4 native OpenWrt `fw4` rules in **DNS & URL Filter → Anti-Bypass DNS Defense**:
  - **Force LAN DNS (Port 53 → AdGuard)**
  - **Block DNS-over-TLS (Port 853)**
  - **Block Direct-IP DoH Resolvers (Port 443)**
  - **Block External IPv6 DNS (Ports 53 & 853)**
- [ ] Apply per-device security packs (**DoH & Private Relay Blocker**, **Commercial VPN & Tunnel Portals**, **Web Proxies & Tor**) from the **Device Inspector → Filtering** tab.

## 4. VPN Enforcement & Threat Intelligence IPS
- [ ] For strict VPN control (defeating MAC randomization), switch **VPN Policy** to **Deny VPNs by Default (Allowlist)** and mark only approved devices as **Allow VPN**.
- [ ] In **Threat Intel & IPS**, click **Update Feeds Now** and **Sync to Flint 3 IPS** to enforce Feodo Tracker C2, Spamhaus DROP, and FireHOL Level 1 directly in `nftables` (automatically restored if the Flint 3 reboots).

## 5. Telemetry, Notifications & Reliability
- [ ] Enable remote syslog forwarding from the Flint 3 (`./scripts/enable_syslog.sh <HOST_LAN_IP> --apply`).
- [ ] Configure push notifications in **Overview & Alerts → Alert Push Notifications** (ntfy, Discord, Slack, Pushover, or webhook) for `High & Critical` alerts.
- [ ] Install Flint Sentinel as a background service (`./scripts/install_service.sh --apply`) so monitoring and automatic post-reboot policy recovery stay active 24/7.
- [ ] If exposing the dashboard on your LAN (`APP_HOST=0.0.0.0`), set `AUTH_PASSWORD` in `.env` to enable session login.
