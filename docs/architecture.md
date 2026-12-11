# Flint Sentinel Architecture

Flint Sentinel splits responsibility cleanly between the **GL.iNet Flint 3** (network sensor & kernel-level packet enforcer) and your **local host** (macOS / Linux / Raspberry Pi running FastAPI + SQLite + the dark SOC dashboard).

```mermaid
flowchart LR
  subgraph Router["GL.iNet Flint 3 (GL-BE9300)"]
    FW4["OpenWrt fw4 UCI<br/>/etc/config/firewall (Persistent)"]
    NFT["nftables table inet flint_sentinel<br/>(RAM-only, priority -10 / -9)"]
    CT["conntrack + DHCP + ARP"]
    AGH["AdGuard Home (:3000)<br/>GL.iNet --glinet Auth"]
    LOGD["logd Remote Syslog"]
  end

  subgraph Host["Flint Sentinel Host (Python / FastAPI)"]
    SSH["RouterSSHClient<br/>(30s poll + atomic nft -f -)"]
    AGHC["AdGuardClient<br/>(15s poll + per-client API)"]
    SYSLOG["Syslog UDP :5514<br/>(+ ICMP noise filter)"]
    ENG["DetectionEngine + ThreatIntel<br/>+ GeoIP + Notifier"]
    DB["SQLite (WAL)<br/>data/sentinel.db"]
    UI["Web SOC Dashboard<br/>(HTML/CSS/JS + Canvas Map)"]
  end

  CT -->|SSH poll| SSH
  SSH -->|uci + fw4 check| FW4
  SSH -->|nft -f - / conntrack -D| NFT
  AGH <-->|HTTP /rpc + /control| AGHC
  LOGD -->|UDP 5514| SYSLOG
  SSH --> ENG
  AGHC --> ENG
  SYSLOG --> ENG
  ENG --> DB
  DB --> UI
```

## Persistence Model: UCI vs. `inet flint_sentinel`

Flint Sentinel intentionally keeps high-churn IPS sets and dynamic per-device rules in an isolated `nftables` table (`inet flint_sentinel`) so stock GL.iNet / OpenWrt `fw4` rules are never corrupted, while writing permanent firewall rules and curfews to OpenWrt UCI.

| Rule / Policy Type | Router Location | Survives Router Reboot? | How Recovery Works |
| :--- | :--- | :--- | :--- |
| Custom Firewall Rules (`fs_rule_*`) | `/etc/config/firewall` (UCI) | **Yes (Native)** | Validated with `fw4 check` and committed to flash. |
| Scheduled Internet Curfews (`fs_sched_*`) | `/etc/config/firewall` (UCI) | **Yes (Native)** | Evaluated in kernel using router local time (`utc_time=0`), even when host is asleep. |
| Anti-Bypass DNS Rules (`fs_force_dns`, `fs_block_dot`, `fs_block_doh_ips`, `fs_block_dns_v6`) | `/etc/config/firewall` (UCI) | **Yes (Native)** | Committed to `/etc/config/firewall`. |
| AdGuard Per-Device Policies, Blocked Services & Domains | AdGuard Home config on Flint 3 | **Yes (Native)** | Persisted directly by AdGuard Home. |
| VPN Policies & Router Admin Lockout | `table inet flint_sentinel` (`policy_forward`, `policy_input`) | **Auto-Restored** | `poll_router_once()` detects missing `policy_forward` within 30s and re-pushes from SQLite. |
| Quarantined MACs (`quarantined_macs`) | `table inet flint_sentinel` (`forward_guard`) | **Auto-Restored** | Restored from SQLite **before** snapshot sync runs so quarantine state is never lost. |
| Quick IP Blocks (`blocked_ips`) | `table inet flint_sentinel` (`forward_guard`, `input_guard`) | **Auto-Restored** | Persisted in `app_meta.blocked_ips` and restored atomically. |
| Threat Intel IPS CIDRs (`threat_ips`) | `table inet flint_sentinel` (`forward_guard`, `input_guard`) | **Auto-Restored** | Re-pushed automatically when `app_meta.threat_ips_synced = 1`. |

## Background Loops

Four background `asyncio` loops run inside FastAPI's lifespan (`backend/app/main.py`):

1. **`router_poll_loop` (every 30s):** Collects DHCP leases, static hostnames, ARP table, live `conntrack` flows, and `inet flint_sentinel` table presence; runs post-reboot recovery if needed; runs IDS detection; auto-drops dynamic-port VPN tunnels on blocked devices.
2. **`adguard_poll_loop` (every 15s):** Pulls AdGuard Home query logs, matches domains against threat-intel feeds and DoH bypass lists, and backfills client hostnames.
3. **`threat_intel_refresh_loop` (every 6h):** Re-downloads enabled threat feeds and rebuilds in-memory CIDR/domain indexes (strictly stripping RFC1918, loopback, link-local, CGNAT, and broad `/0–/7` ranges).
4. **`db_maintenance_loop` (30s after startup, then every 6h):** Purges noisy WAN ICMP health-check rows, enforces configurable retention days (`syslog`, `dns`, acknowledged `alerts`), checkpoints WAL, and runs `VACUUM` when reclaiming space.

## Safety Guardrails

- **Host Self-Protection (`backend/app/host_guard.py`):** Dynamically detects the Sentinel host's local MAC addresses and LAN IPv4 addresses (every 15s) and refuses Router Admin Lockout, MAC Quarantine, custom router-blocking rules, and internet curfews targeting `This Host`.
- **Safe `fw4` Validation:** Every UCI change runs `fw4 check` first and automatically executes `uci revert firewall` if validation fails.
- **Opt-In Authentication (`backend/app/auth.py`):** Setting `AUTH_PASSWORD` in `.env` enables HMAC-SHA256 signed `HttpOnly` session cookies across all `/api/*` endpoints while keeping `127.0.0.1` installs login-free by default.
