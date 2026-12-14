from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import re
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .collectors.adguard import AdGuardClient
from .collectors.router_ssh import RouterSSHClient
from .collectors.syslog_server import SyslogServer, is_noisy_syslog_event
from .config import settings
from .db import Database, utc_now_iso
from .detection.engine import (
    DetectionEngine,
    VPN_PORTS_LABELS,
    VPN_PROTOCOLS_LABELS,
    _is_consumer_quic_cdn,
    detect_dtls_ssl_vpn_by_ip,
    detect_udp_vpn_tunnels_by_ip,
    detect_vpn_domain_label,
    extract_active_vpn_gateways_by_ip,
)
from .threat_intel import ThreatIntelManager
from .geoip import GeoIPService
from .host_guard import is_sentinel_host
from .notifier import AlertNotifier
from .auth import SESSION_COOKIE_NAME, SessionAuthManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("flint-sentinel")


class AppState:
    def __init__(self) -> None:
        self.db = Database()
        self.ssh = RouterSSHClient()
        self.adguard = AdGuardClient()
        self.threat_intel = ThreatIntelManager(self.db)
        self.geoip = GeoIPService(self.db)
        self.notifier = AlertNotifier(self.db)
        self.auth = SessionAuthManager(self.db)
        self.db.set_alert_callback(self.notifier.schedule_alert)
        self.engine = DetectionEngine(self.db, threat_intel=self.threat_intel)
        self.syslog: SyslogServer | None = None
        self.bg_tasks: list[asyncio.Task] = []

        self.router_status: dict[str, Any] = {"ok": False, "last_poll": None, "error": "Not polled yet"}
        self.adguard_status: dict[str, Any] = {"ok": False, "last_poll": None, "error": "Not polled yet"}
        self.syslog_status: dict[str, Any] = {"running": False, "port": settings.syslog_port, "received": 0, "filtered": 0, "error": ""}
        self.router_threat_count: int = 0
        self.live_connections: list[dict[str, Any]] = []
        self.active_macs: set[str] = set()
        self.reconcile_lock = asyncio.Lock()


state = AppState()


async def handle_syslog_event(ev: dict[str, Any]) -> None:
    state.syslog_status["received"] += 1
    if is_noisy_syslog_event(ev):
        state.syslog_status["filtered"] += 1
        return
    try:
        await state.db.insert_syslog_event(ev)
        await state.engine.process_syslog_event(ev)
    except Exception as exc:
        logger.warning("Failed to process syslog event: %s", exc)


async def _load_blocked_ips() -> list[str]:
    raw = await state.db.get_meta("blocked_ips")
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return [str(x).strip() for x in parsed if str(x).strip()] if isinstance(parsed, list) else []
    except Exception:
        return []


async def _reconcile_router_after_reboot(snap: Any) -> list[str]:
    """Detect missing RAM-only inet flint_sentinel table/chains (e.g. after a Flint 3 reboot) and restore them."""
    async with state.reconcile_lock:
        # One-time baseline detection of whether threat_ips was already synced before this feature existed
        ti_flag = await state.db.get_meta("threat_ips_synced")
        if snap.ips_table_present and ti_flag is None:
            try:
                cnt = await state.ssh.get_threat_ips_count()
                state.router_threat_count = cnt
                await state.db.set_meta("threat_ips_synced", "1" if cnt > 0 else "0")
            except Exception:
                pass

        if snap.ips_table_present and snap.policy_chains_present:
            return []

        devices = await state.db.list_devices()
        mode = (await state.db.get_meta("default_vpn_mode")) or "allow"
        blocked_gateways = await _load_blocked_vpn_gateways()
        blocked_ips = await _load_blocked_ips()
        quarantined_macs = [
            d["mac"].lower()
            for d in devices
            if d.get("is_quarantined") and not is_sentinel_host(mac=d["mac"], ip=d.get("ip") or "")
        ]
        has_vpn_or_admin = (
            mode != "allow"
            or any((d.get("vpn_policy") or "inherit") != "inherit" for d in devices)
            or any(
                d.get("block_router_admin") and not is_sentinel_host(mac=d["mac"], ip=d.get("ip") or "")
                for d in devices
            )
            or any(bool(v) for v in blocked_gateways.values())
        )
        should_restore_threat_ips = (await state.db.get_meta("threat_ips_synced")) == "1"

        restored: list[str] = []

        if not snap.policy_chains_present and has_vpn_or_admin:
            try:
                sync_res = await _sync_firewall_policies_to_router(drop_all_blocked=False, allow_poll=False)
                restored.append(
                    f"VPN/Admin policies (mode={sync_res.get('default_vpn_mode', mode)}, "
                    f"admin_lockout={sync_res.get('admin_blocked_count', 0)})"
                )
            except Exception as exc:
                logger.warning("Auto-restore of VPN/Admin policies after router reboot failed: %s", exc)

        if not snap.ips_table_present:
            if quarantined_macs or blocked_ips:
                try:
                    set_res = await state.ssh.restore_ips_sets(
                        quarantined_macs=quarantined_macs,
                        blocked_ips=blocked_ips,
                    )
                    if set_res["quarantined_macs"]:
                        snap.quarantined_macs = sorted(set(snap.quarantined_macs) | set(quarantined_macs))
                        restored.append(f"{set_res['quarantined_macs']} quarantined MAC(s)")
                    if set_res["blocked_ips"]:
                        restored.append(f"{set_res['blocked_ips']} blocked IP(s)")
                except Exception as exc:
                    logger.warning("Auto-restore of IPS sets after router reboot failed: %s", exc)

            if should_restore_threat_ips:
                try:
                    cidrs = await state.threat_intel.get_router_enforcement_cidrs()
                    if cidrs:
                        pushed = await state.ssh.sync_threat_ips(cidrs)
                        state.router_threat_count = pushed
                        restored.append(f"{pushed:,} Threat Intel IPS CIDRs")
                except Exception as exc:
                    logger.warning("Auto-restore of Threat Intel IPS set after router reboot failed: %s", exc)

        if restored:
            summary = ", ".join(restored)
            logger.info("Flint 3 reboot/flush detected — auto-restored: %s", summary)
            await state.db.create_alert(
                severity="low",
                category="router_recovery",
                title="Flint 3 reboot detected — restored Sentinel firewall & IPS rules",
                details=f"Automatically re-applied RAM-only nftables policies after router reconnect: {summary}.",
                dedupe_hash="router_nft_recovery",
                cooldown_minutes=10,
            )
        return restored


async def poll_router_once(*, allow_auto_drop: bool = True) -> None:
    snap = await state.ssh.collect_snapshot()
    if snap.ok:
        try:
            await _reconcile_router_after_reboot(snap)
        except Exception as exc:
            logger.warning("Post-reboot nftables reconciliation error: %s", exc)

    state.router_status = {
        "ok": snap.ok,
        "last_poll": utc_now_iso(),
        "error": snap.error,
        "device_count": len(snap.devices),
        "connection_count": len(snap.connections),
        "quarantined_count": len(snap.quarantined_macs),
    }
    if snap.ok:
        state.live_connections = snap.connections
        state.active_macs = {d["mac"].lower() for d in snap.devices}
        await state.engine.process_router_snapshot(snap.devices, snap.connections, snap.quarantined_macs)
        if allow_auto_drop:
            try:
                await _auto_enforce_blocked_vpns()
            except Exception as exc:
                logger.debug("Auto VPN enforcement check skipped: %s", exc)


async def poll_adguard_once() -> None:
    status_res = await state.adguard.get_status()
    ok, events, err = await state.adguard.fetch_querylog(limit=150)
    state.adguard_status = {
        "ok": ok and status_res.get("ok", False),
        "last_poll": utc_now_iso(),
        "error": err or status_res.get("error", ""),
        "protection_enabled": (status_res.get("data") or {}).get("protection_enabled"),
        "version": (status_res.get("data") or {}).get("version"),
    }
    if ok and events:
        inserted = await state.db.insert_dns_events(events)
        if inserted > 0:
            await state.engine.process_dns_events(events[:inserted])
    if status_res.get("ok"):
        auto_names = await state.adguard.get_auto_client_names()
        if auto_names:
            await state.db.backfill_hostnames_by_ip(auto_names)


async def router_poll_loop() -> None:
    while True:
        try:
            await poll_router_once()
        except Exception as exc:
            logger.warning("Router poll error: %s", exc)
        await asyncio.sleep(30)


async def adguard_poll_loop() -> None:
    while True:
        try:
            await poll_adguard_once()
        except Exception as exc:
            logger.warning("AdGuard poll error: %s", exc)
        await asyncio.sleep(15)


async def threat_intel_refresh_loop() -> None:
    # Refresh every 6 hours; initial cache load happens at startup
    while True:
        await asyncio.sleep(6 * 3600)
        try:
            await state.threat_intel.refresh_feeds()
        except Exception as exc:
            logger.warning("Scheduled threat-intel refresh error: %s", exc)


async def db_maintenance_loop() -> None:
    # Run an initial retention & noise cleanup 30s after startup, then every 6 hours
    await asyncio.sleep(30)
    while True:
        try:
            res = await state.db.run_retention_cleanup(purge_noise=True, vacuum=False)
            if res["total_deleted"] > 0:
                logger.info(
                    "DB maintenance purged %s rows (noise=%s, syslog=%s, dns=%s, alerts=%s, vacuum=%s, reclaimed=%.1f MB)",
                    f"{res['total_deleted']:,}",
                    f"{res['deleted_noise']:,}",
                    f"{res['deleted_syslog']:,}",
                    f"{res['deleted_dns']:,}",
                    f"{res['deleted_alerts']:,}",
                    res["vacuumed"],
                    res["reclaimed_bytes"] / (1024 * 1024),
                )
        except Exception as exc:
            logger.warning("Scheduled DB maintenance error: %s", exc)
        await asyncio.sleep(6 * 3600)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await state.db.connect()
    await state.threat_intel.init()
    state.syslog = SyslogServer(settings.syslog_bind_host, settings.syslog_port, handle_syslog_event)
    try:
        await state.syslog.start()
        state.syslog_status["running"] = True
        logger.info("Syslog UDP listener started on %s:%s", settings.syslog_bind_host, settings.syslog_port)
    except Exception as exc:
        state.syslog_status["running"] = False
        state.syslog_status["error"] = str(exc)
        logger.warning("Could not start syslog listener: %s", exc)

    state.bg_tasks = [
        asyncio.create_task(router_poll_loop()),
        asyncio.create_task(adguard_poll_loop()),
        asyncio.create_task(threat_intel_refresh_loop()),
        asyncio.create_task(db_maintenance_loop()),
    ]
    yield
    for task in state.bg_tasks:
        task.cancel()
    if state.syslog:
        state.syslog.stop()
    await state.db.close()


app = FastAPI(
    title="Flint Sentinel",
    description="Home network security monitor, DNS filter controller, and lightweight IPS for GL.iNet Flint 3.",
    version="0.2.0",
    lifespan=lifespan,
)

AUTH_EXEMPT_PATHS = {"/", "/favicon.ico", "/api/health", "/api/auth/status", "/api/auth/login", "/api/auth/logout"}


@app.middleware("http")
async def enforce_optional_auth(request: Request, call_next):
    if not state.auth.enabled:
        return await call_next(request)
    path = request.url.path
    if path in AUTH_EXEMPT_PATHS or path.startswith("/static/"):
        return await call_next(request)
    if path.startswith("/api/"):
        token = request.cookies.get(SESSION_COOKIE_NAME)
        user = await state.auth.verify_token(token)
        if not user:
            return JSONResponse({"detail": "Authentication required"}, status_code=401)
    return await call_next(request)


class DeviceUpdatePayload(BaseModel):
    is_known: bool | None = None
    friendly_name: str | None = None
    group_tag: str | None = None
    notes: str | None = None


def _attach_device(
    item: dict[str, Any],
    by_ip: dict[str, dict[str, Any]],
    by_mac: dict[str, dict[str, Any]],
    *,
    ip_key: str = "src_ip",
    mac_key: str = "device_mac",
) -> dict[str, Any]:
    mac = (item.get(mac_key) or "").lower()
    ip = item.get(ip_key) or ""
    dev = by_mac.get(mac) or by_ip.get(ip)
    out = dict(item)
    if dev:
        out["device_name"] = dev["display_name"]
        out["device_group"] = dev["group_tag"]
        out["resolved_mac"] = dev["mac"]
    else:
        out["device_name"] = ""
        out["device_group"] = ""
        out["resolved_mac"] = mac
    return out


class DomainPayload(BaseModel):
    domain: str


class IPBlockPayload(BaseModel):
    ip: str


class DeviceFilteringPayload(BaseModel):
    use_global_settings: bool = False
    filtering_enabled: bool = True
    safebrowsing_enabled: bool = False
    parental_enabled: bool = False
    safesearch_enabled: bool = False
    use_global_blocked_services: bool = False
    blocked_services: list[str] = []


class DevicePresetPayload(BaseModel):
    preset_id: str
    enable: bool = True


class AntiBypassPayload(BaseModel):
    force_dns: bool | None = None
    block_dot: bool | None = None
    block_doh_ips: bool | None = None
    block_dns_v6: bool | None = None


class ThreatFeedUpdatePayload(BaseModel):
    enabled: bool | None = None
    enforce_ips: bool | None = None


class HomeLocationPayload(BaseModel):
    auto_detect: bool = False
    lat: float | None = None
    lon: float | None = None
    label: str = ""


class GlobalFirewallModePayload(BaseModel):
    default_vpn_mode: str  # allow | deny | deny_strict


class DeviceFirewallPolicyPayload(BaseModel):
    vpn_policy: str | None = None  # inherit | allow | block | block_strict
    block_router_admin: bool | None = None
    sync_vpn_domains: bool = True


class CustomFirewallRulePayload(BaseModel):
    name: str
    src: str = "lan"
    dest: str = "wan"
    target: str = "REJECT"  # REJECT | DROP | ACCEPT
    proto: str = "tcp udp"
    src_ip: str = ""
    src_mac: str = ""
    src_macs: list[str] = Field(default_factory=list)
    dest_ip: str = ""
    dest_port: str = ""
    log: bool = True
    enabled: bool | None = None


class ReorderFirewallRulesPayload(BaseModel):
    rule_ids: list[str]


class ToggleFirewallRulePayload(BaseModel):
    enabled: bool


class BulkAckPayload(BaseModel):
    severity: str = ""
    category: str = ""
    search: str = ""


class MaintenanceCleanupPayload(BaseModel):
    syslog_days: int | None = None
    dns_days: int | None = None
    alerts_days: int | None = None
    purge_noise: bool = True
    vacuum: bool = True
    save_only: bool = False


class NotificationConfigPayload(BaseModel):
    enabled: bool | None = None
    min_severity: str | None = None
    ntfy_url: str | None = None
    ntfy_token: str | None = None
    clear_ntfy_token: bool = False
    webhook_url: str | None = None
    pushover_token: str | None = None
    clear_pushover_token: bool = False
    pushover_user: str | None = None


class ScheduledCurfewPayload(BaseModel):
    name: str
    start_time: str
    stop_time: str
    weekdays: list[str]
    src: str = "lan"
    dest: str = "wan"
    src_mac: str = ""
    proto: str = "all"
    dest_port: str = ""
    log: bool = True


class LoginPayload(BaseModel):
    username: str
    password: str


FIREWALL_RULE_TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "block_outbound_ssh",
        "name": "Block Outbound SSH (Port 22)",
        "description": "Stops LAN or selected Watchlist devices from SSH-ing out to external servers or VPS attack boxes.",
        "src": "lan",
        "dest": "wan",
        "target": "REJECT",
        "proto": "tcp",
        "dest_port": "22",
    },
    {
        "id": "block_tor_ports",
        "name": "Block Outbound Tor Ports",
        "description": "Blocks common Tor ORPort/Directory/SOCKS ports (9001, 9030, 9050, 9150).",
        "src": "lan",
        "dest": "wan",
        "target": "REJECT",
        "proto": "tcp",
        "dest_port": "9001 9030 9050 9150",
    },
    {
        "id": "block_smb_rdp",
        "name": "Block Outbound SMB & RDP (445, 3389)",
        "description": "Blocks outbound Windows file-sharing (SMB 445) and Remote Desktop (RDP 3389) to the internet.",
        "src": "lan",
        "dest": "wan",
        "target": "REJECT",
        "proto": "tcp",
        "dest_port": "445 3389",
    },
    {
        "id": "block_bittorrent",
        "name": "Block BitTorrent Ports (6881-6889)",
        "description": "Blocks standard BitTorrent peer-to-peer ports outbound.",
        "src": "lan",
        "dest": "wan",
        "target": "REJECT",
        "proto": "tcp udp",
        "dest_port": "6881-6889",
    },
    {
        "id": "block_telnet_ftp",
        "name": "Block Insecure Telnet & FTP (21, 23)",
        "description": "Blocks legacy plaintext FTP and Telnet outbound.",
        "src": "lan",
        "dest": "wan",
        "target": "REJECT",
        "proto": "tcp",
        "dest_port": "21 23",
    },
]


def _effective_vpn_mode(device_policy: str, global_mode: str) -> str:
    vp = device_policy or "inherit"
    if vp == "allow":
        return "allowed"
    if vp == "block":
        return "blocked"
    if vp == "block_strict":
        return "blocked_strict"
    if global_mode == "deny_strict":
        return "blocked_strict"
    if global_mode == "deny":
        return "blocked"
    return "allowed"


async def _load_blocked_vpn_gateways() -> dict[str, list[str]]:
    raw = await state.db.get_meta("blocked_vpn_gateways")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


async def _recent_vpn_dns_clients(hours: int = 12) -> set[str]:
    clients: set[str] = set()
    for client_ip, domain in await state.db.list_recent_dns_pairs(hours=hours):
        if detect_vpn_domain_label(domain):
            clients.add(client_ip)
    return clients


async def _auto_enforce_blocked_vpns() -> None:
    """If a VPN-blocked device establishes a tunnel on a dynamic port/gateway, automatically block & drop it."""
    mode = (await state.db.get_meta("default_vpn_mode")) or "allow"
    devices = await state.db.list_devices()
    blocked_by_ip: dict[str, dict[str, Any]] = {}
    for d in devices:
        eff = _effective_vpn_mode(d.get("vpn_policy") or "inherit", mode)
        if eff != "allowed" and d.get("ip"):
            blocked_by_ip[d["ip"]] = d
    if not blocked_by_ip or not state.live_connections:
        return

    vpn_dns_clients = await _recent_vpn_dns_clients(hours=12)
    active_gws = extract_active_vpn_gateways_by_ip(state.live_connections, vpn_dns_clients=vpn_dns_clients)
    offending_macs: set[str] = set()
    for ip, dev in blocked_by_ip.items():
        if active_gws.get(ip):
            offending_macs.add(dev["mac"].lower())

    if offending_macs:
        logger.info("Auto-dropping active VPN tunnel(s) on blocked MAC(s): %s", ", ".join(sorted(offending_macs)))
        await _sync_firewall_policies_to_router(drop_macs=offending_macs, allow_poll=False)


async def _sync_firewall_policies_to_router(
    *,
    drop_macs: set[str] | None = None,
    drop_all_blocked: bool = False,
    allow_poll: bool = True,
) -> dict[str, Any]:
    mode = (await state.db.get_meta("default_vpn_mode")) or "allow"
    devices = await state.db.list_devices()
    vpn_allowed: list[str] = []
    vpn_blocked: list[str] = []
    vpn_strict: list[str] = []
    admin_blocked: list[str] = []

    blocked_devices: list[dict[str, Any]] = []
    allowed_mac_set: set[str] = set()

    for d in devices:
        mac = d["mac"].lower()
        vp = d.get("vpn_policy") or "inherit"
        eff = _effective_vpn_mode(vp, mode)
        if vp == "allow":
            vpn_allowed.append(mac)
        elif vp == "block":
            vpn_blocked.append(mac)
        elif vp == "block_strict":
            vpn_blocked.append(mac)
            vpn_strict.append(mac)
        if d.get("block_router_admin"):
            if is_sentinel_host(mac=mac, ip=d.get("ip") or ""):
                logger.warning("Self-protection: skipped admin lockout for Flint Sentinel host %s (%s)", mac, d.get("ip") or "")
                await state.db.update_device_flags(mac, block_router_admin=False)
            else:
                admin_blocked.append(mac)

        if eff == "allowed":
            allowed_mac_set.add(mac)
        else:
            blocked_devices.append({**d, "mac": mac, "effective_vpn": eff})

    # Load persisted blocked VPN gateway IPs and clear any device that is now allowed
    blocked_gateways = await _load_blocked_vpn_gateways()
    for mac in list(blocked_gateways.keys()):
        if mac.lower() in allowed_mac_set:
            blocked_gateways.pop(mac, None)

    target_macs = {m.lower() for m in (drop_macs or set())}
    targets_to_drop = [
        d for d in blocked_devices if drop_all_blocked or d["mac"] in target_macs
    ]

    newly_detected_gateways: list[str] = []
    if targets_to_drop:
        # Grab fresh conntrack flows from the router so newly connected tunnels are caught immediately
        conns = list(state.live_connections)
        try:
            if len(targets_to_drop) == 1 and targets_to_drop[0].get("ip"):
                fresh = await state.ssh.fetch_live_conntrack(src_ip=targets_to_drop[0]["ip"])
            else:
                fresh = await state.ssh.fetch_live_conntrack()
            if fresh:
                conns = conns + fresh
        except Exception as exc:
            logger.debug("Live conntrack fetch before VPN drop failed: %s", exc)

        vpn_dns_clients = await _recent_vpn_dns_clients(hours=12)
        gateways_by_ip = extract_active_vpn_gateways_by_ip(conns, vpn_dns_clients=vpn_dns_clients)
        for d in targets_to_drop:
            ip = d.get("ip") or ""
            found_set = set(gateways_by_ip.get(ip, set()))
            # Also harvest any VPN server IPs that previously triggered FLINT_SENTINEL_VPN_BLOCK
            # (prevents VPN apps like Surfshark from pivoting from port 51820/500 to dynamic ports on the same IP)
            for prev_dst in await state.db.list_recent_vpn_blocked_dsts(ip, hours=24):
                if not _is_consumer_quic_cdn(prev_dst):
                    found_set.add(prev_dst)
            found = sorted(found_set)
            if found:
                existing = set(blocked_gateways.get(d["mac"], []))
                merged = sorted(existing | found_set)[:24]
                blocked_gateways[d["mac"]] = merged
                newly_detected_gateways.extend(found)

    await state.db.set_meta("blocked_vpn_gateways", json.dumps(blocked_gateways))

    active_blocked_gateways = {
        mac: gws for mac, gws in blocked_gateways.items() if mac.lower() not in allowed_mac_set and gws
    }

    res = await state.ssh.sync_firewall_policies(
        default_vpn_mode=mode,
        vpn_allowed_macs=vpn_allowed,
        vpn_blocked_macs=vpn_blocked,
        vpn_strict_macs=vpn_strict,
        admin_blocked_macs=admin_blocked,
        vpn_blocked_gateways=active_blocked_gateways,
    )

    terminated_flows = 0
    if targets_to_drop:
        flush_targets = [
            {
                "ip": d.get("ip") or "",
                "strict": d["effective_vpn"] == "blocked_strict",
                "gateway_ips": active_blocked_gateways.get(d["mac"], []),
            }
            for d in targets_to_drop
            if d.get("ip")
        ]
        if flush_targets:
            try:
                terminated_flows = await state.ssh.terminate_vpn_connections(flush_targets)
            except Exception as exc:
                logger.warning("Failed to flush active VPN conntrack flows: %s", exc)
        if allow_poll and terminated_flows > 0:
            try:
                await poll_router_once(allow_auto_drop=False)
            except Exception:
                pass

    res["terminated_flows"] = terminated_flows
    res["blocked_gateways"] = sorted(set(newly_detected_gateways))
    return res


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "router_host": settings.router_host,
        "ssh_key_exists": settings.resolved_ssh_key_path.exists(),
        "router": state.router_status,
        "adguard": state.adguard_status,
        "syslog": state.syslog_status,
    }


@app.get("/api/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    if not state.auth.enabled:
        return {"auth_enabled": False, "authenticated": True, "username": ""}
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = await state.auth.verify_token(token)
    return {"auth_enabled": True, "authenticated": bool(user), "username": user or ""}


@app.post("/api/auth/login")
async def auth_login(body: LoginPayload, request: Request, response: Response) -> dict[str, Any]:
    if not state.auth.enabled:
        return {"ok": True, "auth_enabled": False, "authenticated": True}
    if not state.auth.verify_credentials(body.username, body.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = await state.auth.issue_token(body.username.strip())
    max_age = max(1, int(settings.auth_session_hours or 168)) * 3600
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=(request.url.scheme == "https"),
        samesite="lax",
        max_age=max_age,
        path="/",
    )
    return {"ok": True, "auth_enabled": True, "authenticated": True, "username": body.username.strip()}


@app.post("/api/auth/logout")
async def auth_logout(response: Response) -> dict[str, Any]:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True, "authenticated": False}


@app.get("/api/overview")
async def overview() -> dict[str, Any]:
    stats = await state.db.overview_stats()
    by_ip, by_mac = await state.db.get_device_maps()
    alerts = [
        _attach_device(a, by_ip, by_mac, ip_key="src_ip", mac_key="device_mac")
        for a in await state.db.list_alerts(limit=15, unacked_only=True)
    ]
    stats["top_dns_clients"] = [
        _attach_device(c, by_ip, by_mac, ip_key="client_ip", mac_key="client_mac")
        for c in stats.get("top_dns_clients", [])
    ]
    db_bytes = state.db.path.stat().st_size if state.db.path.exists() else 0
    return {
        "stats": stats,
        "router": state.router_status,
        "adguard": state.adguard_status,
        "syslog": state.syslog_status,
        "db_bytes": db_bytes,
        "recent_alerts": alerts,
    }


@app.get("/api/overview/trends")
async def overview_trends(hours: int = Query(24, ge=6, le=168)) -> dict[str, Any]:
    return await state.db.get_activity_trends(hours=hours)


@app.post("/api/collect/now")
async def collect_now() -> dict[str, Any]:
    await asyncio.gather(poll_router_once(), poll_adguard_once())
    return {
        "router": state.router_status,
        "adguard": state.adguard_status,
    }


@app.get("/api/devices")
async def list_devices(
    group_tag: str = Query(""),
    search: str = Query(""),
    active_only: bool = Query(False),
) -> dict[str, Any]:
    devices = await state.db.list_devices(group_tag=group_tag, search=search)
    for d in devices:
        d["is_online"] = d["mac"] in state.active_macs if state.active_macs else True
        d["is_sentinel_host"] = is_sentinel_host(mac=d["mac"], ip=d.get("ip") or "")
    if active_only and state.active_macs:
        devices = [d for d in devices if d["is_online"]]
    return {"devices": devices}


@app.post("/api/devices/prune-stale")
async def prune_stale_devices() -> dict[str, Any]:
    removed = await state.db.prune_stale_unnamed_devices(active_macs=state.active_macs)
    return {"ok": True, "removed": removed}


@app.get("/api/devices/{mac}/timeline")
async def device_timeline(mac: str, limit: int = Query(80, ge=10, le=300)) -> dict[str, Any]:
    timeline = await state.db.get_device_timeline(mac, state.live_connections, limit=limit)
    if timeline is None:
        raise HTTPException(status_code=404, detail="Device not found")
    dev = timeline.get("device") or {}
    dev["is_sentinel_host"] = is_sentinel_host(mac=dev.get("mac") or "", ip=dev.get("ip") or "")
    return timeline


@app.get("/api/devices/{mac}/timeline/export")
async def export_device_timeline(
    mac: str,
    fmt: str = Query("json", alias="format"),
    limit: int = Query(250, ge=10, le=500),
) -> Response:
    timeline = await state.db.get_device_timeline(mac, state.live_connections, limit=limit)
    if timeline is None:
        raise HTTPException(status_code=404, detail="Device not found")
    clean_fmt = fmt.strip().lower()
    safe_mac = mac.lower().replace(":", "-")
    if clean_fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=["source", "ts", "severity_or_status", "category_or_type", "detail", "src_ip", "dst_ip"],
        )
        writer.writeheader()
        for a in timeline.get("recent_alerts", []):
            writer.writerow(
                {
                    "source": "alert",
                    "ts": a.get("ts", ""),
                    "severity_or_status": a.get("severity", ""),
                    "category_or_type": a.get("category", ""),
                    "detail": f"{a.get('title', '')} — {a.get('details', '')}".strip(" —"),
                    "src_ip": a.get("src_ip", ""),
                    "dst_ip": "",
                }
            )
        for d in timeline.get("recent_dns", []):
            writer.writerow(
                {
                    "source": "dns",
                    "ts": d.get("ts", ""),
                    "severity_or_status": d.get("status", ""),
                    "category_or_type": d.get("qtype", ""),
                    "detail": f"{d.get('domain', '')} ({d.get('reason', '')})".strip(),
                    "src_ip": d.get("client_ip", ""),
                    "dst_ip": "",
                }
            )
        for s in timeline.get("recent_syslog", []):
            writer.writerow(
                {
                    "source": "syslog",
                    "ts": s.get("ts", ""),
                    "severity_or_status": s.get("severity", ""),
                    "category_or_type": s.get("event_type", ""),
                    "detail": s.get("message", ""),
                    "src_ip": s.get("src_ip", ""),
                    "dst_ip": s.get("dst_ip", ""),
                }
            )
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="flint-sentinel-device-{safe_mac}.csv"'},
        )
    if clean_fmt == "json":
        return PlainTextResponse(
            json.dumps(timeline, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="flint-sentinel-device-{safe_mac}.json"'},
        )
    raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")


@app.patch("/api/devices/{mac}")
async def update_device(mac: str, body: DeviceUpdatePayload) -> dict[str, Any]:
    try:
        ok = await state.db.update_device_flags(
            mac,
            is_known=body.is_known,
            friendly_name=body.friendly_name,
            group_tag=body.group_tag,
            notes=body.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"ok": True, "device": await state.db.get_device(mac)}


@app.post("/api/devices/{mac}/quarantine")
async def quarantine_device(mac: str) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if is_sentinel_host(mac=mac, ip=(dev or {}).get("ip") or ""):
        raise HTTPException(
            status_code=400,
            detail="Self-protection: cannot quarantine the host running Flint Sentinel.",
        )
    try:
        await state.ssh.quarantine_mac(mac)
        await state.db.update_device_flags(mac, is_quarantined=True)
        await state.db.create_alert(
            severity="medium",
            category="ips_action",
            title=f"Device {mac} quarantined via nftables",
            details="Outbound and forwarded traffic from this MAC is now dropped on the Flint 3.",
            device_mac=mac.lower(),
        )
        return {"ok": True, "mac": mac.lower(), "quarantined": True}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.delete("/api/devices/{mac}/quarantine")
async def unquarantine_device(mac: str) -> dict[str, Any]:
    try:
        await state.ssh.unquarantine_mac(mac)
        await state.db.update_device_flags(mac, is_quarantined=False)
        return {"ok": True, "mac": mac.lower(), "quarantined": False}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/ips/blocked")
async def ips_list_blocked() -> dict[str, Any]:
    persisted = set(await _load_blocked_ips())
    live = set(await state.ssh.get_blocked_ips())
    all_ips = sorted(persisted | live)
    return {
        "ok": True,
        "ips": [
            {"ip": ip, "active_on_router": ip in live, "persisted": ip in persisted}
            for ip in all_ips
        ],
    }


@app.post("/api/ips/block-ip")
async def ips_block_ip(body: IPBlockPayload) -> dict[str, Any]:
    clean_ip = body.ip.strip()
    try:
        await state.ssh.block_ip(clean_ip)
        current = set(await _load_blocked_ips())
        current.add(clean_ip)
        await state.db.set_meta("blocked_ips", json.dumps(sorted(current)))
        return {"ok": True, "ip": clean_ip}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/ips/block-ip")
async def ips_unblock_ip(ip: str = Query(...)) -> dict[str, Any]:
    clean_ip = ip.strip()
    try:
        await state.ssh.unblock_ip(clean_ip)
        current = set(await _load_blocked_ips())
        current.discard(clean_ip)
        await state.db.set_meta("blocked_ips", json.dumps(sorted(current)))
        return {"ok": True, "ip": clean_ip}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/router/anti-bypass")
async def get_anti_bypass() -> dict[str, Any]:
    return await state.ssh.get_anti_bypass_status()


@app.post("/api/router/anti-bypass")
async def update_anti_bypass(body: AntiBypassPayload) -> dict[str, Any]:
    try:
        return await state.ssh.update_anti_bypass_rules(
            force_dns=body.force_dns,
            block_dot=body.block_dot,
            block_doh_ips=body.block_doh_ips,
            block_dns_v6=body.block_dns_v6,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/threat-intel")
async def get_threat_intel() -> dict[str, Any]:
    feeds = await state.db.list_threat_feeds()
    state.router_threat_count = await state.ssh.get_threat_ips_count()
    return {
        "feeds": feeds,
        "summary": {
            **state.threat_intel.summary(),
            "router_enforced_ips": state.router_threat_count,
        },
    }


@app.post("/api/threat-intel/refresh")
async def refresh_threat_intel() -> dict[str, Any]:
    results = await state.threat_intel.refresh_feeds()
    feeds = await state.db.list_threat_feeds()
    return {
        "ok": True,
        "results": results,
        "feeds": feeds,
        "summary": {
            **state.threat_intel.summary(),
            "router_enforced_ips": state.router_threat_count,
        },
    }


@app.patch("/api/threat-intel/feeds/{feed_id}")
async def update_threat_feed(feed_id: str, body: ThreatFeedUpdatePayload) -> dict[str, Any]:
    ok = await state.db.update_threat_feed(
        feed_id,
        enabled=body.enabled,
        enforce_ips=body.enforce_ips,
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Threat feed not found")
    await state.threat_intel.load_from_cache()
    return {"ok": True, "feeds": await state.db.list_threat_feeds(), "summary": state.threat_intel.summary()}


@app.post("/api/threat-intel/sync-router")
async def sync_threat_intel_to_router() -> dict[str, Any]:
    cidrs = await state.threat_intel.get_router_enforcement_cidrs()
    if not cidrs:
        raise HTTPException(
            status_code=400,
            detail="No IP threat feeds loaded with IPS enforcement enabled. Click 'Update Feeds Now' first.",
        )
    try:
        pushed = await state.ssh.sync_threat_ips(cidrs)
        state.router_threat_count = await state.ssh.get_threat_ips_count()
        await state.db.set_meta("threat_ips_synced", "1")
        return {
            "ok": True,
            "pushed_entries": pushed,
            "router_enforced_ips": state.router_threat_count,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.delete("/api/threat-intel/sync-router")
async def clear_threat_intel_on_router() -> dict[str, Any]:
    try:
        await state.ssh.clear_threat_ips()
        state.router_threat_count = 0
        await state.db.set_meta("threat_ips_synced", "0")
        return {"ok": True, "router_enforced_ips": 0}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/threat-intel/lookup")
async def threat_intel_lookup(q: str = Query(..., min_length=2)) -> dict[str, Any]:
    target = q.strip().lower()
    ip_hits = state.threat_intel.match_ip(target)
    domain_hits = state.threat_intel.match_domain(target)
    return {
        "query": target,
        "matched": bool(ip_hits or domain_hits),
        "ip_feeds": ip_hits,
        "domain_feeds": domain_hits,
    }


ATTACK_MAP_WINDOWS: dict[str, int | None] = {
    "1h": 1,
    "6h": 6,
    "24h": 24,
    "7d": 24 * 7,
    "all": None,
}


@app.get("/api/threat-intel/attack-map")
async def get_threat_attack_map(
    scope: str = Query("ips"),
    window: str = Query("24h"),
    limit: int = Query(100, ge=10, le=200),
) -> dict[str, Any]:
    clean_scope = scope.strip().lower()
    if clean_scope not in ("ips", "all_wan"):
        raise HTTPException(status_code=400, detail="scope must be 'ips' or 'all_wan'")
    clean_window = window.strip().lower()
    if clean_window not in ATTACK_MAP_WINDOWS:
        raise HTTPException(status_code=400, detail="window must be one of: 1h, 6h, 24h, 7d, all")

    hours = ATTACK_MAP_WINDOWS[clean_window]
    agg = await state.db.get_blocked_attack_origins(scope=clean_scope, hours=hours, limit=limit)
    items = agg["items"]
    home_task = state.geoip.get_home_location(fallback_wan_ip=agg.get("observed_wan_ip") or "")
    geo_task = state.geoip.lookup_ips([it["ip"] for it in items], max_remote=100)
    by_ip_task = state.db.get_device_maps()
    home, geo_map, (by_ip, _) = await asyncio.gather(home_task, geo_task, by_ip_task)

    attacks: list[dict[str, Any]] = []
    country_stats: dict[str, dict[str, Any]] = {}
    inbound_hits = 0
    outbound_hits = 0
    ungeolocated = 0

    for it in items:
        ip = it["ip"]
        geo = geo_map.get(ip)
        if it["direction"] == "outbound":
            outbound_hits += it["hits"]
        else:
            inbound_hits += it["hits"]

        if not geo:
            ungeolocated += 1
            continue

        lan_devices = []
        for lip in it.get("lan_ips") or []:
            dev = by_ip.get(lip)
            lan_devices.append(dev["display_name"] if dev else lip)

        feeds = state.threat_intel.match_ip(ip)
        attacks.append(
            {
                **it,
                "lat": geo["lat"],
                "lon": geo["lon"],
                "country": geo.get("country") or "Unknown",
                "country_code": geo.get("country_code") or "",
                "city": geo.get("city") or "",
                "isp": geo.get("isp") or "",
                "asn": geo.get("asn") or "",
                "feeds": feeds,
                "lan_devices": lan_devices,
            }
        )

        cc = geo.get("country_code") or "??"
        cname = geo.get("country") or "Unknown"
        cs = country_stats.get(cc)
        if cs is None:
            cs = {"country_code": cc, "country": cname, "hits": 0, "ips": set()}
            country_stats[cc] = cs
        cs["hits"] += it["hits"]
        cs["ips"].add(ip)

    top_countries = [
        {
            "country_code": c["country_code"],
            "country": c["country"],
            "hits": c["hits"],
            "unique_ips": len(c["ips"]),
        }
        for c in sorted(country_stats.values(), key=lambda x: (x["hits"], len(x["ips"])), reverse=True)[:10]
    ]

    return {
        "ok": True,
        "scope": clean_scope,
        "window": clean_window,
        "home": home,
        "attacks": attacks,
        "ungeolocated_count": ungeolocated,
        "top_countries": top_countries,
        "summary": {
            "total_hits": agg["total_hits"],
            "total_unique_ips": agg["total_unique_ips"],
            "mapped_ips": len(attacks),
            "countries_count": len(country_stats),
            "inbound_hits": inbound_hits,
            "outbound_hits": outbound_hits,
        },
        "fetched_at": utc_now_iso(),
    }


@app.post("/api/threat-intel/attack-map/home")
async def update_attack_map_home(body: HomeLocationPayload) -> dict[str, Any]:
    if body.auto_detect:
        agg = await state.db.get_blocked_attack_origins(scope="all_wan", hours=24, limit=5)
        home = await state.geoip.get_home_location(
            fallback_wan_ip=agg.get("observed_wan_ip") or "",
            force_refresh=True,
        )
        return {"ok": True, "home": home}

    if body.lat is None or body.lon is None:
        raise HTTPException(status_code=400, detail="Provide both lat and lon, or set auto_detect=true")
    try:
        home = await state.geoip.set_home_location(lat=body.lat, lon=body.lon, label=body.label)
        return {"ok": True, "home": home}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/threat-intel/attack-map/world-geo")
async def get_attack_map_world_geo() -> dict[str, Any]:
    topo = await state.geoip.get_world_topojson()
    return {"ok": topo is not None, "topology": topo}


@app.get("/api/firewall/policies")
async def get_firewall_policies() -> dict[str, Any]:
    mode = (await state.db.get_meta("default_vpn_mode")) or "allow"
    devices = await state.db.list_devices()

    # Separate live active conntrack VPN tunnels from historical 12h VPN DNS lookups
    live_vpn_tunnels_by_ip: dict[str, set[str]] = {}
    recent_vpn_dns_by_ip: dict[str, set[str]] = {}

    for c in state.live_connections:
        src = c.get("src_ip") or ""
        dport = c.get("dst_port")
        proto = (c.get("proto") or "").lower()
        if not src:
            continue
        if dport in VPN_PORTS_LABELS:
            live_vpn_tunnels_by_ip.setdefault(src, set()).add(f"{VPN_PORTS_LABELS[dport]} (:{dport})")
        elif proto in VPN_PROTOCOLS_LABELS:
            live_vpn_tunnels_by_ip.setdefault(src, set()).add(VPN_PROTOCOLS_LABELS[proto])

    for src, labels in detect_dtls_ssl_vpn_by_ip(state.live_connections).items():
        live_vpn_tunnels_by_ip.setdefault(src, set()).update(labels)

    vpn_dns_clients: set[str] = set()
    for client_ip, domain in await state.db.list_recent_dns_pairs(hours=12):
        label = detect_vpn_domain_label(domain)
        if label:
            vpn_dns_clients.add(client_ip)
            recent_vpn_dns_by_ip.setdefault(client_ip, set()).add(label)

    for src, labels in detect_udp_vpn_tunnels_by_ip(
        state.live_connections, vpn_dns_clients=vpn_dns_clients
    ).items():
        live_vpn_tunnels_by_ip.setdefault(src, set()).update(labels)

    enriched_devices = []
    for d in devices:
        vp = d.get("vpn_policy") or "inherit"
        if vp == "allow":
            effective = "allowed"
        elif vp == "block":
            effective = "blocked"
        elif vp == "block_strict":
            effective = "blocked_strict"
        else:
            effective = "blocked_strict" if mode == "deny_strict" else ("blocked" if mode == "deny" else "allowed")
        ip = d.get("ip") or ""
        enriched_devices.append(
            {
                **d,
                "is_online": d["mac"] in state.active_macs if state.active_macs else True,
                "is_sentinel_host": is_sentinel_host(mac=d["mac"], ip=ip),
                "effective_vpn": effective,
                "active_vpn_tunnels": sorted(live_vpn_tunnels_by_ip.get(ip, set()))[:6],
                "recent_vpn_dns": sorted(recent_vpn_dns_by_ip.get(ip, set()))[:4],
            }
        )

    preview = await state.ssh.get_active_policy_rules_preview()
    return {
        "default_vpn_mode": mode,
        "devices": enriched_devices,
        "router_preview": preview,
    }


@app.post("/api/firewall/global-mode")
async def set_global_firewall_mode(body: GlobalFirewallModePayload) -> dict[str, Any]:
    mode = body.default_vpn_mode.strip().lower()
    if mode not in ("allow", "deny", "deny_strict"):
        raise HTTPException(status_code=400, detail="Mode must be 'allow', 'deny', or 'deny_strict'")
    await state.db.set_meta("default_vpn_mode", mode)
    try:
        sync_res = await _sync_firewall_policies_to_router(drop_all_blocked=(mode != "allow"))
        return {"ok": True, "default_vpn_mode": mode, "sync": sync_res}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.put("/api/firewall/devices/{mac}")
async def update_device_firewall_policy(mac: str, body: DeviceFirewallPolicyPayload) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    if body.block_router_admin is True and is_sentinel_host(mac=dev["mac"], ip=dev.get("ip") or ""):
        raise HTTPException(
            status_code=400,
            detail="Self-protection: cannot block Router Admin Access for the host running Flint Sentinel.",
        )
    try:
        await state.db.update_device_flags(
            mac,
            vpn_policy=body.vpn_policy,
            block_router_admin=body.block_router_admin,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    domain_sync_error = ""
    if body.sync_vpn_domains and body.vpn_policy in ("block", "block_strict", "allow"):
        try:
            await state.adguard.toggle_preset_for_client(
                preset_id="vpn_providers",
                enable=body.vpn_policy in ("block", "block_strict"),
                mac=dev["mac"],
                ip=dev.get("ip") or "",
            )
        except Exception as exc:
            domain_sync_error = str(exc)

    should_drop = body.vpn_policy in ("block", "block_strict", "inherit")
    try:
        sync_res = await _sync_firewall_policies_to_router(
            drop_macs={dev["mac"]} if should_drop else None
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Saved in DB, but Flint 3 nftables sync failed: {exc}") from exc

    return {
        "ok": True,
        "device": await state.db.get_device(mac),
        "sync": sync_res,
        "domain_sync_error": domain_sync_error,
    }


@app.post("/api/firewall/devices/{mac}/drop-vpn")
async def drop_device_active_vpn(mac: str) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        sync_res = await _sync_firewall_policies_to_router(drop_macs={dev["mac"]})
        return {"ok": True, "mac": dev["mac"], "sync": sync_res}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/firewall/sync")
async def sync_firewall_policies_now() -> dict[str, Any]:
    try:
        res = await _sync_firewall_policies_to_router(drop_all_blocked=True)
        return {"ok": True, "sync": res}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/firewall/rules")
async def get_firewall_rules() -> dict[str, Any]:
    fw = await state.ssh.get_firewall_overview()
    devices = await state.db.list_devices()
    for d in devices:
        d["is_online"] = d["mac"] in state.active_macs if state.active_macs else True
        d["is_sentinel_host"] = is_sentinel_host(mac=d["mac"], ip=d.get("ip") or "")
    return {
        **fw,
        "templates": FIREWALL_RULE_TEMPLATES,
        "devices": devices,
    }


@app.get("/api/firewall/ruleset")
async def get_firewall_ruleset(source: str = Query("nft_compact")) -> dict[str, Any]:
    clean_source = source.strip().lower()
    if clean_source not in ("nft_compact", "nft_full", "uci"):
        raise HTTPException(status_code=400, detail="source must be 'nft_compact', 'nft_full', or 'uci'")
    res = await state.ssh.get_full_firewall_ruleset(source=clean_source)
    res["fetched_at"] = utc_now_iso()
    return res


async def _extract_and_guard_custom_rule_macs(body: CustomFirewallRulePayload) -> list[str]:
    all_macs: list[str] = []
    for raw_m in ([body.src_mac] if body.src_mac.strip() else []) + list(body.src_macs or []):
        for part in re.split(r"[\s,]+", (raw_m or "").strip()):
            cm = part.strip().lower()
            if cm and cm not in all_macs:
                all_macs.append(cm)

    if (
        body.target.strip().upper() in ("REJECT", "DROP")
        and body.dest.strip().lower() in ("router", "")
        and (all_macs or body.src_ip.strip())
    ):
        if body.src_ip.strip() and is_sentinel_host(ip=body.src_ip.strip()):
            raise HTTPException(
                status_code=400,
                detail="Self-protection: cannot create a router-blocking rule targeting the host running Flint Sentinel.",
            )
        for m in all_macs:
            dev = await state.db.get_device(m)
            resolved_ip = (dev or {}).get("ip") or ""
            if is_sentinel_host(mac=m, ip=resolved_ip):
                raise HTTPException(
                    status_code=400,
                    detail="Self-protection: cannot create a router-blocking rule targeting the host running Flint Sentinel.",
                )
    return all_macs


@app.post("/api/firewall/rules")
async def create_firewall_rule(body: CustomFirewallRulePayload) -> dict[str, Any]:
    all_macs = await _extract_and_guard_custom_rule_macs(body)
    section_id = f"fs_rule_{secrets.token_hex(4)}"
    try:
        fw = await state.ssh.create_custom_firewall_rule(
            section_id=section_id,
            name=body.name,
            src=body.src,
            dest=body.dest,
            target=body.target,
            proto=body.proto,
            src_ip=body.src_ip,
            src_macs=all_macs,
            dest_ip=body.dest_ip,
            dest_port=body.dest_port,
            log=body.log,
            enabled=True if body.enabled is None else body.enabled,
        )
        return {"ok": True, "section_id": section_id, **fw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.put("/api/firewall/rules/{section_id}")
async def update_firewall_rule(section_id: str, body: CustomFirewallRulePayload) -> dict[str, Any]:
    all_macs = await _extract_and_guard_custom_rule_macs(body)
    try:
        fw = await state.ssh.update_custom_firewall_rule(
            section_id=section_id,
            name=body.name,
            src=body.src,
            dest=body.dest,
            target=body.target,
            proto=body.proto,
            src_ip=body.src_ip,
            src_macs=all_macs,
            dest_ip=body.dest_ip,
            dest_port=body.dest_port,
            log=body.log,
            enabled=body.enabled,
        )
        return {"ok": True, "section_id": section_id, **fw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/firewall/rules/reorder")
async def reorder_firewall_rules(body: ReorderFirewallRulesPayload) -> dict[str, Any]:
    try:
        fw = await state.ssh.reorder_custom_firewall_rules(body.rule_ids)
        return {"ok": True, **fw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/firewall/schedules")
async def create_firewall_schedule(body: ScheduledCurfewPayload) -> dict[str, Any]:
    if body.src_mac.strip():
        dev = await state.db.get_device(body.src_mac.strip())
        if is_sentinel_host(mac=body.src_mac.strip(), ip=(dev or {}).get("ip") or ""):
            raise HTTPException(
                status_code=400,
                detail="Self-protection: cannot schedule an internet curfew targeting the host running Flint Sentinel.",
            )
    section_id = f"fs_sched_{secrets.token_hex(4)}"
    try:
        fw = await state.ssh.create_scheduled_curfew(
            section_id=section_id,
            name=body.name,
            start_time=body.start_time,
            stop_time=body.stop_time,
            weekdays=body.weekdays,
            src=body.src,
            dest=body.dest,
            src_mac=body.src_mac,
            proto=body.proto,
            dest_port=body.dest_port,
            log=body.log,
            enabled=True,
        )
        return {"ok": True, "section_id": section_id, **fw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.patch("/api/firewall/rules/{section_id}")
async def toggle_firewall_rule(section_id: str, body: ToggleFirewallRulePayload) -> dict[str, Any]:
    try:
        fw = await state.ssh.toggle_custom_firewall_rule(section_id, body.enabled)
        return {"ok": True, **fw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.delete("/api/firewall/rules/{section_id}")
async def delete_firewall_rule(section_id: str) -> dict[str, Any]:
    try:
        fw = await state.ssh.delete_custom_firewall_rule(section_id)
        return {"ok": True, **fw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/dns")
async def list_dns(
    limit: int = Query(100, ge=1, le=500),
    search: str = Query(""),
    client_ip: str = Query(""),
    blocked_only: bool = Query(False),
) -> dict[str, Any]:
    by_ip, by_mac = await state.db.get_device_maps()
    events = [
        _attach_device(e, by_ip, by_mac, ip_key="client_ip", mac_key="client_mac")
        for e in await state.db.list_dns_events(
            limit=limit,
            search=search,
            client_ip=client_ip,
            blocked_only=blocked_only,
        )
    ]
    return {"events": events}


@app.get("/api/dns/rules")
async def list_dns_rules() -> dict[str, Any]:
    ok, rules, err = await state.adguard.get_user_rules()
    return {"ok": ok, "rules": rules, "error": err}


@app.post("/api/dns/block")
async def block_domain(body: DomainPayload) -> dict[str, Any]:
    try:
        rules = await state.adguard.block_domain(body.domain)
        return {"ok": True, "rules": rules}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/dns/block")
async def unblock_domain(domain: str = Query(...)) -> dict[str, Any]:
    try:
        rules = await state.adguard.unblock_domain(domain)
        return {"ok": True, "rules": rules}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/adguard/services")
async def list_adguard_services() -> dict[str, Any]:
    ok, services, err = await state.adguard.get_all_services()
    return {"ok": ok, "services": services, "error": err}


@app.get("/api/devices/{mac}/filtering")
async def get_device_filtering(mac: str) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    return await state.adguard.get_device_policy(dev["mac"], dev.get("ip") or "")


@app.put("/api/devices/{mac}/filtering")
async def update_device_filtering(mac: str, body: DeviceFilteringPayload) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        return await state.adguard.upsert_device_policy(
            display_name=dev["display_name"],
            mac=dev["mac"],
            ip=dev.get("ip") or "",
            use_global_settings=body.use_global_settings,
            filtering_enabled=body.filtering_enabled,
            safebrowsing_enabled=body.safebrowsing_enabled,
            parental_enabled=body.parental_enabled,
            safesearch_enabled=body.safesearch_enabled,
            use_global_blocked_services=body.use_global_blocked_services,
            blocked_services=body.blocked_services,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/devices/{mac}/filtering/domain")
async def block_device_domain(mac: str, body: DomainPayload) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    client_ident = dev.get("ip") or dev["mac"]
    try:
        await state.adguard.block_domains_for_client([body.domain], client_ident)
        return await state.adguard.get_device_policy(dev["mac"], dev.get("ip") or "")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/devices/{mac}/filtering/domain")
async def unblock_device_domain(mac: str, domain: str = Query(...)) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    idents = {x.lower().strip() for x in (dev.get("ip") or "", dev["mac"]) if x}
    try:
        await state.adguard.unblock_domains_for_client([domain], idents)
        return await state.adguard.get_device_policy(dev["mac"], dev.get("ip") or "")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/devices/{mac}/filtering/preset")
async def toggle_device_preset(mac: str, body: DevicePresetPayload) -> dict[str, Any]:
    dev = await state.db.get_device(mac)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        return await state.adguard.toggle_preset_for_client(
            preset_id=body.preset_id,
            enable=body.enable,
            mac=dev["mac"],
            ip=dev.get("ip") or "",
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/syslog")
async def list_syslog(
    limit: int = Query(150, ge=1, le=500),
    search: str = Query(""),
    event_type: str = Query(""),
) -> dict[str, Any]:
    by_ip, by_mac = await state.db.get_device_maps()
    events = [
        _attach_device(e, by_ip, by_mac, ip_key="src_ip", mac_key="device_mac")
        for e in await state.db.list_syslog_events(limit=limit, search=search, event_type=event_type)
    ]
    return {"events": events}


@app.get("/api/connections")
async def list_connections(search: str = Query("")) -> dict[str, Any]:
    by_ip, by_mac = await state.db.get_device_maps()
    enriched = []
    for c in state.live_connections:
        item = _attach_device(c, by_ip, by_mac, ip_key="src_ip", mac_key="src_mac")
        dst_dev = by_ip.get(c.get("dst_ip") or "")
        item["dst_device_name"] = dst_dev["display_name"] if dst_dev else ""
        item["dst_resolved_mac"] = dst_dev["mac"] if dst_dev else ""
        enriched.append(item)
    if search:
        s = search.lower()
        enriched = [
            c
            for c in enriched
            if s in (c.get("src_ip") or "").lower()
            or s in (c.get("dst_ip") or "").lower()
            or s in (c.get("device_name") or "").lower()
            or s in (c.get("dst_device_name") or "").lower()
            or s in str(c.get("dst_port") or "")
            or s in (c.get("proto") or "").lower()
        ]
    return {"connections": enriched[:250], "total": len(enriched)}


@app.get("/api/alerts")
async def list_alerts(
    limit: int = Query(100, ge=1, le=500),
    unacked_only: bool = Query(False),
    severity: str = Query(""),
    category: str = Query(""),
    search: str = Query(""),
) -> dict[str, Any]:
    by_ip, by_mac = await state.db.get_device_maps()
    alerts = [
        _attach_device(a, by_ip, by_mac, ip_key="src_ip", mac_key="device_mac")
        for a in await state.db.list_alerts(
            limit=limit,
            unacked_only=unacked_only,
            severity=severity,
            category=category,
            search=search,
        )
    ]
    categories = await state.db.list_alert_categories()
    return {"alerts": alerts, "categories": categories}


@app.get("/api/alerts/export")
async def export_alerts(
    fmt: str = Query("csv", alias="format"),
    limit: int = Query(500, ge=1, le=5000),
    unacked_only: bool = Query(False),
    severity: str = Query(""),
    category: str = Query(""),
    search: str = Query(""),
) -> Response:
    by_ip, by_mac = await state.db.get_device_maps()
    alerts = [
        _attach_device(a, by_ip, by_mac, ip_key="src_ip", mac_key="device_mac")
        for a in await state.db.list_alerts(
            limit=limit,
            unacked_only=unacked_only,
            severity=severity,
            category=category,
            search=search,
        )
    ]
    clean_fmt = fmt.strip().lower()
    if clean_fmt == "csv":
        buf = io.StringIO()
        fields = ["id", "ts", "severity", "category", "acknowledged", "device_name", "src_ip", "device_mac", "title", "details"]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for a in alerts:
            writer.writerow(a)
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="flint-sentinel-alerts.csv"'},
        )
    if clean_fmt == "json":
        return PlainTextResponse(
            json.dumps({"exported_at": utc_now_iso(), "count": len(alerts), "alerts": alerts}, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="flint-sentinel-alerts.json"'},
        )
    raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")


@app.post("/api/alerts/ack-bulk")
async def ack_alerts_bulk(body: BulkAckPayload) -> dict[str, Any]:
    count = await state.db.ack_alerts_bulk(
        severity=body.severity,
        category=body.category,
        search=body.search,
    )
    return {"ok": True, "acknowledged": count}


@app.post("/api/alerts/{alert_id}/ack")
async def ack_alert(alert_id: int) -> dict[str, Any]:
    ok = await state.db.ack_alert(alert_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"ok": True}


@app.get("/api/notifications/config")
async def get_notification_config() -> dict[str, Any]:
    return await state.notifier.get_public_config()


@app.put("/api/notifications/config")
async def update_notification_config(body: NotificationConfigPayload) -> dict[str, Any]:
    try:
        cfg = await state.notifier.save_config(
            enabled=body.enabled,
            min_severity=body.min_severity,
            ntfy_url=body.ntfy_url,
            ntfy_token=body.ntfy_token,
            clear_ntfy_token=body.clear_ntfy_token,
            webhook_url=body.webhook_url,
            pushover_token=body.pushover_token,
            clear_pushover_token=body.clear_pushover_token,
            pushover_user=body.pushover_user,
        )
        return {"ok": True, "config": cfg}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/notifications/test")
async def test_notification() -> dict[str, Any]:
    res = await state.notifier.dispatch_alert(
        {
            "severity": "high",
            "category": "test",
            "title": "Flint Sentinel test notification",
            "details": "Your push notification channel is connected and working.",
            "src_ip": settings.router_host,
        },
        force=True,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "Notification delivery failed")
    return res


@app.get("/api/maintenance/storage")
async def get_maintenance_storage() -> dict[str, Any]:
    stats = await state.db.get_storage_stats()
    return {
        **stats,
        "syslog_filtered_session": state.syslog_status.get("filtered", 0),
    }


@app.post("/api/maintenance/cleanup")
async def run_maintenance_cleanup(body: MaintenanceCleanupPayload) -> dict[str, Any]:
    try:
        cfg = await state.db.set_retention_config(
            syslog_days=body.syslog_days,
            dns_days=body.dns_days,
            alerts_days=body.alerts_days,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if body.save_only:
        return {"ok": True, "retention": cfg, "storage": await state.db.get_storage_stats()}

    res = await state.db.run_retention_cleanup(
        syslog_days=cfg["syslog_days"],
        dns_days=cfg["dns_days"],
        alerts_days=cfg["alerts_days"],
        purge_noise=body.purge_noise,
        vacuum=body.vacuum,
    )
    return {
        **res,
        "retention": cfg,
        "storage": await state.db.get_storage_stats(),
    }


FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    fav_file = FRONTEND_DIR / "favicon.svg"
    if fav_file.exists():
        return FileResponse(str(fav_file), media_type="image/svg+xml")
    return Response(status_code=204)


@app.get("/")
async def index():
    index_file = FRONTEND_DIR / "index.html"
    if not index_file.exists():
        return {"message": "Flint Sentinel API running. Frontend not found."}
    return FileResponse(str(index_file))
