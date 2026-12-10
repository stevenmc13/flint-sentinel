from __future__ import annotations

import aiosqlite
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import settings
from .oui import is_randomized_mac, lookup_mac_vendor

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    friendly_name TEXT NOT NULL DEFAULT '',
    group_tag TEXT NOT NULL DEFAULT 'general',
    vendor TEXT NOT NULL DEFAULT '',
    zone TEXT NOT NULL DEFAULT 'lan',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    is_known INTEGER NOT NULL DEFAULT 0,
    is_quarantined INTEGER NOT NULL DEFAULT 0,
    vpn_policy TEXT NOT NULL DEFAULT 'inherit',
    block_router_admin INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS dns_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    client_mac TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL DEFAULT 'A',
    status TEXT NOT NULL DEFAULT 'allowed',
    reason TEXT NOT NULL DEFAULT '',
    upstream TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_dns_client ON dns_events(client_ip);
CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_events(domain);

CREATE TABLE IF NOT EXISTS syslog_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    process TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL DEFAULT 'general',
    src_ip TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL DEFAULT '',
    dst_port INTEGER,
    proto TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_syslog_ts ON syslog_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_syslog_type ON syslog_events(event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    device_mac TEXT NOT NULL DEFAULT '',
    src_ip TEXT NOT NULL DEFAULT '',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    dedupe_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged, ts DESC);

CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_feeds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    url TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    enforce_ips INTEGER NOT NULL DEFAULT 0,
    entry_count INTEGER NOT NULL DEFAULT 0,
    last_updated TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT ''
);
"""


VALID_GROUPS = {"trusted", "watchlist", "iot", "guest", "general"}
VALID_VPN_POLICIES = {"inherit", "allow", "block", "block_strict"}


def device_display_name(dev: dict[str, Any]) -> str:
    friendly = (dev.get("friendly_name") or "").strip()
    if friendly:
        return friendly
    host = (dev.get("hostname") or "").strip()
    if host:
        return host
    vendor = (dev.get("vendor") or "").strip()
    mac = (dev.get("mac") or "").strip()
    if vendor:
        suffix = mac[-5:] if len(mac) >= 5 else mac
        return f"{vendor} ({suffix})"
    return mac


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, db_path: str | Path | None = None) -> None:
        raw_path = Path(db_path or settings.database_path)
        if not raw_path.is_absolute():
            project_root = Path(__file__).resolve().parents[2]
            raw_path = project_root / raw_path
        self.path = raw_path
        self._conn: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(SCHEMA_SQL)
        await self._migrate()
        await self._conn.commit()

    async def _migrate(self) -> None:
        async with self.conn.execute("PRAGMA table_info(devices)") as cur:
            cols = {row["name"] for row in await cur.fetchall()}
        if "friendly_name" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN friendly_name TEXT NOT NULL DEFAULT ''")
        if "group_tag" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN group_tag TEXT NOT NULL DEFAULT 'general'")
        if "vpn_policy" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN vpn_policy TEXT NOT NULL DEFAULT 'inherit'")
        if "block_router_admin" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN block_router_admin INTEGER NOT NULL DEFAULT 0")
        await self.conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_mac ON dns_events(client_mac)")
        await self.conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_mac ON alerts(device_mac)")
        # Backfill hardware vendor / Randomized MAC for existing devices missing vendor
        async with self.conn.execute("SELECT mac FROM devices WHERE vendor = ''") as cur:
            missing = [row["mac"] for row in await cur.fetchall()]
        for mac in missing:
            vendor, _ = lookup_mac_vendor(mac)
            if vendor:
                await self.conn.execute("UPDATE devices SET vendor = ? WHERE mac = ?", (vendor, mac))

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database not connected")
        return self._conn

    async def get_meta(self, key: str) -> str | None:
        async with self.conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)) as cur:
            row = await cur.fetchone()
            return row["value"] if row else None

    async def set_meta(self, key: str, value: str) -> None:
        await self.conn.execute(
            "INSERT INTO app_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        await self.conn.commit()

    async def seed_threat_feeds(self, feeds: list[dict[str, Any]]) -> None:
        for f in feeds:
            await self.conn.execute(
                """
                INSERT OR IGNORE INTO threat_feeds
                (id, name, kind, url, description, enabled, enforce_ips)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f["id"],
                    f["name"],
                    f["kind"],
                    f["url"],
                    f.get("description", ""),
                    1 if f.get("enabled", True) else 0,
                    1 if f.get("enforce_ips", False) else 0,
                ),
            )
        # Auto-migrate retired keyless URLhaus hostfile URL if present in existing DB
        await self.conn.execute(
            """
            UPDATE threat_feeds
            SET url = 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt',
                name = 'URLhaus Online Malware Domains',
                last_error = ''
            WHERE id = 'urlhaus_domains'
              AND url = 'https://urlhaus.abuse.ch/downloads/hostfile/'
            """
        )
        await self.conn.execute(
            """
            UPDATE threat_feeds
            SET url = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt',
                last_error = ''
            WHERE id = 'hagezi_tif_mini'
              AND url = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.mini.txt'
            """
        )
        await self.conn.commit()

    async def list_threat_feeds(self) -> list[dict[str, Any]]:
        async with self.conn.execute("SELECT * FROM threat_feeds ORDER BY kind ASC, name ASC") as cur:
            return [dict(r) for r in await cur.fetchall()]

    async def update_threat_feed(
        self,
        feed_id: str,
        *,
        enabled: bool | None = None,
        enforce_ips: bool | None = None,
        entry_count: int | None = None,
        last_updated: str | None = None,
        last_error: str | None = None,
    ) -> bool:
        fields: list[str] = []
        params: list[Any] = []
        if enabled is not None:
            fields.append("enabled = ?")
            params.append(1 if enabled else 0)
        if enforce_ips is not None:
            fields.append("enforce_ips = ?")
            params.append(1 if enforce_ips else 0)
        if entry_count is not None:
            fields.append("entry_count = ?")
            params.append(entry_count)
        if last_updated is not None:
            fields.append("last_updated = ?")
            params.append(last_updated)
        if last_error is not None:
            fields.append("last_error = ?")
            params.append(last_error)
        if not fields:
            return False
        params.append(feed_id)
        cur = await self.conn.execute(f"UPDATE threat_feeds SET {', '.join(fields)} WHERE id = ?", params)
        await self.conn.commit()
        return cur.rowcount > 0

    async def upsert_device(
        self,
        mac: str,
        ip: str,
        hostname: str = "",
        zone: str = "lan",
        baseline_trust: bool = False,
    ) -> dict[str, Any]:
        mac = mac.lower().strip()
        now = utc_now_iso()
        vendor, _ = lookup_mac_vendor(mac)
        async with self.conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)) as cur:
            existing = await cur.fetchone()

        if existing is None:
            is_known = 1 if baseline_trust else 0
            await self.conn.execute(
                """
                INSERT INTO devices (mac, ip, hostname, vendor, zone, first_seen, last_seen, is_known)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (mac, ip, hostname, vendor, zone, now, now, is_known),
            )
            await self.conn.commit()
            return {"status": "new", "mac": mac, "ip": ip, "hostname": hostname, "vendor": vendor, "is_known": bool(is_known)}

        old_ip = existing["ip"]
        new_hostname = hostname or existing["hostname"]
        new_vendor = existing["vendor"] or vendor
        await self.conn.execute(
            """
            UPDATE devices
            SET ip = ?, hostname = ?, vendor = ?, zone = ?, last_seen = ?
            WHERE mac = ?
            """,
            (ip or old_ip, new_hostname, new_vendor, zone or existing["zone"], now, mac),
        )
        await self.conn.commit()
        return {
            "status": "updated",
            "mac": mac,
            "ip": ip or old_ip,
            "old_ip": old_ip,
            "hostname": new_hostname,
            "vendor": new_vendor,
            "is_known": bool(existing["is_known"]),
        }

    async def backfill_hostnames_by_ip(self, names_by_ip: dict[str, str]) -> int:
        if not names_by_ip:
            return 0
        updated = 0
        for ip, name in names_by_ip.items():
            cur = await self.conn.execute(
                "UPDATE devices SET hostname = ? WHERE ip = ? AND (hostname = '' OR hostname = '*')",
                (name, ip),
            )
            updated += cur.rowcount
        if updated:
            await self.conn.commit()
        return updated

    async def prune_stale_unnamed_devices(self, *, active_macs: set[str]) -> int:
        """Remove offline, unnamed, uncustomized ghost MACs (typically old stale ARP / randomized MACs)."""
        async with self.conn.execute(
            """
            SELECT mac FROM devices
            WHERE friendly_name = ''
              AND hostname = ''
              AND notes = ''
              AND group_tag = 'general'
              AND is_quarantined = 0
              AND vpn_policy = 'inherit'
              AND block_router_admin = 0
            """
        ) as cur:
            candidates = [row["mac"] for row in await cur.fetchall()]
        to_delete = [m for m in candidates if m not in active_macs]
        for mac in to_delete:
            await self.conn.execute("DELETE FROM devices WHERE mac = ?", (mac,))
        if to_delete:
            await self.conn.commit()
        return len(to_delete)

    async def find_devices_by_ip(self, ip: str) -> list[dict[str, Any]]:
        if not ip:
            return []
        async with self.conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def get_device(self, mac: str) -> dict[str, Any] | None:
        mac = mac.lower().strip()
        async with self.conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)) as cur:
            row = await cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["display_name"] = device_display_name(d)
            return d

    async def get_device_maps(self) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        devices = await self.list_devices()
        by_ip: dict[str, dict[str, Any]] = {}
        by_mac: dict[str, dict[str, Any]] = {}
        for d in devices:
            by_mac[d["mac"]] = d
            if d.get("ip") and d["ip"] not in by_ip:
                by_ip[d["ip"]] = d
        return by_ip, by_mac

    async def list_devices(
        self,
        *,
        group_tag: str = "",
        search: str = "",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if group_tag == "unknown":
            clauses.append("is_known = 0")
        elif group_tag == "quarantined":
            clauses.append("is_quarantined = 1")
        elif group_tag and group_tag in VALID_GROUPS:
            clauses.append("group_tag = ?")
            params.append(group_tag)
        if search:
            like = f"%{search}%"
            clauses.append("(friendly_name LIKE ? OR hostname LIKE ? OR vendor LIKE ? OR ip LIKE ? OR mac LIKE ? OR notes LIKE ?)")
            params.extend([like, like, like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        async with self.conn.execute(
            f"""
            SELECT * FROM devices
            {where}
            ORDER BY
                is_quarantined DESC,
                CASE group_tag WHEN 'watchlist' THEN 0 ELSE 1 END ASC,
                is_known ASC,
                last_seen DESC
            """,
            params,
        ) as cur:
            rows = []
            for r in await cur.fetchall():
                d = dict(r)
                d["display_name"] = device_display_name(d)
                d["is_randomized_mac"] = is_randomized_mac(d["mac"])
                rows.append(d)
            return rows

    async def update_device_flags(
        self,
        mac: str,
        *,
        is_known: bool | None = None,
        is_quarantined: bool | None = None,
        friendly_name: str | None = None,
        group_tag: str | None = None,
        vpn_policy: str | None = None,
        block_router_admin: bool | None = None,
        notes: str | None = None,
    ) -> bool:
        mac = mac.lower().strip()
        fields: list[str] = []
        params: list[Any] = []
        if is_known is not None:
            fields.append("is_known = ?")
            params.append(1 if is_known else 0)
        if is_quarantined is not None:
            fields.append("is_quarantined = ?")
            params.append(1 if is_quarantined else 0)
        if friendly_name is not None:
            fields.append("friendly_name = ?")
            params.append(friendly_name.strip())
        if group_tag is not None:
            clean_group = group_tag.strip().lower()
            if clean_group not in VALID_GROUPS:
                raise ValueError(f"Invalid group_tag: {group_tag}")
            fields.append("group_tag = ?")
            params.append(clean_group)
        if vpn_policy is not None:
            clean_vpn = vpn_policy.strip().lower()
            if clean_vpn not in VALID_VPN_POLICIES:
                raise ValueError(f"Invalid vpn_policy: {vpn_policy}")
            fields.append("vpn_policy = ?")
            params.append(clean_vpn)
        if block_router_admin is not None:
            fields.append("block_router_admin = ?")
            params.append(1 if block_router_admin else 0)
        if notes is not None:
            fields.append("notes = ?")
            params.append(notes.strip())
        if not fields:
            return False
        params.append(mac)
        cur = await self.conn.execute(f"UPDATE devices SET {', '.join(fields)} WHERE mac = ?", params)
        await self.conn.commit()
        return cur.rowcount > 0

    async def get_device_timeline(
        self,
        mac: str,
        live_connections: list[dict[str, Any]] | None = None,
        *,
        limit: int = 80,
    ) -> dict[str, Any] | None:
        dev = await self.get_device(mac)
        if not dev:
            return None
        ip = dev.get("ip") or ""
        mac = dev["mac"]

        # DNS summary & recent queries
        dns_where = "client_mac = ?" if not ip else "(client_mac = ? OR client_ip = ?)"
        dns_params: tuple[Any, ...] = (mac,) if not ip else (mac, ip)

        async with self.conn.execute(
            f"SELECT COUNT(*) AS total, SUM(CASE WHEN status='blocked' THEN 1 ELSE 0 END) AS blocked FROM dns_events WHERE {dns_where}",
            dns_params,
        ) as cur:
            dns_counts = dict(await cur.fetchone())

        async with self.conn.execute(
            f"SELECT * FROM dns_events WHERE {dns_where} ORDER BY ts DESC LIMIT ?",
            (*dns_params, limit),
        ) as cur:
            recent_dns = [dict(r) for r in await cur.fetchall()]

        async with self.conn.execute(
            f"""
            SELECT domain, status, COUNT(*) AS hits
            FROM dns_events
            WHERE {dns_where}
            GROUP BY domain, status
            ORDER BY hits DESC
            LIMIT 12
            """,
            dns_params,
        ) as cur:
            top_domains = [dict(r) for r in await cur.fetchall()]

        # Alerts for this device
        alert_where = "device_mac = ?" if not ip else "(device_mac = ? OR src_ip = ?)"
        alert_params: tuple[Any, ...] = (mac,) if not ip else (mac, ip)
        async with self.conn.execute(
            f"SELECT * FROM alerts WHERE {alert_where} ORDER BY id DESC LIMIT ?",
            (*alert_params, limit),
        ) as cur:
            recent_alerts = [dict(r) for r in await cur.fetchall()]

        # Syslog events involving this IP
        recent_syslog: list[dict[str, Any]] = []
        if ip:
            async with self.conn.execute(
                "SELECT * FROM syslog_events WHERE src_ip = ? OR dst_ip = ? ORDER BY id DESC LIMIT ?",
                (ip, ip, limit),
            ) as cur:
                recent_syslog = [dict(r) for r in await cur.fetchall()]

        # Active conntrack flows involving this IP
        active_conns = []
        if ip and live_connections:
            active_conns = [c for c in live_connections if c.get("src_ip") == ip or c.get("dst_ip") == ip][:120]

        return {
            "device": dev,
            "summary": {
                "dns_total": dns_counts.get("total") or 0,
                "dns_blocked": dns_counts.get("blocked") or 0,
                "alerts_total": len(recent_alerts),
                "alerts_open": sum(1 for a in recent_alerts if not a.get("acknowledged")),
                "active_connections": len(active_conns),
                "syslog_count": len(recent_syslog),
            },
            "top_domains": top_domains,
            "recent_dns": recent_dns,
            "recent_alerts": recent_alerts,
            "recent_syslog": recent_syslog,
            "active_connections": active_conns,
        }

    async def insert_dns_events(self, events: list[dict[str, Any]]) -> int:
        if not events:
            return 0
        by_ip, _ = await self.get_device_maps()
        inserted = 0
        for ev in events:
            client_ip = ev.get("client_ip", "")
            client_mac = ev.get("client_mac", "")
            if not client_mac and client_ip in by_ip:
                client_mac = by_ip[client_ip]["mac"]
            cur = await self.conn.execute(
                """
                INSERT OR IGNORE INTO dns_events
                (ts, client_ip, client_mac, domain, qtype, status, reason, upstream, dedupe_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["ts"],
                    client_ip,
                    client_mac,
                    ev["domain"],
                    ev.get("qtype", "A"),
                    ev.get("status", "allowed"),
                    ev.get("reason", ""),
                    ev.get("upstream", ""),
                    ev.get("dedupe_key"),
                ),
            )
            if cur.rowcount > 0:
                inserted += 1
        await self.conn.commit()
        return inserted

    async def list_dns_events(
        self,
        *,
        limit: int = 100,
        search: str = "",
        client_ip: str = "",
        blocked_only: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if search:
            clauses.append("domain LIKE ?")
            params.append(f"%{search}%")
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip)
        if blocked_only:
            clauses.append("status = 'blocked'")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        async with self.conn.execute(
            f"SELECT * FROM dns_events {where} ORDER BY ts DESC LIMIT ?",
            params,
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]

    async def list_recent_dns_pairs(self, *, hours: int = 12) -> list[tuple[str, str]]:
        """Return distinct (client_ip, domain) pairs queried in the last N hours."""
        async with self.conn.execute(
            """
            SELECT DISTINCT client_ip, domain
            FROM dns_events
            WHERE client_ip != ''
              AND status = 'allowed'
              AND datetime(ts) >= datetime('now', ?)
            """,
            (f"-{hours} hours",),
        ) as cur:
            return [(row["client_ip"], row["domain"]) for row in await cur.fetchall()]

    async def insert_syslog_event(self, ev: dict[str, Any]) -> int:
        cur = await self.conn.execute(
            """
            INSERT INTO syslog_events
            (ts, severity, process, event_type, src_ip, dst_ip, dst_port, proto, message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev.get("ts") or utc_now_iso(),
                ev.get("severity", "info"),
                ev.get("process", ""),
                ev.get("event_type", "general"),
                ev.get("src_ip", ""),
                ev.get("dst_ip", ""),
                ev.get("dst_port"),
                ev.get("proto", ""),
                ev["message"],
            ),
        )
        await self.conn.commit()
        return cur.lastrowid or 0

    async def list_syslog_events(
        self,
        *,
        limit: int = 150,
        search: str = "",
        event_type: str = "",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if search:
            clauses.append("(message LIKE ? OR process LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        async with self.conn.execute(
            f"SELECT * FROM syslog_events {where} ORDER BY id DESC LIMIT ?",
            params,
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]

    async def create_alert(
        self,
        *,
        severity: str,
        category: str,
        title: str,
        details: str = "",
        device_mac: str = "",
        src_ip: str = "",
        dedupe_hash: str = "",
        cooldown_minutes: int = 15,
    ) -> int | None:
        if dedupe_hash:
            async with self.conn.execute(
                """
                SELECT id FROM alerts
                WHERE dedupe_hash = ?
                  AND datetime(ts) >= datetime('now', ?)
                LIMIT 1
                """,
                (dedupe_hash, f"-{cooldown_minutes} minutes"),
            ) as cur:
                if await cur.fetchone() is not None:
                    return None

        cur = await self.conn.execute(
            """
            INSERT INTO alerts (ts, severity, category, title, details, device_mac, src_ip, dedupe_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (utc_now_iso(), severity, category, title, details, device_mac, src_ip, dedupe_hash),
        )
        await self.conn.commit()
        return cur.lastrowid

    async def list_alerts(self, *, limit: int = 100, unacked_only: bool = False) -> list[dict[str, Any]]:
        where = "WHERE acknowledged = 0" if unacked_only else ""
        async with self.conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?",
            (limit,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]

    async def ack_alert(self, alert_id: int) -> bool:
        cur = await self.conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def overview_stats(self) -> dict[str, Any]:
        stats: dict[str, Any] = {}
        queries = {
            "total_devices": "SELECT COUNT(*) FROM devices",
            "unknown_devices": "SELECT COUNT(*) FROM devices WHERE is_known = 0",
            "watchlist_devices": "SELECT COUNT(*) FROM devices WHERE group_tag = 'watchlist'",
            "quarantined_devices": "SELECT COUNT(*) FROM devices WHERE is_quarantined = 1",
            "unacked_alerts": "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0",
            "critical_alerts": "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity IN ('critical', 'high')",
            "total_dns_events": "SELECT COUNT(*) FROM dns_events",
            "blocked_dns_events": "SELECT COUNT(*) FROM dns_events WHERE status = 'blocked'",
            "total_syslog_events": "SELECT COUNT(*) FROM syslog_events",
        }
        for key, sql in queries.items():
            async with self.conn.execute(sql) as cur:
                row = await cur.fetchone()
                stats[key] = row[0] if row else 0

        async with self.conn.execute(
            """
            SELECT domain, COUNT(*) AS hits
            FROM dns_events
            WHERE status = 'blocked'
            GROUP BY domain
            ORDER BY hits DESC
            LIMIT 8
            """
        ) as cur:
            stats["top_blocked_domains"] = [dict(r) for r in await cur.fetchall()]

        async with self.conn.execute(
            """
            SELECT client_ip, COUNT(*) AS hits
            FROM dns_events
            WHERE client_ip != ''
            GROUP BY client_ip
            ORDER BY hits DESC
            LIMIT 8
            """
        ) as cur:
            stats["top_dns_clients"] = [dict(r) for r in await cur.fetchall()]

        return stats
