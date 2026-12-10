from __future__ import annotations

import bisect
import ipaddress
import logging
import re
from pathlib import Path
from typing import Any

import httpx

from .db import Database, utc_now_iso

logger = logging.getLogger("flint-sentinel.threat-intel")

DEFAULT_THREAT_FEEDS: list[dict[str, Any]] = [
    {
        "id": "feodo_c2",
        "name": "Feodo Tracker Botnet C2 (abuse.ch)",
        "kind": "ip",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "description": "High-confidence active ransomware & banking trojan C2 servers. Very low false positives.",
        "enabled": True,
        "enforce_ips": True,
    },
    {
        "id": "spamhaus_drop",
        "name": "Spamhaus DROP",
        "kind": "ip",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "description": "Hijacked & cybercrime-controlled CIDR blocks curated for zero-false-positive router blocking.",
        "enabled": True,
        "enforce_ips": True,
    },
    {
        "id": "firehol_l1",
        "name": "FireHOL Level 1",
        "kind": "ip",
        "url": "https://iplists.firehol.org/files/firehol_level1.netset",
        "description": "Aggregated high-confidence active attacker, botnet, and scanner CIDRs.",
        "enabled": True,
        "enforce_ips": True,
    },
    {
        "id": "cins_army",
        "name": "CINS Army Active Scanners",
        "kind": "ip",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "description": "Large list of active external port-scanners and brute-force IPs (IDS-only by default).",
        "enabled": False,
        "enforce_ips": False,
    },
    {
        "id": "urlhaus_domains",
        "name": "URLhaus Online Malware Domains",
        "kind": "domain",
        "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt",
        "description": "Active online URLhaus malware-distribution domains matched in real time against LAN DNS queries.",
        "enabled": True,
        "enforce_ips": False,
    },
    {
        "id": "hagezi_tif_mini",
        "name": "HaGeZi Threat Intelligence Feeds (Mini)",
        "kind": "domain",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
        "description": "Curated malware, C2, phishing, scam, and cryptojacking domains (lightweight TIF edition).",
        "enabled": True,
        "enforce_ips": False,
    },
]

# Safety net: NEVER allow threat feeds to block private, loopback, link-local, CGNAT, or multicast ranges
PROTECTED_NETWORKS = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
]

DOMAIN_VALID_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def is_safe_public_network(net: ipaddress.IPv4Network) -> bool:
    """Return True only if net is strictly public routable IPv4 and does not overlap protected ranges."""
    if net.prefixlen < 8:
        # Refuse overly broad blocks (e.g., /0 - /7) to prevent accidental mass outages
        return False
    for protected in PROTECTED_NETWORKS:
        if net.overlaps(protected):
            return False
    return True


def parse_ip_feed(text: str) -> list[ipaddress.IPv4Network]:
    raw_nets: list[ipaddress.IPv4Network] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        try:
            net = ipaddress.IPv4Network(token, strict=False)
        except ValueError:
            continue
        if is_safe_public_network(net):
            raw_nets.append(net)
    return list(ipaddress.collapse_addresses(raw_nets))


def parse_domain_feed(text: str) -> set[str]:
    domains: set[str] = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].split("!", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        # Supports hostfile ("127.0.0.1 bad.com" or "0.0.0.0 bad.com") and plain domain lists
        candidate = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
        candidate = candidate.strip().rstrip(".")
        if candidate in ("localhost", "localhost.localdomain"):
            continue
        if DOMAIN_VALID_RE.match(candidate):
            domains.add(candidate)
    return domains


class ThreatIntelManager:
    """Downloads, caches, and indexes IP/CIDR and domain threat intelligence feeds."""

    def __init__(self, db: Database, cache_dir: Path | None = None) -> None:
        self.db = db
        self.cache_dir = cache_dir or (Path(__file__).resolve().parents[2] / "data" / "feeds")
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # Per-feed parsed structures
        self._ip_feeds: dict[str, list[ipaddress.IPv4Network]] = {}
        self._domain_feeds: dict[str, set[str]] = {}

        # Fast combined indexes for O(log N) IP lookup & O(1) domain lookup
        self._exact_ips: dict[int, set[str]] = {}
        self._cidr_starts: list[int] = []
        self._cidr_entries: list[tuple[int, int, str]] = []  # (start_int, end_int, feed_id)
        self._domains_index: dict[str, set[str]] = {}
        self._feed_names: dict[str, str] = {f["id"]: f["name"] for f in DEFAULT_THREAT_FEEDS}

    async def init(self) -> None:
        await self.db.seed_threat_feeds(DEFAULT_THREAT_FEEDS)
        await self.load_from_cache()

    async def load_from_cache(self) -> None:
        feeds = await self.db.list_threat_feeds()
        self._feed_names = {f["id"]: f["name"] for f in feeds}
        self._ip_feeds.clear()
        self._domain_feeds.clear()

        for f in feeds:
            if not f["enabled"]:
                continue
            cache_file = self.cache_dir / f"{f['id']}.txt"
            if not cache_file.exists():
                continue
            text = cache_file.read_text(encoding="utf-8", errors="replace")
            if f["kind"] == "ip":
                self._ip_feeds[f["id"]] = parse_ip_feed(text)
            else:
                self._domain_feeds[f["id"]] = parse_domain_feed(text)

        self._rebuild_indexes()

    def _rebuild_indexes(self) -> None:
        exact: dict[int, set[str]] = {}
        cidrs: list[tuple[int, int, str]] = []

        for feed_id, nets in self._ip_feeds.items():
            for net in nets:
                start = int(net.network_address)
                end = int(net.broadcast_address)
                if start == end:
                    exact.setdefault(start, set()).add(feed_id)
                else:
                    cidrs.append((start, end, feed_id))

        cidrs.sort(key=lambda x: x[0])
        self._exact_ips = exact
        self._cidr_entries = cidrs
        self._cidr_starts = [c[0] for c in cidrs]

        dom_idx: dict[str, set[str]] = {}
        for feed_id, doms in self._domain_feeds.items():
            for d in doms:
                dom_idx.setdefault(d, set()).add(feed_id)
        self._domains_index = dom_idx

    async def refresh_feeds(self, feed_ids: list[str] | None = None) -> dict[str, Any]:
        feeds = await self.db.list_threat_feeds()
        self._feed_names = {f["id"]: f["name"] for f in feeds}
        results: dict[str, Any] = {}

        async with httpx.AsyncClient(
            timeout=25.0,
            follow_redirects=True,
            headers={"User-Agent": "Flint-Sentinel/0.3 (+local-home-ips)"},
        ) as client:
            for f in feeds:
                fid = f["id"]
                if feed_ids is not None and fid not in feed_ids:
                    continue
                if not f["enabled"]:
                    self._ip_feeds.pop(fid, None)
                    self._domain_feeds.pop(fid, None)
                    continue
                try:
                    resp = await client.get(f["url"])
                    resp.raise_for_status()
                    text = resp.text
                    cache_file = self.cache_dir / f"{fid}.txt"
                    cache_file.write_text(text, encoding="utf-8")

                    if f["kind"] == "ip":
                        nets = parse_ip_feed(text)
                        self._ip_feeds[fid] = nets
                        count = len(nets)
                    else:
                        doms = parse_domain_feed(text)
                        self._domain_feeds[fid] = doms
                        count = len(doms)

                    await self.db.update_threat_feed(
                        fid,
                        entry_count=count,
                        last_updated=utc_now_iso(),
                        last_error="",
                    )
                    results[fid] = {"ok": True, "count": count}
                except Exception as exc:
                    logger.warning("Threat feed %s refresh failed: %s", fid, exc)
                    await self.db.update_threat_feed(fid, last_error=str(exc))
                    results[fid] = {"ok": False, "error": str(exc)}

        self._rebuild_indexes()
        return results

    def match_ip(self, ip_str: str) -> list[str]:
        try:
            ip = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return []
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return []

        ip_int = int(ip)
        hits: set[str] = set()
        if ip_int in self._exact_ips:
            hits.update(self._exact_ips[ip_int])

        # Scan candidate CIDR ranges starting at or before ip_int
        idx = bisect.bisect_right(self._cidr_starts, ip_int)
        # Walk backwards while ranges could plausibly overlap (safe cap for speed)
        for i in range(idx - 1, max(-1, idx - 64), -1):
            start, end, fid = self._cidr_entries[i]
            if start <= ip_int <= end:
                hits.add(fid)

        return sorted(self._feed_names.get(h, h) for h in hits)

    def match_domain(self, domain: str) -> list[str]:
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return []
        hits: set[str] = set()
        # Check exact domain and parent labels (e.g. sub.evil.com -> evil.com)
        parts = clean.split(".")
        for i in range(0, max(1, len(parts) - 1)):
            candidate = ".".join(parts[i:])
            if candidate in self._domains_index:
                hits.update(self._domains_index[candidate])
        return sorted(self._feed_names.get(h, h) for h in hits)

    async def get_router_enforcement_cidrs(self, max_entries: int = 18000) -> list[str]:
        """Collect collapsed public IPv4 CIDRs from enabled feeds with enforce_ips=1."""
        feeds = await self.db.list_threat_feeds()
        # Prioritize highest-signal feeds first
        priority_order = ["feodo_c2", "spamhaus_drop", "firehol_l1", "cins_army"]
        feed_by_id = {f["id"]: f for f in feeds}
        ordered_ids = [fid for fid in priority_order if fid in feed_by_id] + [
            f["id"] for f in feeds if f["id"] not in priority_order
        ]

        selected: list[ipaddress.IPv4Network] = []
        for fid in ordered_ids:
            f = feed_by_id[fid]
            if f["kind"] != "ip" or not f["enabled"] or not f["enforce_ips"]:
                continue
            nets = self._ip_feeds.get(fid, [])
            selected.extend(nets)

        if not selected:
            return []
        collapsed = list(ipaddress.collapse_addresses(selected))
        return [str(n) if n.prefixlen < 32 else str(n.network_address) for n in collapsed[:max_entries]]

    def summary(self) -> dict[str, Any]:
        return {
            "loaded_ip_entries": len(self._exact_ips) + len(self._cidr_entries),
            "loaded_domain_entries": len(self._domains_index),
        }
