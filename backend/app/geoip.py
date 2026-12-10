from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from .db import Database, utc_now_iso

logger = logging.getLogger("flint-sentinel.geoip")

IP_API_BATCH_URL = "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,isp,as"
IP_API_SELF_URL = "http://ip-api.com/json/?fields=status,query,country,countryCode,city,lat,lon,isp"
IPWHOIS_URL = "https://ipwho.is/"
WORLD_ATLAS_URL = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json"


def _is_public_ipv4(val: str) -> bool:
    try:
        return ipaddress.IPv4Address(val).is_global
    except ValueError:
        return False


class GeoIPService:
    """Batch IP geolocation with SQLite persistence, home-location detection, and cached world TopoJSON."""

    def __init__(self, db: Database, data_dir: Path | None = None) -> None:
        self.db = db
        self.data_dir = data_dir or (Path(__file__).resolve().parents[2] / "data")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._lookup_lock = asyncio.Lock()
        self._world_lock = asyncio.Lock()
        self._world_cache: dict[str, Any] | None = None

    async def lookup_ips(
        self,
        ips: list[str],
        *,
        max_remote: int = 100,
    ) -> dict[str, dict[str, Any]]:
        """Resolve public IPv4 addresses to lat/lon/country/city/ISP, caching results in SQLite."""
        public_ips: list[str] = []
        seen: set[str] = set()
        for raw in ips:
            ip = (raw or "").strip()
            if ip and ip not in seen and _is_public_ipv4(ip):
                seen.add(ip)
                public_ips.append(ip)

        if not public_ips:
            return {}

        cached = await self.db.get_geo_cache_bulk(public_ips)
        missing = [ip for ip in public_ips if ip not in cached][:max_remote]

        if missing:
            async with self._lookup_lock:
                # Re-check cache inside lock in case another concurrent request already resolved them
                rechecked = await self.db.get_geo_cache_bulk(missing)
                cached.update(rechecked)
                still_missing = [ip for ip in missing if ip not in cached]
                if still_missing:
                    fetched = await self._fetch_remote_geo(still_missing)
                    if fetched:
                        await self.db.upsert_geo_cache_bulk(fetched)
                        for entry in fetched:
                            cached[entry["ip"]] = entry

        return {
            ip: info
            for ip, info in cached.items()
            if info.get("status") == "ok"
        }

    async def _fetch_remote_geo(self, ips: list[str]) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=True,
            headers={"User-Agent": "Flint-Sentinel/0.3 (+local-home-ips)"},
        ) as client:
            # 1. Primary: ip-api.com batch (up to 100 IPs in a single POST)
            try:
                resp = await client.post(IP_API_BATCH_URL, json=ips[:100])
                resp.raise_for_status()
                payload = resp.json()
                if isinstance(payload, list):
                    for item in payload:
                        q = (item.get("query") or "").strip()
                        if not q:
                            continue
                        if item.get("status") == "success":
                            entries.append(
                                {
                                    "ip": q,
                                    "lat": float(item.get("lat") or 0.0),
                                    "lon": float(item.get("lon") or 0.0),
                                    "country": item.get("country") or "",
                                    "country_code": item.get("countryCode") or "",
                                    "city": item.get("city") or "",
                                    "isp": item.get("isp") or "",
                                    "asn": item.get("as") or "",
                                    "status": "ok",
                                }
                            )
                        else:
                            entries.append({"ip": q, "status": "fail"})
                    return entries
            except Exception as exc:
                logger.warning("ip-api batch lookup failed (%s); falling back to ipwho.is", exc)

            # 2. Fallback: ipwho.is (capped to 12 IPs per request to stay fast)
            async def fetch_one(ip: str) -> dict[str, Any] | None:
                try:
                    r = await client.get(f"{IPWHOIS_URL}{ip}")
                    r.raise_for_status()
                    d = r.json()
                    if d.get("success"):
                        conn = d.get("connection") or {}
                        return {
                            "ip": ip,
                            "lat": float(d.get("latitude") or 0.0),
                            "lon": float(d.get("longitude") or 0.0),
                            "country": d.get("country") or "",
                            "country_code": d.get("country_code") or "",
                            "city": d.get("city") or "",
                            "isp": conn.get("isp") or conn.get("org") or "",
                            "asn": f"AS{conn['asn']}" if conn.get("asn") else "",
                            "status": "ok",
                        }
                    return {"ip": ip, "status": "fail"}
                except Exception:
                    return None

            results = await asyncio.gather(*(fetch_one(ip) for ip in ips[:12]))
            entries.extend(r for r in results if r is not None)
        return entries

    async def get_home_location(
        self,
        *,
        fallback_wan_ip: str = "",
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Return the user's home/router geolocation (manual override or auto-detected & cached)."""
        raw_meta = await self.db.get_meta("home_geo")
        cached: dict[str, Any] | None = None
        if raw_meta:
            try:
                cached = json.loads(raw_meta)
            except Exception:
                cached = None

        if cached and cached.get("detected"):
            if cached.get("manual") and not force_refresh:
                return cached
            if not force_refresh:
                try:
                    updated = datetime.fromisoformat(cached.get("updated_at", ""))
                    if datetime.now(timezone.utc) - updated < timedelta(hours=24):
                        return cached
                except Exception:
                    pass

        detected = await self._detect_home_geo(fallback_wan_ip=fallback_wan_ip)
        if detected:
            await self.db.set_meta("home_geo", json.dumps(detected))
            return detected

        if cached:
            return cached

        return {
            "detected": False,
            "manual": False,
            "ip": fallback_wan_ip,
            "lat": 51.5074,
            "lon": -0.1278,
            "city": "",
            "country": "",
            "country_code": "",
            "isp": "",
            "label": "Home (Location not detected)",
            "updated_at": "",
        }

    async def _detect_home_geo(self, *, fallback_wan_ip: str = "") -> dict[str, Any] | None:
        async with httpx.AsyncClient(
            timeout=8.0,
            follow_redirects=True,
            headers={"User-Agent": "Flint-Sentinel/0.3 (+local-home-ips)"},
        ) as client:
            # 1. Try ip-api self lookup
            try:
                r = await client.get(IP_API_SELF_URL)
                r.raise_for_status()
                d = r.json()
                if d.get("status") == "success":
                    city = d.get("city") or ""
                    cc = d.get("countryCode") or ""
                    country = d.get("country") or ""
                    label = ", ".join(p for p in (city, cc or country) if p) or "Home"
                    return {
                        "detected": True,
                        "manual": False,
                        "ip": d.get("query") or fallback_wan_ip,
                        "lat": float(d.get("lat") or 0.0),
                        "lon": float(d.get("lon") or 0.0),
                        "city": city,
                        "country": country,
                        "country_code": cc,
                        "isp": d.get("isp") or "",
                        "label": label,
                        "updated_at": utc_now_iso(),
                    }
            except Exception as exc:
                logger.debug("ip-api self geo failed: %s", exc)

            # 2. Fallback: ipwho.is self lookup
            try:
                r = await client.get(IPWHOIS_URL)
                r.raise_for_status()
                d = r.json()
                if d.get("success"):
                    conn = d.get("connection") or {}
                    city = d.get("city") or ""
                    cc = d.get("country_code") or ""
                    country = d.get("country") or ""
                    label = ", ".join(p for p in (city, cc or country) if p) or "Home"
                    return {
                        "detected": True,
                        "manual": False,
                        "ip": d.get("ip") or fallback_wan_ip,
                        "lat": float(d.get("latitude") or 0.0),
                        "lon": float(d.get("longitude") or 0.0),
                        "city": city,
                        "country": country,
                        "country_code": cc,
                        "isp": conn.get("isp") or conn.get("org") or "",
                        "label": label,
                        "updated_at": utc_now_iso(),
                    }
            except Exception as exc:
                logger.debug("ipwho.is self geo failed: %s", exc)

        # 3. Fallback: geolocate observed router WAN IP from inbound firewall logs
        if fallback_wan_ip and _is_public_ipv4(fallback_wan_ip):
            geo_map = await self.lookup_ips([fallback_wan_ip], max_remote=1)
            g = geo_map.get(fallback_wan_ip)
            if g:
                city = g.get("city") or ""
                cc = g.get("country_code") or ""
                country = g.get("country") or ""
                label = ", ".join(p for p in (city, cc or country) if p) or "Home"
                return {
                    "detected": True,
                    "manual": False,
                    "ip": fallback_wan_ip,
                    "lat": float(g.get("lat") or 0.0),
                    "lon": float(g.get("lon") or 0.0),
                    "city": city,
                    "country": country,
                    "country_code": cc,
                    "isp": g.get("isp") or "",
                    "label": label,
                    "updated_at": utc_now_iso(),
                }
        return None

    async def set_home_location(
        self,
        *,
        lat: float,
        lon: float,
        label: str = "",
    ) -> dict[str, Any]:
        if not (-90.0 <= lat <= 90.0) or not (-180.0 <= lon <= 180.0):
            raise ValueError("Latitude must be in [-90, 90] and longitude in [-180, 180]")
        clean_label = (label or "").strip()[:64] or f"{lat:.2f}, {lon:.2f}"
        existing = await self.db.get_meta("home_geo")
        prev_ip = ""
        prev_isp = ""
        if existing:
            try:
                parsed = json.loads(existing)
                prev_ip = parsed.get("ip") or ""
                prev_isp = parsed.get("isp") or ""
            except Exception:
                pass
        data = {
            "detected": True,
            "manual": True,
            "ip": prev_ip,
            "lat": round(float(lat), 4),
            "lon": round(float(lon), 4),
            "city": clean_label,
            "country": "",
            "country_code": "",
            "isp": prev_isp,
            "label": clean_label,
            "updated_at": utc_now_iso(),
        }
        await self.db.set_meta("home_geo", json.dumps(data))
        return data

    async def get_world_topojson(self) -> dict[str, Any] | None:
        """Load Natural Earth 110m countries TopoJSON from disk (fetching once if needed)."""
        if self._world_cache is not None:
            return self._world_cache

        cache_file = self.data_dir / "world-countries-110m.json"
        async with self._world_lock:
            if self._world_cache is not None:
                return self._world_cache
            if cache_file.exists():
                try:
                    self._world_cache = json.loads(cache_file.read_text(encoding="utf-8"))
                    return self._world_cache
                except Exception as exc:
                    logger.warning("Corrupt cached world topojson, re-fetching: %s", exc)

            try:
                async with httpx.AsyncClient(
                    timeout=10.0,
                    follow_redirects=True,
                    headers={"User-Agent": "Flint-Sentinel/0.3 (+local-home-ips)"},
                ) as client:
                    resp = await client.get(WORLD_ATLAS_URL)
                    resp.raise_for_status()
                    data = resp.json()
                    if isinstance(data, dict) and data.get("type") == "Topology":
                        cache_file.write_text(resp.text, encoding="utf-8")
                        self._world_cache = data
                        return self._world_cache
            except Exception as exc:
                logger.info("Could not fetch world-atlas topojson (%s); frontend will use built-in map", exc)
        return None
