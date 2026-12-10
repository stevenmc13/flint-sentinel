from __future__ import annotations

import hashlib
import re
import time
from typing import Any

import httpx
import purecrypt

from ..config import settings

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
CLIENT_RULE_RE = re.compile(r"^\|\|([a-zA-Z0-9.-]+)\^\$client=(.+)$")

SECURITY_PRESETS: dict[str, dict[str, Any]] = {
    "doh_bypass": {
        "id": "doh_bypass",
        "name": "DoH & Private Relay Blocker",
        "description": "Blocks major DNS-over-HTTPS resolvers & iCloud Private Relay so this device cannot bypass AdGuard filtering.",
        "domains": [
            "dns.google",
            "dns.google.com",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "one.one.one.one",
            "dns.quad9.net",
            "doh.opendns.com",
            "dns.nextdns.io",
            "doh.cleanbrowsing.org",
            "dns.adguard-dns.com",
            "mask.icloud.com",
            "mask-h2.icloud.com",
        ],
    },
    "vpn_providers": {
        "id": "vpn_providers",
        "name": "Commercial VPN & Tunnel Portals",
        "description": "Blocks major VPN provider APIs, login portals, and bootstrap endpoints (NordVPN, ProtonVPN, Mullvad, Surfshark, ExpressVPN, PIA, Windscribe, WARP, Tailscale, iCloud Private Relay) for this device.",
        "domains": [
            "nordvpn.com",
            "nordaccount.com",
            "protonvpn.com",
            "protonvpn.net",
            "mullvad.net",
            "surfshark.com",
            "surfsharkdns.com",
            "surfsharkstatus.com",
            "uymgg1.com",
            "ss-cdn.com",
            "shark-tech.net",
            "expressvpn.com",
            "xvtelink.com",
            "privateinternetaccess.com",
            "windscribe.com",
            "cyberghostvpn.com",
            "hotspotshield.com",
            "ivpn.net",
            "ipvanish.com",
            "tunnelbear.com",
            "cloudflareclient.com",
            "engage.cloudflareclient.com",
            "tailscale.com",
            "controlplane.tailscale.com",
            "openvpn.net",
            "wireguard.com",
            "mask.icloud.com",
            "mask-h2.icloud.com",
        ],
    },
    "proxies_vpn": {
        "id": "proxies_vpn",
        "name": "Web Proxies & Tor Anonymizers",
        "description": "Blocks common browser proxy sites and Tor download/directory portals for this device.",
        "domains": [
            "torproject.org",
            "croxyproxy.com",
            "proxysite.com",
            "kproxy.com",
            "hidemyass.com",
            "hide.me",
            "psiphon.ca",
            "whoer.net",
            "blockaway.net",
        ],
    },
    "exploit_tools": {
        "id": "exploit_tools",
        "name": "Exploit & Recon Portals",
        "description": "Blocks offensive security distro/exploit databases and internet-wide scanner portals for this device.",
        "domains": [
            "exploit-db.com",
            "kali.org",
            "packetstormsecurity.com",
            "shodan.io",
            "censys.io",
            "metasploit.com",
            "hackthebox.com",
            "tryhackme.com",
        ],
    },
}


def clean_domain(domain: str) -> str:
    clean = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0].split(":")[0]
    if not DOMAIN_RE.match(clean):
        raise ValueError(f"Invalid domain: {domain}")
    return clean


class AdGuardClient:
    """Async REST client for AdGuard Home (supports both standard auth and GL.iNet --glinet Admin-Token)."""

    def __init__(self) -> None:
        self.base_url = settings.adguard_url.rstrip("/")
        self._glinet_sid: str | None = None
        self._services_cache: tuple[float, list[dict[str, str]]] | None = None

    def _basic_auth(self) -> tuple[str, str] | None:
        if settings.adguard_username or settings.adguard_password:
            return (settings.adguard_username or "root", settings.adguard_password)
        return None

    async def _glinet_rpc_login(self) -> str:
        """Authenticate against GL.iNet 4.x JSON-RPC (/rpc) to get an Admin-Token (sid)."""
        username = settings.adguard_username or "root"
        password = settings.adguard_password
        if not password:
            raise RuntimeError("ADGUARD_PASSWORD (your GL.iNet router admin password) is empty in .env")

        rpc_urls = [
            f"http://{settings.router_host}/rpc",
            f"https://{settings.router_host}/rpc",
        ]
        last_err: Exception | None = None

        async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
            for rpc_url in rpc_urls:
                try:
                    ch_resp = await client.post(
                        rpc_url,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "challenge",
                            "params": {"username": username},
                        },
                    )
                    ch_resp.raise_for_status()
                    ch_data = ch_resp.json()
                    if "error" in ch_data:
                        raise RuntimeError(f"GL.iNet challenge error: {ch_data['error']}")
                    res = ch_data.get("result") or {}
                    alg = res.get("alg", 1)
                    salt = res.get("salt")
                    nonce = res.get("nonce")
                    hash_method = (res.get("hash-method") or "md5").lower()
                    if not salt or not nonce:
                        raise RuntimeError(f"Unexpected GL.iNet challenge response: {ch_data}")

                    salt_str = str(salt)
                    salt_setting = salt_str if salt_str.startswith("$") else f"${alg}${salt_str}$"
                    crypted = purecrypt.crypt(password, salt_setting)
                    raw_token = f"{username}:{crypted}:{nonce}".encode("utf-8")
                    if hash_method == "sha256":
                        login_hash = hashlib.sha256(raw_token).hexdigest()
                    else:
                        login_hash = hashlib.md5(raw_token).hexdigest()

                    login_resp = await client.post(
                        rpc_url,
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "login",
                            "params": {"username": username, "hash": login_hash},
                        },
                    )
                    login_resp.raise_for_status()
                    login_data = login_resp.json()
                    if "error" in login_data:
                        raise RuntimeError(f"GL.iNet login failed: {login_data['error']}")
                    sid = (login_data.get("result") or {}).get("sid")
                    if not sid:
                        raise RuntimeError(f"No session token (sid) returned: {login_data}")
                    self._glinet_sid = sid
                    return sid
                except Exception as exc:
                    last_err = exc
                    continue

        raise RuntimeError(f"GL.iNet /rpc auth failed: {last_err}")

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}{path}"
        async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=False) as client:
            # 1. If we already have a GL.iNet Admin-Token cookie, use it first
            if self._glinet_sid:
                resp = await client.request(
                    method,
                    url,
                    cookies={"Admin-Token": self._glinet_sid},
                    **kwargs,
                )
                if resp.status_code not in (401, 403, 301, 302, 303, 307):
                    resp.raise_for_status()
                    return self._parse_response(resp)
                # Cached session expired; refresh below
                self._glinet_sid = None

            # 2. Try standard Basic Auth (or no auth) first for standalone AdGuard Home
            resp = await client.request(method, url, auth=self._basic_auth(), **kwargs)
            if resp.status_code in (401, 403, 301, 302, 303, 307):
                # 3. Fall back to GL.iNet 4.x /rpc -> Admin-Token cookie auth
                sid = await self._glinet_rpc_login()
                resp = await client.request(
                    method,
                    url,
                    cookies={"Admin-Token": sid},
                    **kwargs,
                )

            resp.raise_for_status()
            return self._parse_response(resp)

    @staticmethod
    def _parse_response(resp: httpx.Response) -> Any:
        if not resp.content:
            return {}
        ctype = resp.headers.get("content-type", "")
        if "application/json" in ctype:
            return resp.json()
        return resp.text

    async def get_status(self) -> dict[str, Any]:
        try:
            data = await self._request("GET", "/control/status")
            if not isinstance(data, dict):
                return {"ok": False, "error": "Unexpected non-JSON response from AdGuard Home"}
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    async def fetch_querylog(self, limit: int = 120) -> tuple[bool, list[dict[str, Any]], str]:
        try:
            payload = await self._request("GET", f"/control/querylog?limit={limit}")
        except Exception as exc:
            return False, [], str(exc)

        raw_items = payload.get("data", []) if isinstance(payload, dict) else []
        normalized: list[dict[str, Any]] = []
        for item in raw_items:
            ts = item.get("time", "")
            question = item.get("question") or {}
            domain = (question.get("name") or "").strip().lower().rstrip(".")
            if not domain:
                continue
            qtype = question.get("type") or "A"
            client_ip = item.get("client") or ""
            reason = item.get("reason") or ""
            is_blocked = reason.startswith("Filtered") or reason in {
                "SafeBrowsing",
                "Parental",
                "SafeSearch",
            }
            status = "blocked" if is_blocked else "allowed"
            upstream = item.get("upstream") or ""
            dedupe_raw = f"{ts}|{client_ip}|{domain}|{qtype}|{reason}"
            dedupe_key = hashlib.sha256(dedupe_raw.encode("utf-8")).hexdigest()[:32]
            normalized.append(
                {
                    "ts": ts,
                    "client_ip": client_ip,
                    "client_mac": "",
                    "domain": domain,
                    "qtype": qtype,
                    "status": status,
                    "reason": reason,
                    "upstream": upstream,
                    "dedupe_key": dedupe_key,
                }
            )
        return True, normalized, ""

    async def get_user_rules(self) -> tuple[bool, list[str], str]:
        try:
            data = await self._request("GET", "/control/filtering/status")
            if not isinstance(data, dict):
                return False, [], "Unexpected response from AdGuard Home"
            rules = data.get("user_rules") or []
            return True, list(rules), ""
        except Exception as exc:
            return False, [], str(exc)

    async def block_domain(self, domain: str) -> list[str]:
        clean = clean_domain(domain)
        ok, rules, err = await self.get_user_rules()
        if not ok:
            raise RuntimeError(f"Could not read AdGuard Home rules: {err}")
        rule_entry = f"||{clean}^"
        if rule_entry not in rules:
            rules.append(rule_entry)
            await self._request("POST", "/control/filtering/set_rules", json={"rules": rules})
        return rules

    async def unblock_domain(self, domain: str) -> list[str]:
        clean = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
        ok, rules, err = await self.get_user_rules()
        if not ok:
            raise RuntimeError(f"Could not read AdGuard Home rules: {err}")
        target_exact = f"||{clean}^"
        updated = [r for r in rules if r.strip() != target_exact and r.strip() != clean]
        await self._request("POST", "/control/filtering/set_rules", json={"rules": updated})
        return updated

    # ===== PER-DEVICE CLIENTS & SERVICES API =====

    async def get_all_services(self) -> tuple[bool, list[dict[str, str]], str]:
        if self._services_cache and (time.time() - self._services_cache[0]) < 600:
            return True, self._services_cache[1], ""
        try:
            data = await self._request("GET", "/control/blocked_services/all")
            raw_list = data.get("blocked_services", []) if isinstance(data, dict) else []
            services = [
                {"id": str(s.get("id", "")), "name": str(s.get("name", s.get("id", "")))}
                for s in raw_list
                if s.get("id")
            ]
            services.sort(key=lambda x: x["name"].lower())
            self._services_cache = (time.time(), services)
            return True, services, ""
        except Exception as exc:
            return False, [], str(exc)

    async def list_clients(self) -> tuple[bool, list[dict[str, Any]], str]:
        try:
            data = await self._request("GET", "/control/clients")
            clients = (data.get("clients") or []) if isinstance(data, dict) else []
            return True, list(clients), ""
        except Exception as exc:
            return False, [], str(exc)

    async def get_auto_client_names(self) -> dict[str, str]:
        """Return {ip: discovered_hostname} from AdGuard Home's auto_clients + persistent clients."""
        try:
            data = await self._request("GET", "/control/clients")
        except Exception:
            return {}
        if not isinstance(data, dict):
            return {}
        names: dict[str, str] = {}
        for ac in data.get("auto_clients") or []:
            ip = (ac.get("ip") or "").strip()
            name = (ac.get("name") or "").strip()
            if ip and name and name != ip:
                names[ip] = name
        for c in data.get("clients") or []:
            name = (c.get("name") or "").strip()
            if not name:
                continue
            for ident in c.get("ids") or []:
                ident_s = str(ident).strip()
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ident_s) and ident_s not in names:
                    names[ident_s] = name
        return names

    @staticmethod
    def _match_client(clients: list[dict[str, Any]], mac: str, ip: str) -> dict[str, Any] | None:
        targets = {x.lower().strip() for x in (mac, ip) if x and x.strip()}
        if not targets:
            return None
        for c in clients:
            ids = {str(i).lower().strip() for i in (c.get("ids") or [])}
            if ids & targets:
                return c
        return None

    async def get_device_policy(self, mac: str, ip: str) -> dict[str, Any]:
        ok_c, clients, err_c = await self.list_clients()
        if not ok_c:
            return {"ok": False, "error": err_c}

        existing = self._match_client(clients, mac, ip)
        ok_r, rules, err_r = await self.get_user_rules()
        if not ok_r:
            return {"ok": False, "error": err_r}

        client_ident = ip or mac
        match_idents = {x.lower().strip() for x in (ip, mac) if x and x.strip()}
        if existing and existing.get("name"):
            match_idents.add(str(existing["name"]).lower().strip())

        device_domains = self.extract_client_domains(rules, match_idents)
        domain_set = set(device_domains)
        presets_status = [
            {
                "id": p["id"],
                "name": p["name"],
                "description": p["description"],
                "domain_count": len(p["domains"]),
                "active": all(d in domain_set for d in p["domains"]),
            }
            for p in SECURITY_PRESETS.values()
        ]

        if existing:
            safe_search_obj = existing.get("safe_search")
            if isinstance(safe_search_obj, dict):
                safe_search_enabled = bool(safe_search_obj.get("enabled", False))
            else:
                safe_search_enabled = bool(existing.get("safesearch_enabled", False))
            policy = {
                "configured": True,
                "adguard_name": existing.get("name", ""),
                "ids": existing.get("ids") or [],
                "use_global_settings": bool(existing.get("use_global_settings", True)),
                "filtering_enabled": bool(existing.get("filtering_enabled", True)),
                "safebrowsing_enabled": bool(existing.get("safebrowsing_enabled", False)),
                "parental_enabled": bool(existing.get("parental_enabled", False)),
                "safesearch_enabled": safe_search_enabled,
                "use_global_blocked_services": bool(existing.get("use_global_blocked_services", True)),
                "blocked_services": list(existing.get("blocked_services") or []),
            }
        else:
            policy = {
                "configured": False,
                "adguard_name": "",
                "ids": [x for x in (ip, mac) if x],
                "use_global_settings": True,
                "filtering_enabled": True,
                "safebrowsing_enabled": False,
                "parental_enabled": False,
                "safesearch_enabled": False,
                "use_global_blocked_services": True,
                "blocked_services": [],
            }

        return {
            "ok": True,
            "client_ident": client_ident,
            "policy": policy,
            "device_domains": sorted(device_domains),
            "presets": presets_status,
        }

    async def upsert_device_policy(
        self,
        *,
        display_name: str,
        mac: str,
        ip: str,
        use_global_settings: bool,
        filtering_enabled: bool,
        safebrowsing_enabled: bool,
        parental_enabled: bool,
        safesearch_enabled: bool,
        use_global_blocked_services: bool,
        blocked_services: list[str],
    ) -> dict[str, Any]:
        ok_c, clients, err_c = await self.list_clients()
        if not ok_c:
            raise RuntimeError(f"Could not read AdGuard clients: {err_c}")

        existing = self._match_client(clients, mac, ip)
        clean_services = sorted({s.strip().lower() for s in blocked_services if s and s.strip()})
        desired_ids = []
        for ident in (ip, mac):
            if ident and ident.strip() and ident.strip() not in desired_ids:
                desired_ids.append(ident.strip())
        if existing:
            for old_id in existing.get("ids") or []:
                if old_id not in desired_ids:
                    desired_ids.append(old_id)
        if not desired_ids:
            raise ValueError("Device has neither IP nor MAC to identify in AdGuard Home")

        client_name = (existing.get("name") if existing else None) or (display_name or f"device-{mac.replace(':', '')}")
        # Ensure unique name when adding a brand new client
        if not existing:
            used_names = {str(c.get("name", "")).lower() for c in clients}
            if client_name.lower() in used_names:
                client_name = f"{client_name} ({mac[-5:]})"

        safe_search_payload = {
            "enabled": safesearch_enabled,
            "bing": True,
            "duckduckgo": True,
            "ecosia": True,
            "google": True,
            "pixabay": True,
            "yandex": True,
            "youtube": True,
        }

        data_obj: dict[str, Any] = {
            "name": client_name,
            "ids": desired_ids,
            "use_global_settings": use_global_settings,
            "filtering_enabled": filtering_enabled,
            "safebrowsing_enabled": safebrowsing_enabled,
            "parental_enabled": parental_enabled,
            "safesearch_enabled": safesearch_enabled,
            "safe_search": safe_search_payload,
            "use_global_blocked_services": use_global_blocked_services,
            "blocked_services": clean_services,
            "upstreams": list((existing or {}).get("upstreams") or []),
            "tags": list((existing or {}).get("tags") or []),
            "ignore_querylog": bool((existing or {}).get("ignore_querylog", False)),
            "ignore_statistics": bool((existing or {}).get("ignore_statistics", False)),
            "upstreams_cache_enabled": bool((existing or {}).get("upstreams_cache_enabled", False)),
            "upstreams_cache_size": int((existing or {}).get("upstreams_cache_size", 0)),
        }
        if existing and "blocked_services_schedule" in existing:
            data_obj["blocked_services_schedule"] = existing["blocked_services_schedule"]

        if existing:
            await self._request(
                "POST",
                "/control/clients/update",
                json={"name": existing["name"], "data": data_obj},
            )
        else:
            await self._request("POST", "/control/clients/add", json=data_obj)

        return await self.get_device_policy(mac, ip)

    @staticmethod
    def _parse_client_list(raw_client_expr: str) -> list[str]:
        parts = raw_client_expr.strip().strip("'").strip('"').split("|")
        return [p.strip().strip("'").strip('"').lower() for p in parts if p.strip()]

    @classmethod
    def extract_client_domains(cls, rules: list[str], match_idents: set[str]) -> list[str]:
        found: set[str] = set()
        for rule in rules:
            m = CLIENT_RULE_RE.match(rule.strip())
            if not m:
                continue
            domain = m.group(1).lower()
            clients = cls._parse_client_list(m.group(2))
            if any(c in match_idents for c in clients):
                found.add(domain)
        return sorted(found)

    @staticmethod
    def _format_client_rule(domain: str, client_ident: str) -> str:
        return f"||{domain}^$client='{client_ident}'"

    async def block_domains_for_client(self, domains: list[str], client_ident: str) -> list[str]:
        if not client_ident:
            raise ValueError("Client identifier (IP or MAC) is required")
        cleaned = [clean_domain(d) for d in domains]
        ok, rules, err = await self.get_user_rules()
        if not ok:
            raise RuntimeError(f"Could not read AdGuard Home rules: {err}")
        existing_set = {r.strip() for r in rules}
        changed = False
        for d in cleaned:
            entry = self._format_client_rule(d, client_ident)
            if entry not in existing_set:
                rules.append(entry)
                existing_set.add(entry)
                changed = True
        if changed:
            await self._request("POST", "/control/filtering/set_rules", json={"rules": rules})
        return rules

    async def unblock_domains_for_client(self, domains: list[str], match_idents: set[str]) -> list[str]:
        target_domains = {
            d.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
            for d in domains
            if d.strip()
        }
        ok, rules, err = await self.get_user_rules()
        if not ok:
            raise RuntimeError(f"Could not read AdGuard Home rules: {err}")
        updated: list[str] = []
        for rule in rules:
            m = CLIENT_RULE_RE.match(rule.strip())
            if m and m.group(1).lower() in target_domains:
                clients = self._parse_client_list(m.group(2))
                if any(c in match_idents for c in clients):
                    continue
            updated.append(rule)
        if len(updated) != len(rules):
            await self._request("POST", "/control/filtering/set_rules", json={"rules": updated})
        return updated

    async def toggle_preset_for_client(
        self,
        *,
        preset_id: str,
        enable: bool,
        mac: str,
        ip: str,
    ) -> dict[str, Any]:
        preset = SECURITY_PRESETS.get(preset_id)
        if not preset:
            raise ValueError(f"Unknown security preset: {preset_id}")
        client_ident = ip or mac
        if not client_ident:
            raise ValueError("Device has no IP or MAC")
        if enable:
            await self.block_domains_for_client(preset["domains"], client_ident)
        else:
            idents = {x.lower().strip() for x in (ip, mac) if x and x.strip()}
            await self.unblock_domains_for_client(preset["domains"], idents)
        return await self.get_device_policy(mac, ip)
