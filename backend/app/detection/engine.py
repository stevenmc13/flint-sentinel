from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from typing import Any

from ..config import settings
from ..db import Database

DOH_DOMAINS = {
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
}

SUSPICIOUS_OUTBOUND_PORTS = {
    4444: "Metasploit / reverse-shell default port",
    1337: "Common reverse-shell / CTF listener port",
    31337: "Backdoor / hacking tool port",
    9001: "Tor ORPort",
    9050: "Tor SOCKS proxy",
    6667: "IRC / legacy C2 port",
}

VPN_PORTS_LABELS = {
    500: "IKE/IPSec VPN",
    1194: "OpenVPN",
    1195: "OpenVPN Alt",
    1196: "OpenVPN Alt",
    1197: "OpenVPN Alt",
    1198: "OpenVPN Alt",
    1443: "Surfshark/OpenVPN Alt",
    1701: "L2TP VPN",
    1723: "PPTP VPN",
    2408: "Cloudflare WARP",
    3433: "Surfshark/UDP VPN",
    4443: "SSL/OpenVPN Alt",
    4500: "IPSec NAT-T VPN",
    4501: "GlobalProtect IPSec",
    10000: "Cisco IPSec/UDP",
    10443: "FortiClient SSL VPN",
    41641: "Tailscale WireGuard",
    51820: "WireGuard VPN",
    51821: "WireGuard Alt VPN",
}

VPN_PROTOCOLS_LABELS = {
    "esp": "IPSec ESP Tunnel",
    "gre": "GRE/PPTP Tunnel",
}

# Patterns in recent DNS queries that strongly indicate a corporate or commercial VPN gateway
VPN_DNS_PATTERNS: list[tuple[str, str]] = [
    ("zscaler", "Zscaler VPN/ZPA"),
    ("zscloud.net", "Zscaler Cloud"),
    ("goskope.com", "Netskope VPN"),
    ("gpcloudservice.com", "GlobalProtect VPN"),
    ("globalprotect", "GlobalProtect VPN"),
    ("anyconnect", "Cisco AnyConnect"),
    ("ciscosecure", "Cisco Secure Client"),
    ("secureclient", "Cisco Secure Client"),
    ("umbrella.com", "Cisco Umbrella/Secure"),
    ("prisma", "Palo Alto Prisma"),
    ("paloaltonetworks", "Palo Alto VPN"),
    ("fortinet", "FortiClient VPN"),
    ("fortiddns", "FortiClient VPN"),
    ("pulsesecure", "Pulse/Ivanti VPN"),
    ("ivanti", "Ivanti VPN"),
    ("openvpn", "OpenVPN"),
    ("wireguard", "WireGuard"),
    ("tailscale.com", "Tailscale"),
    ("cloudflareclient.com", "Cloudflare WARP"),
    ("surfshark", "Surfshark VPN"),
    ("uymgg1.com", "Surfshark VPN API"),
    ("shark-tech.net", "Surfshark VPN"),
    ("nordvpn", "NordVPN"),
    ("protonvpn", "ProtonVPN"),
    ("mullvad.net", "Mullvad VPN"),
    ("expressvpn", "ExpressVPN"),
    ("privateinternetaccess", "PIA VPN"),
    ("windscribe", "Windscribe VPN"),
    ("cyberghost", "CyberGhost VPN"),
]


def detect_vpn_domain_label(domain: str) -> str | None:
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return None
    labels = d.split(".")
    # Match explicit corporate VPN hostnames like vpn.company.com, asa.corp.com, sslvpn.corp.com
    for part in labels[:-2]:
        if (
            part in ("vpn", "sslvpn", "ra-vpn", "ravpn", "anyconnect", "globalprotect", "gp", "ras", "asa", "vpngw", "vpn-gw")
            or part.startswith("vpn-")
            or part.endswith("-vpn")
            or part.startswith("asa-")
            or part.endswith("-asa")
        ):
            return f"Corporate VPN ({d})"
    for needle, label in VPN_DNS_PATTERNS:
        if label and needle in d:
            return f"{label} ({d})"
    return None


# Major consumer HTTP/3 QUIC CDNs excluded from split-tunnel TCP+UDP 443 VPN detection
CONSUMER_QUIC_CDN_NETS = [
    ipaddress.IPv4Network("17.0.0.0/8"),       # Apple
    ipaddress.IPv4Network("104.16.0.0/12"),    # Cloudflare
    ipaddress.IPv4Network("172.64.0.0/13"),    # Cloudflare
    ipaddress.IPv4Network("162.158.0.0/15"),   # Cloudflare
    ipaddress.IPv4Network("142.250.0.0/15"),   # Google / YouTube
    ipaddress.IPv4Network("172.217.0.0/16"),   # Google
    ipaddress.IPv4Network("216.58.0.0/16"),    # Google
    ipaddress.IPv4Network("74.125.0.0/16"),    # Google
    ipaddress.IPv4Network("151.101.0.0/16"),   # Fastly
    ipaddress.IPv4Network("157.240.0.0/16"),   # Meta
    ipaddress.IPv4Network("31.13.24.0/21"),    # Meta
    ipaddress.IPv4Network("31.13.64.0/18"),    # Meta
    ipaddress.IPv4Network("13.107.0.0/16"),    # Microsoft
    ipaddress.IPv4Network("20.0.0.0/8"),       # Microsoft Azure
    ipaddress.IPv4Network("52.0.0.0/8"),       # AWS / Microsoft
    ipaddress.IPv4Network("23.0.0.0/12"),      # Akamai
    ipaddress.IPv4Network("104.64.0.0/10"),    # Akamai
]


def _is_consumer_quic_cdn(ip_str: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in CONSUMER_QUIC_CDN_NETS)


def _detect_dtls_ssl_vpn_details(
    connections: list[dict[str, Any]],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Detect Cisco Secure Client / SSL+DTLS VPNs, returning (labels_by_src, gateways_by_src)."""
    ext_ips_by_src: dict[str, set[str]] = defaultdict(set)
    tcp443_by_src: dict[str, set[str]] = defaultdict(set)
    udp443_by_src: dict[str, set[str]] = defaultdict(set)
    udp443_assured_by_src: dict[str, set[str]] = defaultdict(set)

    for c in connections:
        src = c.get("src_ip") or ""
        dst = c.get("dst_ip") or ""
        dport = c.get("dst_port")
        proto = (c.get("proto") or "").lower()
        state = (c.get("state") or "").upper()
        assured = bool(c.get("assured", False))
        if not src or not dst or not is_private_ip(src) or is_private_ip(dst):
            continue
        ext_ips_by_src[src].add(dst)
        if dport == 443 and proto == "tcp" and state in ("ESTABLISHED", ""):
            tcp443_by_src[src].add(dst)
        elif dport == 443 and proto == "udp":
            udp443_by_src[src].add(dst)
            if assured:
                udp443_assured_by_src[src].add(dst)

    detected: dict[str, set[str]] = {}
    gateways_by_src: dict[str, set[str]] = {}
    confirmed_gateways: set[str] = set()

    for src, ext_ips in ext_ips_by_src.items():
        # 1. Full-tunnel DTLS+TLS signature (low direct external fanout, excluding consumer QUIC CDNs)
        both = {gw for gw in (tcp443_by_src.get(src, set()) & udp443_by_src.get(src, set())) if not _is_consumer_quic_cdn(gw)}
        if both and len(ext_ips) <= 12:
            for gw in sorted(both):
                confirmed_gateways.add(gw)
                gateways_by_src.setdefault(src, set()).add(gw)
                detected.setdefault(src, set()).add(f"SSL/DTLS VPN Tunnel ({gw}:443 TCP+UDP)")
            continue

        # 2. Split-tunnel DTLS+TLS signature (TCP 443 ESTABLISHED + UDP 443 ASSURED to non-CDN IP)
        both_assured = tcp443_by_src.get(src, set()) & udp443_assured_by_src.get(src, set())
        for gw in sorted(both_assured):
            if not _is_consumer_quic_cdn(gw):
                confirmed_gateways.add(gw)
                gateways_by_src.setdefault(src, set()).add(gw)
                detected.setdefault(src, set()).add(f"Split-Tunnel SSL/DTLS VPN ({gw}:443 TCP+UDP)")

    # 3. Cross-device shared gateway propagation (e.g., two work laptops connected to the same corporate VPN IP)
    if confirmed_gateways:
        for src in ext_ips_by_src:
            active_443 = tcp443_by_src.get(src, set()) | udp443_by_src.get(src, set())
            for gw in sorted(active_443 & confirmed_gateways):
                gateways_by_src.setdefault(src, set()).add(gw)
                if src not in detected or not any(gw in lbl for lbl in detected[src]):
                    detected.setdefault(src, set()).add(f"Corporate VPN Gateway ({gw}:443)")

    return detected, gateways_by_src


def detect_dtls_ssl_vpn_by_ip(connections: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Detect Cisco Secure Client / SSL+DTLS VPNs (both full-tunnel and split-tunnel)."""
    detected, _ = _detect_dtls_ssl_vpn_details(connections)
    return detected


NON_VPN_UDP_INFRA_PORTS = {53, 67, 68, 123, 443, 1900, 3478, 5353, 19302}


def _detect_custom_udp_vpn_details(
    connections: list[dict[str, Any]],
    *,
    vpn_dns_clients: set[str] | None = None,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Detect active WireGuard/OpenVPN tunnels running on dynamic/non-standard UDP ports."""
    ext_ips_by_src: dict[str, set[str]] = defaultdict(set)
    candidate_udp_by_src: dict[str, list[tuple[str, int]]] = defaultdict(list)

    for c in connections:
        src = c.get("src_ip") or ""
        dst = c.get("dst_ip") or ""
        dport = c.get("dst_port")
        proto = (c.get("proto") or "").lower()
        assured = bool(c.get("assured", False))
        if not src or not dst or not is_private_ip(src) or is_private_ip(dst):
            continue
        ext_ips_by_src[src].add(dst)
        if (
            proto == "udp"
            and assured
            and dport is not None
            and dport not in NON_VPN_UDP_INFRA_PORTS
            and not _is_consumer_quic_cdn(dst)
        ):
            candidate_udp_by_src[src].append((dst, int(dport)))

    dns_clients = vpn_dns_clients or set()
    labels_by_src: dict[str, set[str]] = {}
    gateways_by_src: dict[str, set[str]] = {}

    for src, flows in candidate_udp_by_src.items():
        # Full-tunnel VPN signature (very few direct external IPs because traffic goes through the tunnel)
        # OR device recently queried a commercial VPN provider domain
        if len(ext_ips_by_src.get(src, set())) <= 6 or src in dns_clients:
            for dst, dport in flows:
                gateways_by_src.setdefault(src, set()).add(dst)
                labels_by_src.setdefault(src, set()).add(f"Dynamic UDP VPN Tunnel ({dst}:{dport})")

    return labels_by_src, gateways_by_src


def detect_udp_vpn_tunnels_by_ip(
    connections: list[dict[str, Any]],
    *,
    vpn_dns_clients: set[str] | None = None,
) -> dict[str, set[str]]:
    labels, _ = _detect_custom_udp_vpn_details(connections, vpn_dns_clients=vpn_dns_clients)
    return labels


def extract_active_vpn_gateways_by_ip(
    connections: list[dict[str, Any]],
    *,
    vpn_dns_clients: set[str] | None = None,
) -> dict[str, set[str]]:
    """Return remote public VPN gateway IPs currently connected from each private LAN client IP."""
    _, gateways_by_src = _detect_dtls_ssl_vpn_details(connections)
    _, udp_gateways = _detect_custom_udp_vpn_details(connections, vpn_dns_clients=vpn_dns_clients)
    for src, gws in udp_gateways.items():
        gateways_by_src.setdefault(src, set()).update(gws)
    for c in connections:
        src = c.get("src_ip") or ""
        dst = c.get("dst_ip") or ""
        dport = c.get("dst_port")
        proto = (c.get("proto") or "").lower()
        if not src or not dst or not is_private_ip(src) or is_private_ip(dst):
            continue
        if (dport in VPN_PORTS_LABELS or proto in VPN_PROTOCOLS_LABELS) and not _is_consumer_quic_cdn(dst):
            gateways_by_src.setdefault(src, set()).add(dst)
    return gateways_by_src


def is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def is_intercepted_dns_flow(conn: dict[str, Any], router_host: str = "") -> bool:
    """Return True if an outbound port-53 conntrack flow was DNAT-redirected to the router/AdGuard."""
    if conn.get("dst_port") != 53:
        return False
    reply_src = (conn.get("reply_src_ip") or "").strip()
    if not reply_src:
        return False
    if reply_src != router_host and not is_private_ip(reply_src):
        return False
    reply_sport = conn.get("reply_src_port")
    return reply_sport in (53, 3053, 5353, None)


class DetectionEngine:
    """Evaluates live telemetry for internal & external threats."""

    def __init__(self, db: Database, threat_intel: Any | None = None) -> None:
        self.db = db
        self.threat_intel = threat_intel
        # Sliding windows: src_ip -> deque[(epoch_ts, dst_ip, dst_port)]
        self._port_hits: dict[str, deque[tuple[float, str, int]]] = defaultdict(deque)
        self._ssh_failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, dq: deque, window_seconds: float) -> None:
        cutoff = time.time() - window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    async def process_router_snapshot(
        self,
        devices: list[dict[str, Any]],
        connections: list[dict[str, Any]],
        quarantined_macs: list[str],
    ) -> None:
        baseline_done = await self.db.get_meta("baseline_seeded") == "1"
        quarantined_set = set(quarantined_macs)

        # Build current IP->MAC map before updates to spot conflicts
        ip_to_macs: dict[str, set[str]] = defaultdict(set)
        for dev in devices:
            if dev.get("ip"):
                ip_to_macs[dev["ip"]].add(dev["mac"].lower())

        for ip, macs in ip_to_macs.items():
            if len(macs) > 1:
                await self.db.create_alert(
                    severity="high",
                    category="arp_spoof",
                    title=f"Multiple MAC addresses claiming IP {ip}",
                    details=f"Active ARP/DHCP conflict detected for {ip}: {', '.join(sorted(macs))}",
                    src_ip=ip,
                    dedupe_hash=f"arp_conflict:{ip}:{','.join(sorted(macs))}",
                    cooldown_minutes=30,
                )

        for dev in devices:
            mac = dev["mac"].lower()
            ip = dev.get("ip", "")
            hostname = dev.get("hostname", "")
            zone = dev.get("zone", "lan")

            # Check if another MAC previously held this IP
            if baseline_done and ip:
                prior_holders = await self.db.find_devices_by_ip(ip)
                other_macs = [r["mac"] for r in prior_holders if r["mac"] != mac]
                if other_macs and len(ip_to_macs.get(ip, set())) > 1:
                    await self.db.create_alert(
                        severity="high",
                        category="arp_spoof",
                        title=f"Possible ARP spoofing on {ip}",
                        details=f"MAC {mac} ({hostname or 'unknown'}) collided with previous holder(s) {', '.join(other_macs)}.",
                        device_mac=mac,
                        src_ip=ip,
                        dedupe_hash=f"arp_change:{ip}:{mac}",
                        cooldown_minutes=30,
                    )

            res = await self.db.upsert_device(
                mac=mac,
                ip=ip,
                hostname=hostname,
                zone=zone,
                baseline_trust=not baseline_done,
            )

            # Sync quarantine state from router nftables
            await self.db.update_device_flags(mac, is_quarantined=(mac in quarantined_set))

            if baseline_done and res["status"] == "new":
                await self.db.create_alert(
                    severity="medium",
                    category="new_device",
                    title=f"New unknown device joined ({hostname or mac})",
                    details=f"MAC {mac} appeared on zone '{zone}' with IP {ip or 'unassigned'}.",
                    device_mac=mac,
                    src_ip=ip,
                    dedupe_hash=f"new_device:{mac}",
                    cooldown_minutes=120,
                )

        if not baseline_done and devices:
            await self.db.set_meta("baseline_seeded", "1")

        # Analyze live conntrack connections
        await self._analyze_connections(connections)

    async def _analyze_connections(self, connections: list[dict[str, Any]]) -> None:
        now = time.time()
        by_ip, _ = await self.db.get_device_maps()
        lan_targets_by_src: dict[str, set[str]] = defaultdict(set)
        lan_ports_by_src: dict[str, set[tuple[str, int]]] = defaultdict(set)

        def label_for(ip: str) -> tuple[str, str, bool]:
            dev = by_ip.get(ip)
            if not dev:
                return ip, "", False
            name = dev["display_name"]
            is_watch = dev.get("group_tag") == "watchlist"
            prefix = "[Watchlist] " if is_watch else ""
            return f"{prefix}{name} ({ip})", dev["mac"], is_watch

        for conn in connections:
            src = conn.get("src_ip") or ""
            dst = conn.get("dst_ip") or ""
            dport = conn.get("dst_port")
            proto = (conn.get("proto") or "").lower()
            if not src or not dst or not dport:
                continue
            if src == settings.router_host or src.startswith("127."):
                continue

            src_private = is_private_ip(src)
            dst_private = is_private_ip(dst)
            src_label, src_mac, is_watch = label_for(src)

            # 1. Direct DNS / DoT bypass (LAN client talking directly to external port 53 or 853)
            # Ignore port-53 flows already DNAT-intercepted by router Force-DNS -> AdGuard Home (:3053)
            if src_private and not dst_private and dport in (53, 853) and not is_intercepted_dns_flow(conn, settings.router_host):
                label = "DNS-over-TLS (853)" if dport == 853 else "Direct external DNS (53)"
                await self.db.create_alert(
                    severity="critical" if is_watch else "high",
                    category="dns_bypass",
                    title=f"{label} bypass attempt from {src_label}",
                    details=f"Client {src_label} connected directly to external resolver {dst}:{dport}/{proto}, bypassing router AdGuard Home.",
                    device_mac=src_mac,
                    src_ip=src,
                    dedupe_hash=f"dns_bypass:{src}:{dst}:{dport}",
                    cooldown_minutes=30,
                )

            # 2. Suspicious outbound ports (reverse shells / Tor / C2 defaults)
            if src_private and not dst_private and dport in SUSPICIOUS_OUTBOUND_PORTS:
                reason = SUSPICIOUS_OUTBOUND_PORTS[dport]
                await self.db.create_alert(
                    severity="critical" if is_watch else "high",
                    category="suspicious_connection",
                    title=f"Suspicious outbound connection from {src_label} to port {dport}",
                    details=f"{src_label} -> {dst}:{dport}/{proto} ({reason}).",
                    device_mac=src_mac,
                    src_ip=src,
                    dedupe_hash=f"susp_port:{src}:{dst}:{dport}",
                    cooldown_minutes=30,
                )

            # 2.2. Active VPN tunnel detection on watchlist or VPN-blocked devices
            if src_private and not dst_private and dport in VPN_PORTS_LABELS:
                dev = by_ip.get(src)
                vpn_pol = (dev or {}).get("vpn_policy", "inherit")
                if is_watch or vpn_pol in ("block", "block_strict"):
                    vpn_name = VPN_PORTS_LABELS[dport]
                    await self.db.create_alert(
                        severity="high" if is_watch else "medium",
                        category="vpn_detected",
                        title=f"Active {vpn_name} connection from {src_label}",
                        details=f"{src_label} -> {dst}:{dport}/{proto} ({vpn_name}).",
                        device_mac=src_mac,
                        src_ip=src,
                        dedupe_hash=f"vpn_conn:{src}:{dst}:{dport}",
                        cooldown_minutes=30,
                    )

            # 2.5. Threat-Intel IP matching (outbound LAN -> known C2 / botnet / attacker IP)
            if self.threat_intel and src_private and not dst_private:
                feeds = self.threat_intel.match_ip(dst)
                if feeds:
                    await self.db.create_alert(
                        severity="critical",
                        category="threat_intel_ip",
                        title=f"Connection to Threat-Intel IP ({dst}) from {src_label}",
                        details=f"{src_label} -> {dst}:{dport}/{proto} matched threat feed(s): {', '.join(feeds)}.",
                        device_mac=src_mac,
                        src_ip=src,
                        dedupe_hash=f"ti_ip:{src}:{dst}",
                        cooldown_minutes=30,
                    )

            # 3. Track internal LAN-to-LAN probing / scanning
            if src_private and dst_private and dst != settings.router_host:
                lan_targets_by_src[src].add(dst)
                lan_ports_by_src[src].add((dst, dport))
                self._port_hits[src].append((now, dst, dport))

        for src, targets in lan_targets_by_src.items():
            pairs = lan_ports_by_src[src]
            src_label, src_mac, is_watch = label_for(src)
            host_limit = 4 if is_watch else 8
            pair_limit = 8 if is_watch else 15
            if len(targets) >= host_limit or len(pairs) >= pair_limit:
                await self.db.create_alert(
                    severity="critical" if is_watch else "high",
                    category="port_scan",
                    title=f"Internal LAN scan detected from {src_label}",
                    details=f"Device {src_label} opened connections to {len(targets)} LAN hosts across {len(pairs)} host:port targets in current conntrack snapshot.",
                    device_mac=src_mac,
                    src_ip=src,
                    dedupe_hash=f"lan_scan:{src}",
                    cooldown_minutes=20,
                )

    async def process_dns_events(self, events: list[dict[str, Any]]) -> None:
        by_ip, _ = await self.db.get_device_maps()
        for ev in events:
            domain = (ev.get("domain") or "").lower().rstrip(".")
            client_ip = ev.get("client_ip") or ""
            status = ev.get("status") or "allowed"
            reason = ev.get("reason") or ""
            dev = by_ip.get(client_ip)
            client_mac = dev["mac"] if dev else ""
            is_watch = bool(dev and dev.get("group_tag") == "watchlist")
            client_label = (
                f"{'[Watchlist] ' if is_watch else ''}{dev['display_name']} ({client_ip})"
                if dev
                else (client_ip or "unknown")
            )

            if self.threat_intel and domain:
                ti_feeds = self.threat_intel.match_domain(domain)
                if ti_feeds:
                    await self.db.create_alert(
                        severity="critical",
                        category="threat_intel_domain",
                        title=f"Malware/Threat-Intel domain ({domain}) queried by {client_label}",
                        details=f"Client {client_label} queried '{domain}' (status: {status}), matching feed(s): {', '.join(ti_feeds)}.",
                        device_mac=client_mac,
                        src_ip=client_ip,
                        dedupe_hash=f"ti_dom:{client_ip}:{domain}",
                        cooldown_minutes=30,
                    )

            if domain in DOH_DOMAINS:
                await self.db.create_alert(
                    severity="high" if is_watch else "medium",
                    category="doh_bypass",
                    title=f"DNS-over-HTTPS resolver lookup ({domain}) from {client_label}",
                    details=f"Client {client_label} queried DoH endpoint '{domain}' (status: {status}). Browsers or tools may be trying to bypass DNS filtering.",
                    device_mac=client_mac,
                    src_ip=client_ip,
                    dedupe_hash=f"doh:{client_ip}:{domain}",
                    cooldown_minutes=60,
                )

            if status == "blocked" and reason in ("SafeBrowsing", "Parental"):
                await self.db.create_alert(
                    severity="high" if (reason == "SafeBrowsing" or is_watch) else "medium",
                    category="blocked_domain",
                    title=f"{reason} blocked {domain} for {client_label}",
                    details=f"AdGuard Home blocked '{domain}' ({reason}) requested by {client_label}.",
                    device_mac=client_mac,
                    src_ip=client_ip,
                    dedupe_hash=f"ag_block:{client_ip}:{domain}",
                    cooldown_minutes=30,
                )

    async def process_syslog_event(self, ev: dict[str, Any]) -> None:
        event_type = ev.get("event_type", "general")
        msg = ev.get("message", "")
        lower_msg = msg.lower()
        src_ip = ev.get("src_ip", "")
        dst_ip = ev.get("dst_ip", "")
        dst_port = ev.get("dst_port")
        now = time.time()

        # 1. Dropbear / SSH authentication failures
        if event_type == "ssh" and any(
            k in lower_msg for k in ("bad password", "login attempt for nonexistent", "authpriv", "failed")
        ):
            dq = self._ssh_failures[src_ip or "unknown"]
            dq.append(now)
            while dq and dq[0] < now - 300:
                dq.popleft()
            sev = "critical" if len(dq) >= 3 else "high"
            await self.db.create_alert(
                severity=sev,
                category="ssh_auth",
                title=f"Failed router SSH login from {src_ip or 'unknown'}",
                details=f"{msg} ({len(dq)} attempt(s) in last 5 min).",
                src_ip=src_ip,
                dedupe_hash=f"ssh_fail:{src_ip}:{sev}",
                cooldown_minutes=10,
            )

        # 2. Firewall drops/rejects -> port scan, quarantine hits, & anti-bypass DNS blocks
        if event_type == "firewall" and src_ip and dst_port is not None:
            by_ip, _ = await self.db.get_device_maps()
            dev = by_ip.get(src_ip)
            src_mac = dev["mac"] if dev else ""
            is_watch = bool(dev and dev.get("group_tag") == "watchlist")
            src_label = (
                f"{'[Watchlist] ' if is_watch else ''}{dev['display_name']} ({src_ip})"
                if dev
                else src_ip
            )

            if "FLINT_SENTINEL_QUARANTINE" in msg:
                await self.db.create_alert(
                    severity="medium",
                    category="quarantine_hit",
                    title=f"Quarantined device {src_label} attempted traffic",
                    details=f"Blocked packet from {src_label} -> {dst_ip}:{dst_port}.",
                    device_mac=src_mac,
                    src_ip=src_ip,
                    dedupe_hash=f"qhit:{src_ip}",
                    cooldown_minutes=15,
                )
                return

            if "FLINT_SENTINEL_VPN_BLOCK" in msg or "FLINT_SENTINEL_VPN_STRICT" in msg:
                mode_label = "Strict UDP/443 VPN" if "VPN_STRICT" in msg else "VPN"
                await self.db.create_alert(
                    severity="high" if is_watch else "medium",
                    category="vpn_blocked",
                    title=f"Blocked {mode_label} attempt from {src_label}",
                    details=f"Flint 3 firewall policy dropped {src_label} -> {dst_ip}:{dst_port}.",
                    device_mac=src_mac,
                    src_ip=src_ip,
                    dedupe_hash=f"vpn_blk:{src_ip}:{dst_port}",
                    cooldown_minutes=15,
                )
                return

            if "FLINT_SENTINEL_ADMIN_BLOCK" in msg:
                await self.db.create_alert(
                    severity="critical" if is_watch else "high",
                    category="admin_blocked",
                    title=f"Blocked router admin access attempt from {src_label}",
                    details=f"Device {src_label} tried to reach Flint 3 admin port {dst_port} and was dropped.",
                    device_mac=src_mac,
                    src_ip=src_ip,
                    dedupe_hash=f"admin_blk:{src_ip}:{dst_port}",
                    cooldown_minutes=15,
                )
                return

            if "FLINT_SENTINEL_THREAT_OUT" in msg:
                await self.db.create_alert(
                    severity="critical",
                    category="threat_intel_ips_block",
                    title=f"IPS blocked outbound threat connection from {src_label} to {dst_ip}",
                    details=f"Flint 3 nftables threat_ips dropped {src_label} -> {dst_ip}:{dst_port}.",
                    device_mac=src_mac,
                    src_ip=src_ip,
                    dedupe_hash=f"ti_out:{src_ip}:{dst_ip}",
                    cooldown_minutes=15,
                )
                return

            if "FLINT_SENTINEL_THREAT_IN" in msg:
                await self.db.create_alert(
                    severity="low",
                    category="threat_intel_ips_block",
                    title=f"IPS blocked inbound threat IP {src_ip}",
                    details=f"Flint 3 nftables threat_ips dropped external probe {src_ip} -> {dst_ip}:{dst_port}.",
                    src_ip=src_ip,
                    dedupe_hash=f"ti_in:{src_ip}",
                    cooldown_minutes=60,
                )
                return

            if any(
                tag in msg
                for tag in (
                    "Flint-Sentinel-Block-DoT",
                    "Flint-Sentinel-Block-DoH-IPs",
                    "Flint-Sentinel-Block-DNSv6",
                )
            ):
                rule_label = (
                    "DNS-over-TLS (853)"
                    if "Block-DoT" in msg
                    else ("Direct-IP DoH (443)" if "Block-DoH-IPs" in msg else "IPv6 External DNS")
                )
                await self.db.create_alert(
                    severity="critical" if is_watch else "high",
                    category="dns_bypass",
                    title=f"Blocked {rule_label} bypass attempt from {src_label}",
                    details=f"Flint 3 firewall rejected {src_label} -> {dst_ip}:{dst_port}.",
                    device_mac=src_mac,
                    src_ip=src_ip,
                    dedupe_hash=f"fw_dns_bypass:{src_ip}:{dst_ip}:{dst_port}",
                    cooldown_minutes=20,
                )
                return

            dq = self._port_hits[src_ip]
            dq.append((now, dst_ip, dst_port))
            self._prune(dq, 120.0)
            unique_ports = {p for _, _, p in dq}
            unique_hosts = {h for _, h, _ in dq}

            if is_private_ip(src_ip) and (len(unique_ports) >= 12 or len(unique_hosts) >= 6):
                await self.db.create_alert(
                    severity="high",
                    category="port_scan",
                    title=f"Internal port/host scan blocked from {src_ip}",
                    details=f"Firewall logged {len(unique_ports)} distinct ports across {len(unique_hosts)} targets from {src_ip} in 2 min.",
                    src_ip=src_ip,
                    dedupe_hash=f"fw_scan_in:{src_ip}",
                    cooldown_minutes=15,
                )
            elif not is_private_ip(src_ip) and len(unique_ports) >= 10:
                await self.db.create_alert(
                    severity="medium",
                    category="external_probe",
                    title=f"External port scan from {src_ip}",
                    details=f"WAN firewall dropped probes to {len(unique_ports)} ports from {src_ip} in 2 min.",
                    src_ip=src_ip,
                    dedupe_hash=f"fw_scan_ext:{src_ip}",
                    cooldown_minutes=30,
                )
