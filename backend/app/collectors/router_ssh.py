from __future__ import annotations

import asyncio
import re
import shlex
import warnings
from dataclasses import dataclass, field
from typing import Any

warnings.filterwarnings("ignore", message="DSA is deprecated", category=UserWarning)
try:
    from cryptography.utils import CryptographyDeprecationWarning
    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
except Exception:
    pass

import asyncssh

from ..config import settings

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
VALID_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
TIME_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?$")

PUBLIC_DOH_IPS = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "45.90.28.0/24",
    "45.90.30.0/24",
]

VPN_UDP_PORTS = [500, 1194, 1195, 1196, 1197, 1198, 1443, 1701, 2408, 3433, 4443, 4500, 4501, 10000, 10443, 41641, 51820, 51821]
VPN_TCP_PORTS = [1194, 1443, 1723, 4443, 10443]
ROUTER_ADMIN_PORTS = [22, 80, 443, 3000, 8080, 8443]
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

ANTI_BYPASS_RULES_META = [
    {
        "id": "force_dns",
        "uci_section": "fs_force_dns",
        "name": "Force LAN DNS (Port 53 -> AdGuard)",
        "description": "Intercepts hardcoded external DNS (e.g. 8.8.8.8:53 or 1.1.1.1:53) and redirects it transparently to the Flint 3's AdGuard Home while preserving client IPs.",
    },
    {
        "id": "block_dot",
        "uci_section": "fs_block_dot",
        "name": "Block DNS-over-TLS (Port 853)",
        "description": "Rejects and logs outbound TCP/UDP port 853 from LAN clients (blocks Android Private DNS and DoT profiles).",
    },
    {
        "id": "block_doh_ips",
        "uci_section": "fs_block_doh_ips",
        "name": "Block Direct-IP DoH Resolvers (Port 443)",
        "description": "Rejects and logs LAN HTTPS connections to major public DoH resolver IPs (Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS) without affecting router upstream DNS.",
    },
    {
        "id": "block_dns_v6",
        "uci_section": "fs_block_dns_v6",
        "name": "Block External IPv6 DNS (Ports 53 & 853)",
        "description": "Prevents IPv6 DNS leaks by rejecting outbound LAN IPv6 traffic to ports 53 and 853.",
    },
]
CONNTRACK_LINE_RE = re.compile(
    r"^(?P<proto>\w+)\s+\d+\s+(?P<ttl>\d+)?\s*(?P<state>[A-Z_]+)?\s*"
    r"src=(?P<src>\S+)\s+dst=(?P<dst>\S+)\s+"
    r"(?:sport=(?P<sport>\d+)\s+dport=(?P<dport>\d+))?"
)
CONNTRACK_REPLY_RE = re.compile(
    r"src=(?P<reply_src>\S+)\s+dst=(?P<reply_dst>\S+)\s*"
    r"(?:sport=(?P<reply_sport>\d+)\s+dport=(?P<reply_dport>\d+))?"
)


def parse_conntrack_line(line: str) -> dict[str, Any] | None:
    """Parse one `conntrack -L` line including both original and reply NAT tuples."""
    m = CONNTRACK_LINE_RE.search(line)
    if not m:
        return None
    reply = CONNTRACK_REPLY_RE.search(line[m.end():])
    return {
        "proto": m.group("proto"),
        "state": m.group("state") or "",
        "src_ip": m.group("src"),
        "dst_ip": m.group("dst"),
        "src_port": int(m.group("sport")) if m.group("sport") else None,
        "dst_port": int(m.group("dport")) if m.group("dport") else None,
        "reply_src_ip": reply.group("reply_src") if reply else "",
        "reply_dst_ip": reply.group("reply_dst") if reply else "",
        "reply_src_port": int(reply.group("reply_sport")) if reply and reply.group("reply_sport") else None,
        "reply_dst_port": int(reply.group("reply_dport")) if reply and reply.group("reply_dport") else None,
        "assured": "[ASSURED]" in line,
    }


@dataclass
class RouterSnapshot:
    ok: bool = False
    error: str = ""
    devices: list[dict[str, Any]] = field(default_factory=list)
    connections: list[dict[str, Any]] = field(default_factory=list)
    quarantined_macs: list[str] = field(default_factory=list)
    ips_table_present: bool = False
    policy_chains_present: bool = False


class RouterSSHClient:
    """Async SSH client for read-only telemetry and isolated nftables IPS controls."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()

    async def run(self, command: str, timeout: int = 12, input_text: str | None = None) -> str:
        key_path = settings.resolved_ssh_key_path
        if not key_path.exists():
            raise FileNotFoundError(f"SSH key not found: {key_path}")

        async with self._lock:
            async with asyncssh.connect(
                host=settings.router_host,
                port=settings.router_ssh_port,
                username=settings.router_ssh_user,
                client_keys=[str(key_path)],
                known_hosts=None,
                connect_timeout=timeout,
            ) as conn:
                result = await asyncio.wait_for(
                    conn.run(command, input=input_text, check=False),
                    timeout=timeout,
                )
                if result.exit_status != 0 and result.stderr:
                    raise RuntimeError(result.stderr.strip())
                return result.stdout or ""

    async def collect_snapshot(self) -> RouterSnapshot:
        cmd = (
            "echo '===DHCP==='; cat /tmp/dhcp.leases 2>/dev/null || true; "
            "echo '===STATIC==='; uci show dhcp 2>/dev/null | grep -E '\\.(name|mac|ip)=' || true; "
            "echo '===NEIGH==='; ip -4 neigh show 2>/dev/null || true; "
            "echo '===CONNTRACK==='; conntrack -L 2>/dev/null | head -n 1500 || true; "
            "echo '===QUARANTINE==='; nft list set inet flint_sentinel quarantined_macs 2>/dev/null || true; "
            "echo '===SENTINEL_STATE==='; "
            "nft list table inet flint_sentinel >/dev/null 2>&1 && echo 'TABLE=1' || echo 'TABLE=0'; "
            "nft list chain inet flint_sentinel policy_forward >/dev/null 2>&1 && echo 'POLICY=1' || echo 'POLICY=0'"
        )
        try:
            raw = await self.run(cmd, timeout=15)
        except Exception as exc:
            return RouterSnapshot(ok=False, error=str(exc))

        sections: dict[str, list[str]] = {}
        current = ""
        for line in raw.splitlines():
            if line.startswith("===") and line.endswith("==="):
                current = line.strip("=")
                sections[current] = []
            elif current:
                sections[current].append(line)

        devices_by_mac: dict[str, dict[str, Any]] = {}

        # Parse /etc/config/dhcp static host entries (name, mac, ip)
        static_hosts: dict[str, dict[str, str]] = {}
        for line in sections.get("STATIC", []):
            # dhcp.@host[0].name='MyNAS'
            m_st = re.match(r"^dhcp\.([^.=]+)\.(name|mac|ip)='?([^']*)'?$", line.strip())
            if not m_st:
                continue
            sec, field, val = m_st.group(1), m_st.group(2), m_st.group(3).strip()
            static_hosts.setdefault(sec, {})[field] = val
        static_name_by_mac: dict[str, str] = {}
        for info in static_hosts.values():
            raw_macs = info.get("mac", "").lower().split()
            name = info.get("name", "").strip()
            if name:
                for rm in raw_macs:
                    if MAC_RE.match(rm):
                        static_name_by_mac[rm] = name

        # Parse /tmp/dhcp.leases: <expiry> <mac> <ip> <hostname> <clientid>
        for line in sections.get("DHCP", []):
            parts = line.split()
            if len(parts) >= 4 and MAC_RE.match(parts[1]):
                mac = parts[1].lower()
                ip = parts[2]
                hostname = "" if parts[3] == "*" else parts[3]
                if not hostname and mac in static_name_by_mac:
                    hostname = static_name_by_mac[mac]
                devices_by_mac[mac] = {
                    "mac": mac,
                    "ip": ip,
                    "hostname": hostname,
                    "zone": "lan",
                    "is_online": True,
                }

        # Parse ip -4 neigh show: <ip> dev <dev> lladdr <mac> <STATE>
        for line in sections.get("NEIGH", []):
            parts = line.split()
            if "lladdr" not in parts:
                continue
            try:
                ip = parts[0]
                dev = parts[parts.index("dev") + 1] if "dev" in parts else "br-lan"
                mac = parts[parts.index("lladdr") + 1].lower()
                state = parts[-1]
            except (ValueError, IndexError):
                continue
            if not MAC_RE.match(mac) or state in ("FAILED", "INCOMPLETE"):
                continue

            zone = "guest" if "guest" in dev else ("iot" if "iot" in dev else "lan")
            is_reachable = state in ("REACHABLE", "DELAY", "PROBE")
            existing = devices_by_mac.get(mac)
            if existing:
                if not existing["ip"]:
                    existing["ip"] = ip
                existing["zone"] = zone
                if is_reachable:
                    existing["is_online"] = True
            else:
                # Only add ARP-only entries if currently reachable OR has a static DHCP name
                # (avoids polluting the list with dozens of dead STALE randomized MAC ghosts)
                static_name = static_name_by_mac.get(mac, "")
                if not is_reachable and not static_name:
                    continue
                devices_by_mac[mac] = {
                    "mac": mac,
                    "ip": ip,
                    "hostname": static_name,
                    "zone": zone,
                    "is_online": is_reachable,
                }

        # Parse conntrack -L
        connections: list[dict[str, Any]] = []
        for line in sections.get("CONNTRACK", []):
            parsed = parse_conntrack_line(line)
            if parsed:
                connections.append(parsed)

        # Parse quarantined MACs from nftables set
        quarantined_macs = [
            m.lower()
            for m in re.findall(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", "\n".join(sections.get("QUARANTINE", [])))
        ]

        state_lines = {line.strip() for line in sections.get("SENTINEL_STATE", [])}
        ips_table_present = "TABLE=1" in state_lines
        policy_chains_present = "POLICY=1" in state_lines

        return RouterSnapshot(
            ok=True,
            devices=list(devices_by_mac.values()),
            connections=connections,
            quarantined_macs=sorted(set(quarantined_macs)),
            ips_table_present=ips_table_present,
            policy_chains_present=policy_chains_present,
        )

    async def ensure_ips_table(self) -> None:
        """Create an isolated nftables table (inet flint_sentinel) without touching fw4 rules."""
        script = (
            "nft add table inet flint_sentinel; "
            "nft add set inet flint_sentinel quarantined_macs '{ type ether_addr; }'; "
            "nft add set inet flint_sentinel blocked_ips '{ type ipv4_addr; flags interval; }'; "
            "nft add set inet flint_sentinel threat_ips '{ type ipv4_addr; flags interval; auto-merge; }'; "
            "nft list chain inet flint_sentinel forward_guard >/dev/null 2>&1 || "
            "nft add chain inet flint_sentinel forward_guard '{ type filter hook forward priority -10; policy accept; }'; "
            "nft list chain inet flint_sentinel input_guard >/dev/null 2>&1 || "
            "nft add chain inet flint_sentinel input_guard '{ type filter hook input priority -10; policy accept; }'; "
            "nft list chain inet flint_sentinel forward_guard | grep -q 'ether saddr @quarantined_macs' || "
            "nft add rule inet flint_sentinel forward_guard ether saddr @quarantined_macs log prefix '\"FLINT_SENTINEL_QUARANTINE: \"' drop; "
            "nft list chain inet flint_sentinel forward_guard | grep -q 'ip daddr @blocked_ips' || "
            "nft add rule inet flint_sentinel forward_guard ip daddr @blocked_ips log prefix '\"FLINT_SENTINEL_IPBLOCK: \"' drop; "
            "nft list chain inet flint_sentinel input_guard | grep -q 'ip saddr @blocked_ips' || "
            "nft add rule inet flint_sentinel input_guard ip saddr @blocked_ips log prefix '\"FLINT_SENTINEL_IPBLOCK_IN: \"' drop; "
            "nft list chain inet flint_sentinel forward_guard | grep -q 'ip daddr @threat_ips' || "
            "nft add rule inet flint_sentinel forward_guard ip daddr @threat_ips limit rate 30/minute log prefix '\"FLINT_SENTINEL_THREAT_OUT: \"' drop; "
            "nft list chain inet flint_sentinel forward_guard | grep -q 'ip daddr @threat_ips drop' || "
            "nft add rule inet flint_sentinel forward_guard ip daddr @threat_ips drop; "
            "nft list chain inet flint_sentinel input_guard | grep -q 'ip saddr @threat_ips' || "
            "nft add rule inet flint_sentinel input_guard ip saddr @threat_ips limit rate 10/minute log prefix '\"FLINT_SENTINEL_THREAT_IN: \"' drop; "
            "nft list chain inet flint_sentinel input_guard | grep -q 'ip saddr @threat_ips drop' || "
            "nft add rule inet flint_sentinel input_guard ip saddr @threat_ips drop"
        )
        await self.run(script, timeout=15)

    async def restore_ips_sets(
        self,
        *,
        quarantined_macs: list[str],
        blocked_ips: list[str],
    ) -> dict[str, int]:
        """Atomically restore quarantined_macs and blocked_ips sets on the Flint 3 after a reboot."""
        valid_macs = sorted({m.lower().strip() for m in quarantined_macs if MAC_RE.match(m.lower().strip())})
        valid_ips = sorted(
            {
                ip.strip()
                for ip in blocked_ips
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$", (ip or "").strip())
            }
        )
        if not valid_macs and not valid_ips:
            return {"quarantined_macs": 0, "blocked_ips": 0}

        await self.ensure_ips_table()
        lines: list[str] = []
        if valid_macs:
            lines.append(f"add element inet flint_sentinel quarantined_macs {{ {', '.join(valid_macs)} }}")
        if valid_ips:
            lines.append(f"add element inet flint_sentinel blocked_ips {{ {', '.join(valid_ips)} }}")
        await self.run("nft -f -", timeout=20, input_text="\n".join(lines) + "\n")
        return {"quarantined_macs": len(valid_macs), "blocked_ips": len(valid_ips)}

    async def sync_threat_ips(self, cidrs: list[str]) -> int:
        """Atomically replace the threat_ips nftables set on the Flint 3 via nft -f -."""
        await self.ensure_ips_table()
        lines = ["flush set inet flint_sentinel threat_ips"]
        chunk_size = 250
        for i in range(0, len(cidrs), chunk_size):
            chunk = ", ".join(cidrs[i : i + chunk_size])
            lines.append(f"add element inet flint_sentinel threat_ips {{ {chunk} }}")
        nft_batch = "\n".join(lines) + "\n"
        await self.run("nft -f -", timeout=30, input_text=nft_batch)
        return len(cidrs)

    async def clear_threat_ips(self) -> None:
        await self.run("nft flush set inet flint_sentinel threat_ips 2>/dev/null || true", timeout=10)

    async def get_threat_ips_count(self) -> int:
        try:
            raw = await self.run(
                "nft list set inet flint_sentinel threat_ips 2>/dev/null | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+(/[0-9]+)?' | wc -l",
                timeout=10,
            )
            return int(raw.strip() or "0")
        except Exception:
            return 0

    # ===== FRIENDLY FIREWALL & VPN POLICY MANAGER (ATOMIC NFTABLES) =====

    @staticmethod
    def build_policy_nft_batch(
        *,
        default_vpn_mode: str,
        vpn_allowed_macs: list[str],
        vpn_blocked_macs: list[str],
        vpn_strict_macs: list[str],
        admin_blocked_macs: list[str],
        vpn_blocked_gateways: dict[str, list[str]] | None = None,
    ) -> str:
        """Build an atomic nft -f - batch for per-device VPN & router-admin policies."""
        valid = lambda macs: sorted({m.lower().strip() for m in macs if MAC_RE.match(m.lower().strip())})
        allowed = valid(vpn_allowed_macs)
        blocked = valid(vpn_blocked_macs)
        strict = valid(vpn_strict_macs)
        admin_blk = valid(admin_blocked_macs)

        udp_ports = ", ".join(str(p) for p in VPN_UDP_PORTS)
        tcp_ports = ", ".join(str(p) for p in VPN_TCP_PORTS)
        admin_ports = ", ".join(str(p) for p in ROUTER_ADMIN_PORTS)

        lines = [
            "add table inet flint_sentinel",
            "add set inet flint_sentinel vpn_allowed_macs { type ether_addr; }",
            "add set inet flint_sentinel vpn_blocked_macs { type ether_addr; }",
            "add set inet flint_sentinel vpn_strict_macs { type ether_addr; }",
            "add set inet flint_sentinel admin_blocked_macs { type ether_addr; }",
            "add chain inet flint_sentinel policy_forward { type filter hook forward priority -9; policy accept; }",
            "add chain inet flint_sentinel policy_input { type filter hook input priority -9; policy accept; }",
            "flush set inet flint_sentinel vpn_allowed_macs",
            "flush set inet flint_sentinel vpn_blocked_macs",
            "flush set inet flint_sentinel vpn_strict_macs",
            "flush set inet flint_sentinel admin_blocked_macs",
            "flush chain inet flint_sentinel policy_forward",
            "flush chain inet flint_sentinel policy_input",
        ]

        if allowed:
            lines.append(f"add element inet flint_sentinel vpn_allowed_macs {{ {', '.join(allowed)} }}")
        if blocked:
            lines.append(f"add element inet flint_sentinel vpn_blocked_macs {{ {', '.join(blocked)} }}")
        if strict:
            lines.append(f"add element inet flint_sentinel vpn_strict_macs {{ {', '.join(strict)} }}")
        if admin_blk:
            lines.append(f"add element inet flint_sentinel admin_blocked_macs {{ {', '.join(admin_blk)} }}")

        # Forward chain: VPN blocking rules
        # Use TCP RST for TCP and ICMP Port Unreachable (reject) for UDP so active tunnels fail immediately instead of hanging silently
        if default_vpn_mode in ("deny", "deny_strict"):
            # Allowlist mode: block VPNs on all LAN clients EXCEPT vpn_allowed_macs
            if allowed:
                lines.append("add rule inet flint_sentinel policy_forward iifname \"br-lan\" ether saddr @vpn_allowed_macs return")
            lines.append(
                f"add rule inet flint_sentinel policy_forward iifname \"br-lan\" udp dport {{ {udp_ports} }} limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject"
            )
            lines.append(
                f"add rule inet flint_sentinel policy_forward iifname \"br-lan\" udp dport {{ {udp_ports} }} reject"
            )
            lines.append(
                f"add rule inet flint_sentinel policy_forward iifname \"br-lan\" tcp dport {{ {tcp_ports} }} limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject with tcp reset"
            )
            lines.append(
                f"add rule inet flint_sentinel policy_forward iifname \"br-lan\" tcp dport {{ {tcp_ports} }} reject with tcp reset"
            )
            lines.append(
                "add rule inet flint_sentinel policy_forward iifname \"br-lan\" meta l4proto { esp, gre } limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject"
            )
            lines.append(
                "add rule inet flint_sentinel policy_forward iifname \"br-lan\" meta l4proto { esp, gre } reject"
            )
            if default_vpn_mode == "deny_strict":
                lines.append(
                    "add rule inet flint_sentinel policy_forward iifname \"br-lan\" udp dport 443 limit rate 10/minute log prefix \"FLINT_SENTINEL_VPN_STRICT: \" reject"
                )
                lines.append(
                    "add rule inet flint_sentinel policy_forward iifname \"br-lan\" udp dport 443 reject"
                )
            elif strict:
                lines.append(
                    "add rule inet flint_sentinel policy_forward ether saddr @vpn_strict_macs udp dport 443 limit rate 10/minute log prefix \"FLINT_SENTINEL_VPN_STRICT: \" reject"
                )
                lines.append(
                    "add rule inet flint_sentinel policy_forward ether saddr @vpn_strict_macs udp dport 443 reject"
                )
        else:
            # Allow-by-default mode: only block MACs in vpn_blocked_macs / vpn_strict_macs
            if blocked:
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr @vpn_blocked_macs udp dport {{ {udp_ports} }} limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject"
                )
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr @vpn_blocked_macs udp dport {{ {udp_ports} }} reject"
                )
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr @vpn_blocked_macs tcp dport {{ {tcp_ports} }} limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject with tcp reset"
                )
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr @vpn_blocked_macs tcp dport {{ {tcp_ports} }} reject with tcp reset"
                )
                lines.append(
                    "add rule inet flint_sentinel policy_forward ether saddr @vpn_blocked_macs meta l4proto { esp, gre } limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject"
                )
                lines.append(
                    "add rule inet flint_sentinel policy_forward ether saddr @vpn_blocked_macs meta l4proto { esp, gre } reject"
                )
            if strict:
                lines.append(
                    "add rule inet flint_sentinel policy_forward ether saddr @vpn_strict_macs udp dport 443 limit rate 10/minute log prefix \"FLINT_SENTINEL_VPN_STRICT: \" reject"
                )
                lines.append(
                    "add rule inet flint_sentinel policy_forward ether saddr @vpn_strict_macs udp dport 443 reject"
                )

        # Block detected active VPN gateway IPs (e.g. SSL/DTLS VPNs over TCP/UDP 443 or dynamic UDP ports) per blocked MAC
        if vpn_blocked_gateways:
            for raw_mac in sorted(vpn_blocked_gateways.keys()):
                mac = raw_mac.lower().strip()
                if not MAC_RE.match(mac) or mac in allowed:
                    continue
                gws = sorted({g.strip() for g in (vpn_blocked_gateways[raw_mac] or []) if IPV4_RE.match(g.strip())})
                if not gws:
                    continue
                gw_expr = gws[0] if len(gws) == 1 else f"{{ {', '.join(gws)} }}"
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr {mac} ip daddr {gw_expr} meta l4proto tcp limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject with tcp reset"
                )
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr {mac} ip daddr {gw_expr} meta l4proto tcp reject with tcp reset"
                )
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr {mac} ip daddr {gw_expr} limit rate 15/minute log prefix \"FLINT_SENTINEL_VPN_BLOCK: \" reject"
                )
                lines.append(
                    f"add rule inet flint_sentinel policy_forward ether saddr {mac} ip daddr {gw_expr} reject"
                )

        # Input chain: block selected MACs from reaching router SSH / Admin UI / AdGuard UI
        if admin_blk:
            lines.append(
                f"add rule inet flint_sentinel policy_input ether saddr @admin_blocked_macs tcp dport {{ {admin_ports} }} limit rate 15/minute log prefix \"FLINT_SENTINEL_ADMIN_BLOCK: \" drop"
            )
            lines.append(
                f"add rule inet flint_sentinel policy_input ether saddr @admin_blocked_macs tcp dport {{ {admin_ports} }} drop"
            )

        return "\n".join(lines) + "\n"

    async def sync_firewall_policies(
        self,
        *,
        default_vpn_mode: str,
        vpn_allowed_macs: list[str],
        vpn_blocked_macs: list[str],
        vpn_strict_macs: list[str],
        admin_blocked_macs: list[str],
        vpn_blocked_gateways: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        batch = self.build_policy_nft_batch(
            default_vpn_mode=default_vpn_mode,
            vpn_allowed_macs=vpn_allowed_macs,
            vpn_blocked_macs=vpn_blocked_macs,
            vpn_strict_macs=vpn_strict_macs,
            admin_blocked_macs=admin_blocked_macs,
            vpn_blocked_gateways=vpn_blocked_gateways,
        )
        await self.run("nft -f -", timeout=20, input_text=batch)
        return {
            "ok": True,
            "default_vpn_mode": default_vpn_mode,
            "vpn_allowed_count": len(vpn_allowed_macs),
            "vpn_blocked_count": len(vpn_blocked_macs),
            "vpn_strict_count": len(vpn_strict_macs),
            "admin_blocked_count": len(admin_blocked_macs),
            "blocked_gateway_devices": len(vpn_blocked_gateways or {}),
        }

    async def fetch_live_conntrack(self, src_ip: str = "") -> list[dict[str, Any]]:
        """Read current conntrack flows on demand (optionally filtered to one LAN source IP)."""
        clean_ip = (src_ip or "").strip()
        if clean_ip and not IPV4_RE.match(clean_ip):
            raise ValueError(f"Invalid IPv4 address: {src_ip}")
        cmd = (
            f"conntrack -L -s {clean_ip} 2>/dev/null || true"
            if clean_ip
            else "conntrack -L 2>/dev/null | head -n 1500 || true"
        )
        raw = await self.run(cmd, timeout=10)
        connections: list[dict[str, Any]] = []
        for line in raw.splitlines():
            parsed = parse_conntrack_line(line)
            if parsed:
                connections.append(parsed)
        return connections

    @staticmethod
    def build_conntrack_vpn_flush_script(targets: list[dict[str, Any]]) -> str:
        """Build a safe shell script to terminate active VPN conntrack flows for blocked LAN IPs."""
        udp_str = " ".join(str(p) for p in VPN_UDP_PORTS)
        tcp_str = " ".join(str(p) for p in VPN_TCP_PORTS)
        cmds: list[str] = []

        for t in targets:
            ip = (t.get("ip") or "").strip()
            if not IPV4_RE.match(ip):
                continue
            strict = bool(t.get("strict"))
            gws = sorted({g.strip() for g in (t.get("gateway_ips") or []) if IPV4_RE.match(g.strip())})

            cmds.append(
                f"for p in {udp_str}; do conntrack -D -s {ip} -p udp --dport $p 2>&1 || true; done"
            )
            cmds.append(
                f"for p in {tcp_str}; do conntrack -D -s {ip} -p tcp --dport $p 2>&1 || true; done"
            )
            cmds.append(f"conntrack -D -s {ip} -p esp 2>&1 || true")
            cmds.append(f"conntrack -D -s {ip} -p gre 2>&1 || true")
            if strict:
                cmds.append(f"conntrack -D -s {ip} -p udp --dport 443 2>&1 || true")
            for gw in gws:
                cmds.append(f"conntrack -D -s {ip} -d {gw} 2>&1 || true")
                cmds.append(f"conntrack -D -s {gw} -d {ip} 2>&1 || true")

        return "; ".join(cmds)

    async def terminate_vpn_connections(self, targets: list[dict[str, Any]]) -> int:
        """Flush active VPN conntrack entries on the Flint 3 to force existing tunnels to drop."""
        script = self.build_conntrack_vpn_flush_script(targets)
        if not script:
            return 0
        out = await self.run(script, timeout=20)
        deleted = 0
        for m in re.finditer(r"(\d+)\s+flow entries have been deleted", out):
            deleted += int(m.group(1))
        return deleted

    async def get_active_policy_rules_preview(self) -> str:
        try:
            return await self.run(
                "nft list chain inet flint_sentinel policy_forward 2>/dev/null; "
                "nft list chain inet flint_sentinel policy_input 2>/dev/null || true",
                timeout=10,
            )
        except Exception as exc:
            return f"# Unable to read router policy chains: {exc}"

    @staticmethod
    def parse_nft_ruleset_tables(raw: str) -> list[dict[str, Any]]:
        """Split `nft list ruleset` output into per-table blocks with summary counts."""
        table_re = re.compile(r"^table\s+(\S+)\s+(\S+)\s*\{")
        chain_re = re.compile(r"^\s+chain\s+(\S+)\s*\{")
        set_re = re.compile(r"^\s+(?:set|map|flowtable)\s+(\S+)\s*\{")
        quoted_re = re.compile(r'"(?:\\.|[^"\\])*"')

        tables: list[dict[str, Any]] = []
        current: dict[str, Any] | None = None
        depth = 0
        in_chain = False

        for line in raw.splitlines():
            stripped_quotes = quoted_re.sub("", line)
            opens = stripped_quotes.count("{")
            closes = stripped_quotes.count("}")

            if current is None:
                m = table_re.match(line)
                if m:
                    family, name = m.group(1), m.group(2)
                    current = {
                        "id": f"{family} {name}",
                        "family": family,
                        "name": name,
                        "chains": 0,
                        "sets": 0,
                        "rules": 0,
                        "lines": [line],
                    }
                    depth = opens - closes
                    in_chain = False
                    if depth <= 0:
                        text = "\n".join(current.pop("lines"))
                        current["line_count"] = len(text.splitlines())
                        current["text"] = text
                        tables.append(current)
                        current = None
                        depth = 0
                continue

            current["lines"].append(line)
            if depth == 1 and chain_re.match(line):
                current["chains"] += 1
                in_chain = True
            elif depth == 1 and set_re.match(line):
                current["sets"] += 1
                in_chain = False
            elif in_chain and depth == 2:
                s = line.strip()
                if s and not s.startswith(("type ", "}", "#")):
                    current["rules"] += 1

            depth += opens - closes
            if depth <= 1:
                in_chain = False
            if depth <= 0:
                text = "\n".join(current.pop("lines"))
                current["line_count"] = len(text.splitlines())
                current["text"] = text
                tables.append(current)
                current = None
                depth = 0

        if current is not None:
            text = "\n".join(current.pop("lines"))
            current["line_count"] = len(text.splitlines())
            current["text"] = text
            tables.append(current)

        return tables

    async def get_full_firewall_ruleset(self, *, source: str = "nft_compact") -> dict[str, Any]:
        """Fetch the full live nftables ruleset or persistent OpenWrt UCI firewall config."""
        max_chars = 600_000
        if source == "nft_full":
            cmd = "nft list ruleset 2>/dev/null || true"
            cmd_label = "nft list ruleset"
        elif source == "uci":
            cmd = "cat /etc/config/firewall 2>/dev/null || uci show firewall 2>/dev/null || true"
            cmd_label = "/etc/config/firewall"
        else:
            source = "nft_compact"
            cmd = "nft -t list ruleset 2>/dev/null || nft list ruleset 2>/dev/null || true"
            cmd_label = "nft -t list ruleset"

        try:
            raw = await self.run(cmd, timeout=20)
        except Exception as exc:
            return {
                "ok": False,
                "source": source,
                "command": cmd_label,
                "error": str(exc),
                "raw": "",
                "truncated": False,
                "total_chars": 0,
                "line_count": 0,
                "tables": [],
            }

        total_chars = len(raw)
        truncated = total_chars > max_chars
        display_raw = raw[:max_chars] if truncated else raw
        if truncated:
            last_nl = display_raw.rfind("\n")
            if last_nl > 0:
                display_raw = display_raw[:last_nl]

        tables = self.parse_nft_ruleset_tables(display_raw) if source in ("nft_compact", "nft_full") else []
        return {
            "ok": True,
            "source": source,
            "command": cmd_label,
            "raw": display_raw,
            "truncated": truncated,
            "total_chars": total_chars,
            "line_count": len(display_raw.splitlines()) if display_raw else 0,
            "tables": tables,
        }

    # ===== FRIENDLY FIREWALL RULES MANAGER (OPENWRT FW4 UCI) =====

    @staticmethod
    def _validate_port_spec(port_spec: str) -> str:
        clean = (port_spec or "").strip()
        if not clean:
            return ""
        tokens = re.split(r"[\s,]+", clean)
        validated: list[str] = []
        for tok in tokens:
            if not tok:
                continue
            if re.match(r"^\d{1,5}(-\d{1,5})?$", tok):
                parts = [int(p) for p in tok.split("-")]
                if all(1 <= p <= 65535 for p in parts) and (len(parts) == 1 or parts[0] <= parts[1]):
                    validated.append(tok)
                    continue
            raise ValueError(f"Invalid port or range: '{tok}' (use e.g. '22', '445, 3389', or '6881-6889')")
        return " ".join(validated)

    @staticmethod
    def _validate_ip_or_cidr(val: str) -> str:
        clean = (val or "").strip()
        if not clean:
            return ""
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$", clean):
            raise ValueError(f"Invalid IPv4/CIDR: '{val}'")
        return clean

    @classmethod
    def build_custom_firewall_rule_commands(
        cls,
        *,
        section_id: str,
        name: str,
        src: str,
        dest: str,
        target: str,
        proto: str = "tcp udp",
        src_ip: str = "",
        src_mac: str = "",
        src_macs: list[str] | None = None,
        dest_ip: str = "",
        dest_port: str = "",
        log: bool = True,
        enabled: bool = True,
    ) -> list[str]:
        if not re.match(r"^fs_rule_[a-z0-9]{4,16}$", section_id):
            raise ValueError(f"Invalid section id: {section_id}")

        clean_name = re.sub(r"[^A-Za-z0-9 _().:/-]", "", (name or "").strip())[:64]
        if not clean_name:
            raise ValueError("Rule name is required")

        valid_zones = {"lan", "wan", "guest", "iot", "tailscale", "*"}
        clean_src = src.strip().lower()
        if clean_src not in valid_zones:
            raise ValueError(f"Invalid source zone: {src}")

        clean_dest = dest.strip().lower()
        if clean_dest not in (valid_zones | {"router", ""}):
            raise ValueError(f"Invalid destination zone: {dest}")

        clean_target = target.strip().upper()
        if clean_target not in ("REJECT", "DROP", "ACCEPT"):
            raise ValueError(f"Invalid target action: {target}")

        clean_proto = proto.strip().lower()
        if clean_proto not in ("tcp udp", "tcp", "udp", "icmp", "all"):
            raise ValueError(f"Invalid protocol: {proto}")

        clean_src_ip = cls._validate_ip_or_cidr(src_ip)
        clean_dest_ip = cls._validate_ip_or_cidr(dest_ip)
        clean_ports = cls._validate_port_spec(dest_port) if clean_proto in ("tcp udp", "tcp", "udp") else ""

        raw_macs: list[str] = []
        if src_mac:
            raw_macs.extend(re.split(r"[\s,]+", src_mac.strip()))
        if src_macs:
            for m in src_macs:
                if m:
                    raw_macs.extend(re.split(r"[\s,]+", m.strip()))
        clean_macs: list[str] = []
        for m in raw_macs:
            cm = m.strip().lower()
            if not cm:
                continue
            if not MAC_RE.match(cm):
                raise ValueError(f"Invalid source MAC: {m}")
            if cm not in clean_macs:
                clean_macs.append(cm)

        cmds = [
            f"uci -q delete firewall.{section_id} || true",
            f"uci set firewall.{section_id}='rule'",
            f"uci set firewall.{section_id}.name='FS: {clean_name}'",
            f"uci set firewall.{section_id}.family='ipv4'",
            f"uci set firewall.{section_id}.src='{clean_src}'",
            f"uci set firewall.{section_id}.proto='{clean_proto}'",
            f"uci set firewall.{section_id}.target='{clean_target}'",
            f"uci set firewall.{section_id}.enabled='{'1' if enabled else '0'}'",
        ]
        if clean_dest and clean_dest != "router":
            cmds.append(f"uci set firewall.{section_id}.dest='{clean_dest}'")
        if clean_src_ip:
            cmds.append(f"uci set firewall.{section_id}.src_ip='{clean_src_ip}'")
        if len(clean_macs) == 1:
            cmds.append(f"uci set firewall.{section_id}.src_mac='{clean_macs[0]}'")
        elif len(clean_macs) > 1:
            for cm in clean_macs:
                cmds.append(f"uci add_list firewall.{section_id}.src_mac='{cm}'")
        if clean_dest_ip:
            cmds.append(f"uci set firewall.{section_id}.dest_ip='{clean_dest_ip}'")
        if clean_ports:
            cmds.append(f"uci set firewall.{section_id}.dest_port='{clean_ports}'")
        if log:
            cmds.append(f"uci set firewall.{section_id}.log='1'")
            cmds.append(f"uci set firewall.{section_id}.log_limit='15/minute'")
        return cmds

    @staticmethod
    def _validate_time_hhmm(val: str) -> str:
        clean = (val or "").strip()
        m = TIME_HHMM_RE.match(clean)
        if not m:
            raise ValueError(f"Invalid time '{val}' (use 24-hour HH:MM, e.g. 22:00)")
        hh, mm, ss = m.group(1), m.group(2), m.group(3) or "00"
        return f"{hh}:{mm}:{ss}"

    @staticmethod
    def _validate_weekdays(days: list[str]) -> list[str]:
        day_map = {d.lower(): d for d in VALID_WEEKDAYS}
        selected: list[str] = []
        for raw in days or []:
            canon = day_map.get((raw or "").strip().lower()[:3])
            if canon and canon not in selected:
                selected.append(canon)
        if not selected:
            raise ValueError("Select at least one day of the week")
        return [d for d in VALID_WEEKDAYS if d in selected]

    @classmethod
    def build_scheduled_curfew_commands(
        cls,
        *,
        section_id: str,
        name: str,
        start_time: str,
        stop_time: str,
        weekdays: list[str],
        src: str = "lan",
        dest: str = "wan",
        src_mac: str = "",
        proto: str = "all",
        dest_port: str = "",
        log: bool = True,
        enabled: bool = True,
    ) -> list[str]:
        if not re.match(r"^fs_sched_[a-z0-9]{4,16}$", section_id):
            raise ValueError(f"Invalid schedule section id: {section_id}")

        clean_name = re.sub(r"[^A-Za-z0-9 _().:/-]", "", (name or "").strip())[:64]
        if not clean_name:
            raise ValueError("Schedule name is required")

        clean_start = cls._validate_time_hhmm(start_time)
        clean_stop = cls._validate_time_hhmm(stop_time)
        if clean_start == clean_stop:
            raise ValueError("Start time and end time cannot be identical")
        clean_days = cls._validate_weekdays(weekdays)

        valid_zones = {"lan", "guest", "iot"}
        clean_src = src.strip().lower()
        if clean_src not in valid_zones:
            raise ValueError(f"Invalid source zone: {src}")

        clean_dest = dest.strip().lower()
        if clean_dest not in {"wan", "lan", "guest", "iot"}:
            raise ValueError(f"Invalid destination zone: {dest}")

        clean_mac = (src_mac or "").strip().lower()
        if clean_mac and not MAC_RE.match(clean_mac):
            raise ValueError(f"Invalid source MAC: {src_mac}")

        clean_proto = proto.strip().lower()
        if clean_proto not in ("all", "tcp udp", "tcp", "udp"):
            raise ValueError(f"Invalid protocol: {proto}")
        clean_ports = cls._validate_port_spec(dest_port) if clean_proto in ("tcp udp", "tcp", "udp") else ""
        if clean_ports and clean_proto == "all":
            clean_proto = "tcp udp"

        cmds = [
            f"uci -q delete firewall.{section_id} || true",
            f"uci set firewall.{section_id}='rule'",
            f"uci set firewall.{section_id}.name='FS Curfew: {clean_name}'",
            f"uci set firewall.{section_id}.src='{clean_src}'",
            f"uci set firewall.{section_id}.dest='{clean_dest}'",
            f"uci set firewall.{section_id}.proto='{clean_proto}'",
            f"uci set firewall.{section_id}.target='REJECT'",
            f"uci set firewall.{section_id}.start_time='{clean_start}'",
            f"uci set firewall.{section_id}.stop_time='{clean_stop}'",
            f"uci set firewall.{section_id}.weekdays='{' '.join(clean_days)}'",
            f"uci set firewall.{section_id}.utc_time='0'",
            f"uci set firewall.{section_id}.enabled='{'1' if enabled else '0'}'",
        ]
        if clean_mac:
            cmds.append(f"uci set firewall.{section_id}.src_mac='{clean_mac}'")
        if clean_ports:
            cmds.append(f"uci set firewall.{section_id}.dest_port='{clean_ports}'")
        if log:
            cmds.append(f"uci set firewall.{section_id}.log='1'")
            cmds.append(f"uci set firewall.{section_id}.log_limit='10/minute'")
        return cmds

    @staticmethod
    def _parse_uci_value_tokens(rhs: str) -> list[str]:
        raw = rhs.strip()
        if not raw:
            return []
        try:
            return shlex.split(raw)
        except ValueError:
            return [raw.strip("'")]

    @staticmethod
    def _parse_uci_firewall_sections(raw: str) -> tuple[list[str], dict[str, dict[str, Any]]]:
        sections: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("firewall.") or "=" not in line:
                continue
            lhs, rhs = line.split("=", 1)
            tokens = RouterSSHClient._parse_uci_value_tokens(rhs)
            val = " ".join(tokens) if len(tokens) > 1 else (tokens[0] if tokens else "")
            parts = lhs.split(".")
            if len(parts) == 2:
                sec = parts[1]
                if sec not in sections:
                    sections[sec] = {"_id": sec, "_type": val}
                    order.append(sec)
            elif len(parts) == 3:
                sec, opt = parts[1], parts[2]
                if sec not in sections:
                    sections[sec] = {"_id": sec, "_type": ""}
                    order.append(sec)
                sections[sec][opt] = val
                sections[sec][f"_list_{opt}"] = tokens
        return order, sections

    @staticmethod
    def build_reorder_custom_rules_commands(
        all_section_order: list[str],
        desired_rule_ids: list[str],
    ) -> list[str]:
        """Build safe `uci reorder` commands to place managed `fs_rule_*` sections in desired order."""
        cleaned: list[str] = []
        for rid in desired_rule_ids or []:
            r = (rid or "").strip()
            if not re.match(r"^fs_rule_[a-z0-9]{4,16}$", r):
                raise ValueError(f"Invalid managed firewall rule id: {rid}")
            if r in cleaned:
                raise ValueError(f"Duplicate firewall rule id: {r}")
            cleaned.append(r)

        existing_managed = [sec for sec in all_section_order if sec.startswith("fs_rule_")]
        if not existing_managed:
            return []
        if set(cleaned) != set(existing_managed):
            raise ValueError("Rule list does not match current managed rules on the Flint 3; refresh and try again.")
        if cleaned == existing_managed:
            return []

        start_pos = min(i for i, sec in enumerate(all_section_order) if sec in set(cleaned))
        cur = list(all_section_order)
        cmds: list[str] = []
        for offset, sec in enumerate(cleaned):
            target_pos = start_pos + offset
            if cur[target_pos] != sec:
                cur.remove(sec)
                cur.insert(target_pos, sec)
                cmds.append(f"uci reorder firewall.{sec}={target_pos}")
        return cmds

    FW4_COUNTER_RE = re.compile(
        r'\bcounter\s+packets\s+(?P<packets>\d+)\s+bytes\s+(?P<bytes>\d+)\b.*?\bcomment\s+"(?P<comment>(?:\\.|[^"\\])*)"'
    )

    @classmethod
    def parse_fw4_rule_counters(cls, nft_raw: str) -> dict[str, dict[str, int]]:
        """Parse `nft list table inet fw4` packet/byte hit counters keyed by OpenWrt rule name."""
        totals: dict[str, dict[str, int]] = {}
        for line in (nft_raw or "").splitlines():
            m = cls.FW4_COUNTER_RE.search(line)
            if not m:
                continue
            comment = m.group("comment").replace('\\"', '"').strip()
            if comment.startswith("!fw4:"):
                comment = comment[5:].strip()
            if not comment:
                continue
            entry = totals.setdefault(comment, {"packets": 0, "bytes": 0})
            entry["packets"] += int(m.group("packets"))
            entry["bytes"] += int(m.group("bytes"))
        return totals

    async def get_firewall_overview(self) -> dict[str, Any]:
        """Read OpenWrt fw4 zones, custom rules (fs_rule_*), curfews (fs_sched_*), system rules, and live hit counters."""
        try:
            raw = await self.run(
                "uci show firewall 2>/dev/null || true; echo '===FS_NFT_FW4==='; nft list table inet fw4 2>/dev/null || true",
                timeout=12,
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc), "zones": [], "custom_rules": [], "scheduled_rules": [], "system_rules": []}

        if "===FS_NFT_FW4===" in raw:
            uci_raw, nft_raw = raw.split("===FS_NFT_FW4===", 1)
        else:
            uci_raw, nft_raw = raw, ""

        order, sections = self._parse_uci_firewall_sections(uci_raw)
        counters = self.parse_fw4_rule_counters(nft_raw)

        zones: list[dict[str, Any]] = []
        custom_rules: list[dict[str, Any]] = []
        scheduled_rules: list[dict[str, Any]] = []
        system_rules: list[dict[str, Any]] = []

        for sec in order:
            s = sections[sec]
            stype = s.get("_type", "")
            if stype == "zone":
                zones.append(
                    {
                        "id": sec,
                        "name": s.get("name", sec),
                        "network": s.get("network", ""),
                        "input": s.get("input", "REJECT"),
                        "output": s.get("output", "ACCEPT"),
                        "forward": s.get("forward", "REJECT"),
                        "log": s.get("log", "0") == "1",
                    }
                )
            elif stype in ("rule", "redirect"):
                raw_mac_tokens = s.get("_list_src_mac") or ([] if not s.get("src_mac") else s["src_mac"].split())
                src_macs = [m.lower() for m in raw_mac_tokens if MAC_RE.match(m.strip())]
                rule_name = s.get("name", sec)
                hit = counters.get(rule_name) or {"packets": 0, "bytes": 0}
                rule_obj = {
                    "id": sec,
                    "type": stype,
                    "name": rule_name,
                    "src": s.get("src", "*"),
                    "dest": s.get("dest", "router" if stype == "rule" else ""),
                    "src_ip": s.get("src_ip", ""),
                    "src_mac": " ".join(src_macs) if src_macs else s.get("src_mac", ""),
                    "src_macs": src_macs,
                    "dest_ip": s.get("dest_ip", ""),
                    "dest_port": s.get("dest_port", s.get("src_dport", "")),
                    "proto": s.get("proto", "all"),
                    "target": s.get("target", ""),
                    "start_time": s.get("start_time", ""),
                    "stop_time": s.get("stop_time", ""),
                    "weekdays": s.get("weekdays", ""),
                    "log": s.get("log", "0") == "1",
                    "enabled": s.get("enabled", "1") != "0",
                    "hit_packets": hit["packets"],
                    "hit_bytes": hit["bytes"],
                }
                if sec.startswith("fs_sched_"):
                    scheduled_rules.append(rule_obj)
                elif sec.startswith("fs_rule_"):
                    custom_rules.append(rule_obj)
                else:
                    system_rules.append(rule_obj)

        return {
            "ok": True,
            "zones": zones,
            "custom_rules": custom_rules,
            "scheduled_rules": scheduled_rules,
            "system_rules": system_rules,
        }

    async def create_scheduled_curfew(self, **kwargs: Any) -> dict[str, Any]:
        cmds = self.build_scheduled_curfew_commands(**kwargs)
        script = (
            "set -e; "
            + "; ".join(cmds)
            + "; if fw4 check >/dev/null 2>&1; then "
            + "uci commit firewall; /etc/init.d/firewall reload; "
            + "else uci revert firewall; echo 'fw4 validation failed, reverted schedule' >&2; exit 1; fi"
        )
        await self.run(script, timeout=20)
        return await self.get_firewall_overview()

    async def create_custom_firewall_rule(self, **kwargs: Any) -> dict[str, Any]:
        cmds = self.build_custom_firewall_rule_commands(**kwargs)
        script = (
            "set -e; "
            + "; ".join(cmds)
            + "; if fw4 check >/dev/null 2>&1; then "
            + "uci commit firewall; /etc/init.d/firewall reload; "
            + "else uci revert firewall; echo 'fw4 validation failed, reverted rule' >&2; exit 1; fi"
        )
        await self.run(script, timeout=20)
        return await self.get_firewall_overview()

    async def update_custom_firewall_rule(
        self,
        *,
        section_id: str,
        enabled: bool | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Amend an existing managed `fs_rule_*` in place while preserving its exact UCI priority order."""
        if not re.match(r"^fs_rule_[a-z0-9]{4,16}$", section_id):
            raise ValueError("Only Flint-Sentinel managed custom rules (fs_rule_*) can be edited here")
        raw = await self.run("uci show firewall 2>/dev/null || true", timeout=12)
        order, sections = self._parse_uci_firewall_sections(raw)
        if section_id not in order:
            raise ValueError(f"Firewall rule '{section_id}' not found on Flint 3")
        orig_pos = order.index(section_id)
        keep_enabled = (sections[section_id].get("enabled", "1") != "0") if enabled is None else bool(enabled)
        cmds = self.build_custom_firewall_rule_commands(
            section_id=section_id,
            enabled=keep_enabled,
            **kwargs,
        )
        cmds.append(f"uci reorder firewall.{section_id}={orig_pos}")
        script = (
            "set -e; "
            + "; ".join(cmds)
            + "; if fw4 check >/dev/null 2>&1; then "
            + "uci commit firewall; /etc/init.d/firewall reload; "
            + "else uci revert firewall; echo 'fw4 validation failed, reverted rule' >&2; exit 1; fi"
        )
        await self.run(script, timeout=20)
        return await self.get_firewall_overview()

    async def toggle_custom_firewall_rule(self, section_id: str, enabled: bool) -> dict[str, Any]:
        if not re.match(r"^fs_(?:rule|sched)_[a-z0-9]{4,16}$", section_id):
            raise ValueError("Only Flint-Sentinel managed rules (fs_rule_* / fs_sched_*) can be toggled here")
        val = "1" if enabled else "0"
        script = (
            f"set -e; uci set firewall.{section_id}.enabled='{val}'; "
            "if fw4 check >/dev/null 2>&1; then uci commit firewall; /etc/init.d/firewall reload; "
            "else uci revert firewall; echo 'fw4 check failed' >&2; exit 1; fi"
        )
        await self.run(script, timeout=20)
        return await self.get_firewall_overview()

    async def delete_custom_firewall_rule(self, section_id: str) -> dict[str, Any]:
        if not re.match(r"^fs_(?:rule|sched)_[a-z0-9]{4,16}$", section_id):
            raise ValueError("Only Flint-Sentinel managed rules (fs_rule_* / fs_sched_*) can be deleted here")
        script = (
            f"set -e; uci -q delete firewall.{section_id} || true; "
            "if fw4 check >/dev/null 2>&1; then uci commit firewall; /etc/init.d/firewall reload; "
            "else uci revert firewall; echo 'fw4 check failed' >&2; exit 1; fi"
        )
        await self.run(script, timeout=20)
        return await self.get_firewall_overview()

    async def reorder_custom_firewall_rules(self, rule_ids: list[str]) -> dict[str, Any]:
        """Reorder Flint-Sentinel managed `fs_rule_*` rules in OpenWrt UCI and reload fw4."""
        raw = await self.run("uci show firewall 2>/dev/null || true", timeout=12)
        order, _ = self._parse_uci_firewall_sections(raw)
        cmds = self.build_reorder_custom_rules_commands(order, rule_ids)
        if cmds:
            script = (
                "set -e; "
                + "; ".join(cmds)
                + "; if fw4 check >/dev/null 2>&1; then "
                + "uci commit firewall; /etc/init.d/firewall reload; "
                + "else uci revert firewall; echo 'fw4 check failed, reverted rule order' >&2; exit 1; fi"
            )
            await self.run(script, timeout=20)
        return await self.get_firewall_overview()

    async def quarantine_mac(self, mac: str) -> None:
        mac = mac.lower().strip()
        if not MAC_RE.match(mac):
            raise ValueError(f"Invalid MAC address: {mac}")
        await self.ensure_ips_table()
        await self.run(f"nft add element inet flint_sentinel quarantined_macs '{{ {mac} }}'")

    async def unquarantine_mac(self, mac: str) -> None:
        mac = mac.lower().strip()
        if not MAC_RE.match(mac):
            raise ValueError(f"Invalid MAC address: {mac}")
        await self.run(
            f"nft delete element inet flint_sentinel quarantined_macs '{{ {mac} }}' 2>/dev/null || true"
        )

    async def block_ip(self, ip: str) -> None:
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$", ip.strip()):
            raise ValueError(f"Invalid IPv4 address: {ip}")
        await self.ensure_ips_table()
        await self.run(f"nft add element inet flint_sentinel blocked_ips '{{ {ip.strip()} }}'")

    async def unblock_ip(self, ip: str) -> None:
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$", ip.strip()):
            raise ValueError(f"Invalid IPv4 address: {ip}")
        await self.run(
            f"nft delete element inet flint_sentinel blocked_ips '{{ {ip.strip()} }}' 2>/dev/null || true"
        )

    async def get_blocked_ips(self) -> list[str]:
        try:
            raw = await self.run("nft list set inet flint_sentinel blocked_ips 2>/dev/null || true", timeout=10)
        except Exception:
            return []
        return sorted(set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b", raw)))

    # ===== ANTI-BYPASS DNS RULES (NATIVE OPENWRT FW4 UCI) =====

    @staticmethod
    def build_anti_bypass_commands(
        *,
        router_ip: str,
        target_dns_port: int = 3053,
        force_dns: bool | None = None,
        block_dot: bool | None = None,
        block_doh_ips: bool | None = None,
        block_dns_v6: bool | None = None,
    ) -> list[str]:
        cmds: list[str] = []

        if force_dns is True:
            cmds.extend(
                [
                    "uci -q delete firewall.fs_force_dns || true",
                    "uci set firewall.fs_force_dns='redirect'",
                    "uci set firewall.fs_force_dns.name='Flint-Sentinel-Force-DNS'",
                    "uci set firewall.fs_force_dns.family='ipv4'",
                    "uci set firewall.fs_force_dns.proto='tcp udp'",
                    "uci set firewall.fs_force_dns.src='lan'",
                    f"uci set firewall.fs_force_dns.src_dip='!{router_ip}'",
                    "uci set firewall.fs_force_dns.src_dport='53'",
                    f"uci set firewall.fs_force_dns.dest_port='{target_dns_port}'",
                    "uci set firewall.fs_force_dns.target='DNAT'",
                    "uci set firewall.fs_force_dns.enabled='1'",
                ]
            )
        elif force_dns is False:
            cmds.append("uci -q delete firewall.fs_force_dns || true")

        if block_dot is True:
            cmds.extend(
                [
                    "uci -q delete firewall.fs_block_dot || true",
                    "uci set firewall.fs_block_dot='rule'",
                    "uci set firewall.fs_block_dot.name='Flint-Sentinel-Block-DoT'",
                    "uci set firewall.fs_block_dot.src='lan'",
                    "uci set firewall.fs_block_dot.dest='wan'",
                    "uci set firewall.fs_block_dot.proto='tcp udp'",
                    "uci set firewall.fs_block_dot.dest_port='853'",
                    "uci set firewall.fs_block_dot.target='REJECT'",
                    "uci set firewall.fs_block_dot.log='1'",
                    "uci set firewall.fs_block_dot.log_limit='15/minute'",
                    "uci set firewall.fs_block_dot.enabled='1'",
                ]
            )
        elif block_dot is False:
            cmds.append("uci -q delete firewall.fs_block_dot || true")

        if block_doh_ips is True:
            cmds.extend(
                [
                    "uci -q delete firewall.fs_block_doh_ips || true",
                    "uci set firewall.fs_block_doh_ips='rule'",
                    "uci set firewall.fs_block_doh_ips.name='Flint-Sentinel-Block-DoH-IPs'",
                    "uci set firewall.fs_block_doh_ips.family='ipv4'",
                    "uci set firewall.fs_block_doh_ips.src='lan'",
                    "uci set firewall.fs_block_doh_ips.dest='wan'",
                    "uci set firewall.fs_block_doh_ips.proto='tcp udp'",
                    "uci set firewall.fs_block_doh_ips.dest_port='443'",
                    "uci set firewall.fs_block_doh_ips.target='REJECT'",
                    "uci set firewall.fs_block_doh_ips.log='1'",
                    "uci set firewall.fs_block_doh_ips.log_limit='15/minute'",
                    "uci set firewall.fs_block_doh_ips.enabled='1'",
                ]
            )
            for ip in PUBLIC_DOH_IPS:
                cmds.append(f"uci add_list firewall.fs_block_doh_ips.dest_ip='{ip}'")
        elif block_doh_ips is False:
            cmds.append("uci -q delete firewall.fs_block_doh_ips || true")

        if block_dns_v6 is True:
            cmds.extend(
                [
                    "uci -q delete firewall.fs_block_dns_v6 || true",
                    "uci set firewall.fs_block_dns_v6='rule'",
                    "uci set firewall.fs_block_dns_v6.name='Flint-Sentinel-Block-DNSv6'",
                    "uci set firewall.fs_block_dns_v6.family='ipv6'",
                    "uci set firewall.fs_block_dns_v6.src='lan'",
                    "uci set firewall.fs_block_dns_v6.dest='wan'",
                    "uci set firewall.fs_block_dns_v6.proto='tcp udp'",
                    "uci set firewall.fs_block_dns_v6.dest_port='53 853'",
                    "uci set firewall.fs_block_dns_v6.target='REJECT'",
                    "uci set firewall.fs_block_dns_v6.log='1'",
                    "uci set firewall.fs_block_dns_v6.log_limit='15/minute'",
                    "uci set firewall.fs_block_dns_v6.enabled='1'",
                ]
            )
        elif block_dns_v6 is False:
            cmds.append("uci -q delete firewall.fs_block_dns_v6 || true")

        return cmds

    async def get_anti_bypass_status(self) -> dict[str, Any]:
        cmd = (
            "for s in fs_force_dns fs_block_dot fs_block_doh_ips fs_block_dns_v6; do "
            "  val=$(uci -q get firewall.${s} 2>/dev/null || echo ''); "
            "  en=$(uci -q get firewall.${s}.enabled 2>/dev/null || echo '1'); "
            "  echo \"${s}=${val}:${en}\"; "
            "done; "
            "netstat -tulpn 2>/dev/null | grep -q ':3053 ' && echo 'AGH_PORT=3053' || echo 'AGH_PORT=53'"
        )
        try:
            raw = await self.run(cmd, timeout=10)
        except Exception as exc:
            return {"ok": False, "error": str(exc), "rules": []}

        states: dict[str, bool] = {}
        target_port = 53
        for line in raw.splitlines():
            if line.startswith("AGH_PORT="):
                target_port = int(line.split("=", 1)[1].strip() or "53")
            elif "=" in line:
                sec, rest = line.split("=", 1)
                sec_type, _, enabled = rest.partition(":")
                states[sec.strip()] = bool(sec_type.strip()) and enabled.strip() != "0"

        rules = [
            {
                **meta,
                "active": states.get(meta["uci_section"], False),
            }
            for meta in ANTI_BYPASS_RULES_META
        ]
        return {
            "ok": True,
            "target_dns_port": target_port,
            "doh_ip_count": len(PUBLIC_DOH_IPS),
            "rules": rules,
        }

    async def update_anti_bypass_rules(
        self,
        *,
        force_dns: bool | None = None,
        block_dot: bool | None = None,
        block_doh_ips: bool | None = None,
        block_dns_v6: bool | None = None,
    ) -> dict[str, Any]:
        status = await self.get_anti_bypass_status()
        target_port = status.get("target_dns_port", 3053) if status.get("ok") else 3053
        cmds = self.build_anti_bypass_commands(
            router_ip=settings.router_host,
            target_dns_port=target_port,
            force_dns=force_dns,
            block_dot=block_dot,
            block_doh_ips=block_doh_ips,
            block_dns_v6=block_dns_v6,
        )
        if not cmds:
            return status

        # Validate fw4 config before committing/reloading; revert on error!
        script = (
            "set -e; "
            + "; ".join(cmds)
            + "; if fw4 check >/dev/null 2>&1; then "
            + "uci commit firewall; /etc/init.d/firewall reload; "
            + "else uci revert firewall; echo 'fw4 validation failed, reverted changes' >&2; exit 1; fi"
        )
        await self.run(script, timeout=20)
        return await self.get_anti_bypass_status()
