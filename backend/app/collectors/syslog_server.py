from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from typing import Any

from ..db import utc_now_iso

# RFC3164 / OpenWrt logd format: <PRI>Dec 10 10:15:00 GL-BE9300 process[pid]: message
SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?"
    r"(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+)?"
    r"(?:(?P<host>\S+)\s+)?"
    r"(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s*"
    r"(?P<msg>.*)$"
)
KV_SRC_RE = re.compile(r"\bSRC=(\S+)")
KV_DST_RE = re.compile(r"\bDST=(\S+)")
KV_DPT_RE = re.compile(r"\bDPT=(\d+)")
KV_PROTO_RE = re.compile(r"\bPROTO=(\w+)")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

SEVERITY_MAP = {
    0: "critical",
    1: "critical",
    2: "critical",
    3: "high",
    4: "medium",
    5: "info",
    6: "info",
    7: "debug",
}

HEALTHCHECK_DNS_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "208.67.222.222",
    "208.67.220.220",
}


def is_noisy_syslog_event(ev: dict[str, Any]) -> bool:
    """Return True for repetitive non-actionable router WAN ICMP health-check drops."""
    if ev.get("event_type") != "firewall":
        return False
    if (ev.get("proto") or "").upper() != "ICMP":
        return False
    if (ev.get("src_ip") or "").strip() not in HEALTHCHECK_DNS_IPS:
        return False
    msg = ev.get("message") or ""
    if "FLINT_SENTINEL_" in msg:
        return False
    return "drop wan in" in msg.lower()


def parse_syslog_packet(raw: str, sender_ip: str = "") -> dict[str, Any]:
    raw = raw.strip()
    m = SYSLOG_RE.match(raw)
    if m:
        pri = int(m.group("pri")) if m.group("pri") else 14
        sev = SEVERITY_MAP.get(pri % 8, "info")
        proc = m.group("proc") or "router"
        msg = m.group("msg") or raw
    else:
        sev = "info"
        proc = "router"
        msg = raw

    src_ip = ""
    dst_ip = ""
    dst_port: int | None = None
    proto = ""
    event_type = "general"

    lower_proc = proc.lower()
    lower_msg = msg.lower()

    if "src=" in lower_msg and "dst=" in lower_msg:
        event_type = "firewall"
        if m_src := KV_SRC_RE.search(msg):
            src_ip = m_src.group(1)
        if m_dst := KV_DST_RE.search(msg):
            dst_ip = m_dst.group(1)
        if m_dpt := KV_DPT_RE.search(msg):
            dst_port = int(m_dpt.group(1))
        if m_proto := KV_PROTO_RE.search(msg):
            proto = m_proto.group(1)
    elif "dropbear" in lower_proc or "sshd" in lower_proc:
        event_type = "ssh"
        if ips := IP_RE.findall(msg):
            src_ip = ips[0]
    elif "dnsmasq-dhcp" in lower_proc or "dhcp" in lower_proc:
        event_type = "dhcp"
        if ips := IP_RE.findall(msg):
            src_ip = ips[0]
    elif "hostapd" in lower_proc:
        event_type = "wifi"
    elif "nginx" in lower_proc or "uhttpd" in lower_proc or "luci" in lower_msg:
        event_type = "admin_web"
        if ips := IP_RE.findall(msg):
            src_ip = ips[0]

    return {
        "ts": utc_now_iso(),
        "severity": sev,
        "process": proc,
        "event_type": event_type,
        "src_ip": src_ip or sender_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "message": msg,
    }


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_event: Callable[[dict[str, Any]], Awaitable[None]]) -> None:
        self._on_event = on_event

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            if not line.strip():
                continue
            event = parse_syslog_packet(line, sender_ip=addr[0])
            asyncio.create_task(self._on_event(event))


class SyslogServer:
    def __init__(
        self,
        host: str,
        port: int,
        on_event: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        self.host = host
        self.port = port
        self._on_event = on_event
        self._transport: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: SyslogUDPProtocol(self._on_event),
            local_addr=(self.host, self.port),
        )

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
