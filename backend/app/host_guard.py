from __future__ import annotations

import re
import socket
import subprocess
import time
import uuid
from pathlib import Path

from .config import settings

MAC_ADDR_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
IPV4_ADDR_RE = re.compile(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\b")
IGNORED_MACS = {"00:00:00:00:00:00", "02:00:00:00:00:00"}

_CACHE_TTL_SECONDS = 15.0
_cached_at: float = 0.0
_cached_macs: set[str] = set()
_cached_ips: set[str] = set()


def _detect_local_identities() -> tuple[set[str], set[str]]:
    macs: set[str] = set()
    ips: set[str] = set()

    # 1. Fallback node MAC from Python stdlib
    try:
        node = uuid.getnode()
        if (node >> 40) % 2 == 0 or node:
            mac = ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in range(40, -1, -8))
            if mac not in IGNORED_MACS:
                macs.add(mac)
    except Exception:
        pass

    # 2. Linux sysfs interfaces (/sys/class/net/*/address)
    sys_net = Path("/sys/class/net")
    if sys_net.exists():
        for addr_file in sys_net.glob("*/address"):
            try:
                val = addr_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
                if MAC_ADDR_RE.fullmatch(val) and val not in IGNORED_MACS:
                    macs.add(val)
            except Exception:
                continue

    # 3. macOS / BSD / Linux ifconfig & ip output (captures macOS Private Wi-Fi MACs too)
    for cmd in (["/sbin/ifconfig"], ["ifconfig"], ["ip", "addr"]):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=2, check=False)
            if res.returncode != 0 or not res.stdout:
                continue
            for line in res.stdout.splitlines():
                low = line.lower()
                if "ether " in low or "lladdr " in low or "link/ether " in low:
                    for m in MAC_ADDR_RE.findall(low):
                        if m not in IGNORED_MACS:
                            macs.add(m)
                if "inet " in low and "127.0.0.1" not in low:
                    for ip in IPV4_ADDR_RE.findall(line):
                        if not ip.startswith("127."):
                            ips.add(ip)
            break
        except Exception:
            continue

    # 4. Exact active source IP used to reach the router
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((settings.router_host, 53))
            local_ip = s.getsockname()[0]
            if local_ip and not local_ip.startswith("127."):
                ips.add(local_ip)
    except Exception:
        pass

    return macs, ips


def get_sentinel_host_identities(*, force_refresh: bool = False) -> tuple[set[str], set[str]]:
    """Return cached (macs, ips) belonging to the machine running Flint Sentinel."""
    global _cached_at, _cached_macs, _cached_ips
    now = time.monotonic()
    if force_refresh or not _cached_at or (now - _cached_at) >= _CACHE_TTL_SECONDS:
        _cached_macs, _cached_ips = _detect_local_identities()
        _cached_at = now
    return set(_cached_macs), set(_cached_ips)


def is_sentinel_host(*, mac: str = "", ip: str = "") -> bool:
    """Return True if the given MAC or IP belongs to the local Flint Sentinel host."""
    host_macs, host_ips = get_sentinel_host_identities()
    clean_mac = (mac or "").lower().strip()
    clean_ip = (ip or "").strip()
    if clean_mac and clean_mac in host_macs:
        return True
    if clean_ip and clean_ip in host_ips:
        return True
    return False
