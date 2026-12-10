from __future__ import annotations

import re
from functools import lru_cache

from mac_vendor_lookup import BaseMacLookup

_prefixes: dict[str, str] | None = None

SHORT_VENDOR_RULES: list[tuple[str, str]] = [
    ("apple", "Apple"),
    ("intel", "Intel"),
    ("samsung", "Samsung"),
    ("espressif", "Espressif (IoT)"),
    ("tuya", "Tuya (IoT)"),
    ("amazon", "Amazon"),
    ("google", "Google"),
    ("sonos", "Sonos"),
    ("raspberry pi", "Raspberry Pi"),
    ("dell", "Dell"),
    ("lenovo", "Lenovo"),
    ("hewlett packard", "HP"),
    ("hp inc", "HP"),
    ("cisco", "Cisco"),
    ("gl technologies", "GL.iNet"),
    ("tp-link", "TP-Link"),
    ("netgear", "Netgear"),
    ("ubiquiti", "Ubiquiti"),
    ("synology", "Synology"),
    ("sony", "Sony"),
    ("nintendo", "Nintendo"),
    ("microsoft", "Microsoft"),
    ("lg electronics", "LG"),
    ("philips", "Philips"),
    ("signify", "Philips Hue"),
    ("ring ", "Ring"),
    ("nest labs", "Google Nest"),
    ("hikvision", "Hikvision"),
    ("xiaomi", "Xiaomi"),
    ("huawei", "Huawei"),
    ("hon hai", "Foxconn"),
    ("murata", "Murata (Wi-Fi)"),
    ("azurewave", "AzureWave"),
    ("realtek", "Realtek"),
    ("broadcom", "Broadcom"),
    ("qualcomm", "Qualcomm"),
    ("asustek", "ASUS"),
    ("micro-star", "MSI"),
    ("gigabyte", "Gigabyte"),
]


def is_randomized_mac(mac: str) -> bool:
    """Return True if the IEEE locally-administered unicast bit (0x02) is set."""
    clean = (mac or "").strip().lower()
    if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", clean):
        return False
    first_byte = int(clean[:2], 16)
    return bool(first_byte & 0x02) and not bool(first_byte & 0x01)


def _shorten_vendor(raw: str) -> str:
    low = raw.lower()
    for needle, short in SHORT_VENDOR_RULES:
        if needle in low:
            return short
    cleaned = re.sub(
        r",?\s*\b(inc\.?|corp\.?|corporation|ltd\.?|llc|co\.?,?\s*ltd\.?|gmbh|limited|technologies|electronics)\b\.?",
        "",
        raw,
        flags=re.IGNORECASE,
    ).strip(" ,.-")
    return cleaned[:28] if cleaned else raw[:28]


def _load_prefixes() -> dict[str, str]:
    global _prefixes
    if _prefixes is not None:
        return _prefixes
    loaded: dict[str, str] = {}
    try:
        path = BaseMacLookup().find_vendors_list()
        if path:
            with open(path, "rb") as fh:
                for line in fh.read().splitlines():
                    if b":" not in line:
                        continue
                    prefix, vendor = line.split(b":", 1)
                    loaded[prefix.decode("ascii", errors="ignore").upper()] = vendor.decode("utf-8", errors="ignore").strip()
    except Exception:
        pass
    _prefixes = loaded
    return _prefixes


@lru_cache(maxsize=2048)
def lookup_mac_vendor(mac: str) -> tuple[str, bool]:
    """Return (vendor_label, is_randomized) using a direct synchronous OUI dict lookup."""
    clean = (mac or "").strip().lower()
    if is_randomized_mac(clean):
        return ("Randomized / Private MAC", True)
    prefix = clean.replace(":", "").replace("-", "").replace(".", "").upper()[:6]
    if len(prefix) != 6:
        return ("", False)
    raw = _load_prefixes().get(prefix, "")
    if not raw:
        return ("", False)
    return (_shorten_vendor(raw), False)
