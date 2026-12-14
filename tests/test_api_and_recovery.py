from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from backend.app.auth import SessionAuthManager
from backend.app.collectors.router_ssh import RouterSSHClient, RouterSnapshot
from backend.app.config import settings
from backend.app.db import Database
from backend.app.detection.engine import DetectionEngine
from backend.app.geoip import GeoIPService
from backend.app.host_guard import get_sentinel_host_identities
from backend.app.main import app, poll_router_once, state
from backend.app.notifier import AlertNotifier


class FakeRouterSSH(RouterSSHClient):
    def __init__(self) -> None:
        super().__init__()
        self.table_present = False
        self.policy_present = False
        self.last_batch = ""
        self.last_admin_blocked: list[str] = []
        self.last_flush_targets: list[dict] = []
        self.restored_sets: dict | None = None
        self.restored_threat_cidrs: list[str] | None = None
        self.blocked_ips_live: set[str] = set()
        self.live_conns: list[dict] = []
        self.devices: list[dict] = []
        self.custom_rules_live: list[dict] = []

    async def get_full_firewall_ruleset(self, *, source: str = "nft_compact") -> dict:
        return {
            "ok": True,
            "source": source,
            "command": "nft -t list ruleset" if source != "uci" else "/etc/config/firewall",
            "raw": "table inet fw4 {\n\tchain input {\n\t\taccept\n\t}\n}",
            "truncated": False,
            "total_chars": 48,
            "line_count": 5,
            "tables": [] if source == "uci" else [{"id": "inet fw4", "family": "inet", "name": "fw4", "chains": 1, "sets": 0, "rules": 1, "line_count": 5, "text": "table inet fw4 {\n}"}],
        }

    async def collect_snapshot(self) -> RouterSnapshot:
        return RouterSnapshot(
            ok=True,
            devices=self.devices,
            connections=self.live_conns,
            quarantined_macs=[] if not self.table_present else ["aa:bb:cc:dd:ee:02"],
            ips_table_present=self.table_present,
            policy_chains_present=self.policy_present,
        )

    async def fetch_live_conntrack(self, src_ip: str = "") -> list[dict]:
        return [c for c in self.live_conns if not src_ip or c.get("src_ip") == src_ip]

    async def sync_firewall_policies(self, **kwargs) -> dict:
        self.last_batch = self.build_policy_nft_batch(**kwargs)
        self.last_admin_blocked = list(kwargs.get("admin_blocked_macs") or [])
        self.table_present = True
        self.policy_present = True
        return {
            "ok": True,
            "default_vpn_mode": kwargs["default_vpn_mode"],
            "admin_blocked_count": len(self.last_admin_blocked),
        }

    async def terminate_vpn_connections(self, targets: list[dict]) -> int:
        self.last_flush_targets = targets
        return len(targets)

    async def restore_ips_sets(self, *, quarantined_macs: list[str], blocked_ips: list[str]) -> dict[str, int]:
        self.restored_sets = {"quarantined_macs": list(quarantined_macs), "blocked_ips": list(blocked_ips)}
        self.table_present = True
        return {"quarantined_macs": len(quarantined_macs), "blocked_ips": len(blocked_ips)}

    async def sync_threat_ips(self, cidrs: list[str]) -> int:
        self.restored_threat_cidrs = list(cidrs)
        self.table_present = True
        return len(cidrs)

    async def block_ip(self, ip: str) -> None:
        self.blocked_ips_live.add(ip.strip())

    async def unblock_ip(self, ip: str) -> None:
        self.blocked_ips_live.discard(ip.strip())

    async def get_blocked_ips(self) -> list[str]:
        return sorted(self.blocked_ips_live)

    async def create_scheduled_curfew(self, **kwargs) -> dict:
        self.build_scheduled_curfew_commands(**kwargs)
        return {"ok": True, "zones": [], "custom_rules": [], "scheduled_rules": [{"id": kwargs["section_id"], "name": f"FS Curfew: {kwargs['name']}"}], "system_rules": []}

    async def create_custom_firewall_rule(self, **kwargs) -> dict:
        self.build_custom_firewall_rule_commands(**kwargs)
        macs = list(kwargs.get("src_macs") or [])
        self.custom_rules_live.append(
            {
                "id": kwargs["section_id"],
                "name": f"FS: {kwargs['name']}",
                "src": kwargs["src"],
                "dest": kwargs["dest"],
                "target": kwargs["target"],
                "proto": kwargs.get("proto", "tcp udp"),
                "src_mac": " ".join(macs),
                "src_macs": macs,
                "dest_port": kwargs.get("dest_port", ""),
                "enabled": True,
            }
        )
        return {"ok": True, "zones": [], "custom_rules": list(self.custom_rules_live), "scheduled_rules": [], "system_rules": []}

    async def reorder_custom_firewall_rules(self, rule_ids: list[str]) -> dict:
        order = ["@defaults[0]"] + [r["id"] for r in self.custom_rules_live]
        self.build_reorder_custom_rules_commands(order, rule_ids)
        by_id = {r["id"]: r for r in self.custom_rules_live}
        self.custom_rules_live = [by_id[rid] for rid in rule_ids]
        return {"ok": True, "zones": [], "custom_rules": list(self.custom_rules_live), "scheduled_rules": [], "system_rules": []}

    async def update_custom_firewall_rule(self, *, section_id: str, enabled: bool | None = None, **kwargs) -> dict:
        idx = next((i for i, r in enumerate(self.custom_rules_live) if r["id"] == section_id), -1)
        if idx < 0:
            raise ValueError(f"Firewall rule '{section_id}' not found")
        keep_enabled = self.custom_rules_live[idx]["enabled"] if enabled is None else bool(enabled)
        self.build_custom_firewall_rule_commands(section_id=section_id, enabled=keep_enabled, **kwargs)
        macs = list(kwargs.get("src_macs") or [])
        self.custom_rules_live[idx] = {
            "id": section_id,
            "name": f"FS: {kwargs['name']}",
            "src": kwargs["src"],
            "dest": kwargs["dest"],
            "target": kwargs["target"],
            "proto": kwargs.get("proto", "tcp udp"),
            "src_mac": " ".join(macs),
            "src_macs": macs,
            "dest_port": kwargs.get("dest_port", ""),
            "enabled": keep_enabled,
        }
        return {"ok": True, "zones": [], "custom_rules": list(self.custom_rules_live), "scheduled_rules": [], "system_rules": []}


class FakeThreatIntel:
    def match_ip(self, ip: str) -> list[str]:
        return ["FireHOL Level 1"] if ip == "198.235.24.8" else []

    def match_domain(self, domain: str) -> list[str]:
        return []

    async def get_router_enforcement_cidrs(self) -> list[str]:
        return ["185.220.101.1", "45.155.205.0/24"]


class TestAPIAndRecovery(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._td.name)
        self.db = Database(self.tmp_dir / "test.db")
        await self.db.connect()
        self.fake_ssh = FakeRouterSSH()
        self.geo = GeoIPService(self.db, data_dir=self.tmp_dir)
        self.ti = FakeThreatIntel()
        self.notifier = AlertNotifier(self.db)
        self.auth = SessionAuthManager(self.db)

        self._orig = (state.db, state.ssh, state.geoip, state.threat_intel, state.notifier, state.auth, state.engine, state.live_connections)
        self._orig_auth_pw = settings.auth_password
        settings.auth_password = ""
        state.db = self.db
        state.ssh = self.fake_ssh
        state.geoip = self.geo
        state.threat_intel = self.ti
        state.notifier = self.notifier
        state.auth = self.auth
        state.engine = DetectionEngine(self.db, threat_intel=None)
        state.live_connections = []

    async def asyncTearDown(self) -> None:
        settings.auth_password = self._orig_auth_pw
        state.db, state.ssh, state.geoip, state.threat_intel, state.notifier, state.auth, state.engine, state.live_connections = self._orig
        await self.db.close()
        self._td.cleanup()

    async def test_firewall_ruleset_endpoint(self) -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r1 = await client.get("/api/firewall/ruleset?source=nft_compact")
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.json()["source"], "nft_compact")

            r2 = await client.get("/api/firewall/ruleset?source=uci")
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(r2.json()["source"], "uci")

            r3 = await client.get("/api/firewall/ruleset?source=invalid")
            self.assertEqual(r3.status_code, 400)

    async def test_attack_map_and_home_override(self) -> None:
        await self.db.insert_syslog_event(
            {
                "event_type": "firewall",
                "src_ip": "198.235.24.8",
                "dst_ip": "80.193.159.63",
                "dst_port": 5903,
                "proto": "TCP",
                "message": "FLINT_SENTINEL_THREAT_IN: SRC=198.235.24.8 DST=80.193.159.63 DPT=5903",
            }
        )
        await self.db.upsert_geo_cache_bulk(
            [
                {
                    "ip": "198.235.24.8",
                    "lat": 37.75,
                    "lon": -97.82,
                    "country": "United States",
                    "country_code": "US",
                    "city": "Wichita",
                    "isp": "Scanner",
                    "status": "ok",
                }
            ]
        )
        await self.geo.set_home_location(lat=56.07, lon=-3.77, label="Falkirk, GB")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.get("/api/threat-intel/attack-map?scope=ips&window=24h")
            self.assertEqual(r.status_code, 200)
            body = r.json()
            self.assertEqual(body["home"]["label"], "Falkirk, GB")
            self.assertEqual(len(body["attacks"]), 1)
            self.assertEqual(body["attacks"][0]["feeds"], ["FireHOL Level 1"])

    async def test_vpn_force_drop_and_host_self_protection(self) -> None:
        host_macs, host_ips = get_sentinel_host_identities(force_refresh=True)
        host_ip = next(iter(host_ips), "192.168.8.166")
        host_mac = next(iter(host_macs), "7a:6c:50:9c:95:05")

        await self.db.upsert_device(host_mac, host_ip, hostname="SentinelHost")
        await self.db.upsert_device("56:d0:61:a4:6f:91", "192.168.8.155", hostname="Phone")

        self.fake_ssh.live_conns = [
            {"proto": "udp", "state": "", "src_ip": "192.168.8.155", "dst_ip": "188.240.57.101", "src_port": 60039, "dst_port": 3433, "assured": True},
        ]
        state.live_connections = list(self.fake_ssh.live_conns)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Self-protection blocks locking out or quarantining the Sentinel host
            r_lock = await client.put(
                f"/api/firewall/devices/{host_mac}",
                json={"block_router_admin": True, "sync_vpn_domains": False},
            )
            self.assertEqual(r_lock.status_code, 400)

            r_quar = await client.post(f"/api/devices/{host_mac}/quarantine")
            self.assertEqual(r_quar.status_code, 400)

            r_rule = await client.post(
                "/api/firewall/rules",
                json={"name": "Lock self", "src": "lan", "dest": "router", "target": "REJECT", "src_mac": host_mac},
            )
            self.assertEqual(r_rule.status_code, 400)

            # Blocking VPN on phone captures gateway IP and flushes conntrack
            r_vpn = await client.put(
                "/api/firewall/devices/56:d0:61:a4:6f:91",
                json={"vpn_policy": "block_strict", "sync_vpn_domains": False},
            )
            self.assertEqual(r_vpn.status_code, 200)
            self.assertEqual(r_vpn.json()["sync"]["terminated_flows"], 1)
            self.assertIn("188.240.57.101", self.fake_ssh.last_batch)

            # Switching back to allow clears captured gateway IP
            r_allow = await client.put(
                "/api/firewall/devices/56:d0:61:a4:6f:91",
                json={"vpn_policy": "allow", "sync_vpn_domains": False},
            )
            self.assertEqual(r_allow.status_code, 200)
            self.assertNotIn("188.240.57.101", self.fake_ssh.last_batch)

    async def test_post_reboot_recovery_and_maintenance(self) -> None:
        await self.db.set_meta("baseline_seeded", "1")
        await self.db.set_meta("threat_ips_synced", "1")
        await self.db.set_meta("blocked_ips", json.dumps(["198.51.100.77"]))
        await self.db.upsert_device("aa:bb:cc:dd:ee:01", "192.168.8.51", hostname="KidsPC")
        await self.db.update_device_flags("aa:bb:cc:dd:ee:01", vpn_policy="block_strict", block_router_admin=True)
        await self.db.upsert_device("aa:bb:cc:dd:ee:02", "192.168.8.52", hostname="BadIoT")
        await self.db.update_device_flags("aa:bb:cc:dd:ee:02", is_quarantined=True)

        self.fake_ssh.devices = [
            {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.51", "hostname": "KidsPC", "zone": "lan", "is_online": True},
            {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.8.52", "hostname": "BadIoT", "zone": "lan", "is_online": True},
        ]

        await poll_router_once()
        self.assertEqual(self.fake_ssh.last_admin_blocked, ["aa:bb:cc:dd:ee:01"])
        self.assertEqual(
            self.fake_ssh.restored_sets,
            {"quarantined_macs": ["aa:bb:cc:dd:ee:02"], "blocked_ips": ["198.51.100.77"]},
        )
        self.assertEqual(self.fake_ssh.restored_threat_cidrs, ["185.220.101.1", "45.155.205.0/24"])
        self.assertEqual((await self.db.get_device("aa:bb:cc:dd:ee:02"))["is_quarantined"], 1)

        # Maintenance cleanup + bulk alert ack
        old_ts = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
        await self.db.insert_syslog_event(
            {"ts": old_ts, "event_type": "firewall", "proto": "ICMP", "src_ip": "8.8.8.8", "message": "drop wan in: SRC=8.8.8.8"}
        )
        await self.db.create_alert(severity="low", category="threat_intel_ips_block", title="Noise 1")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_ack = await client.post("/api/alerts/ack-bulk", json={"severity": "low"})
            self.assertEqual(r_ack.status_code, 200)
            self.assertGreaterEqual(r_ack.json()["acknowledged"], 1)

            r_cl = await client.post("/api/maintenance/cleanup", json={"syslog_days": 7, "purge_noise": True, "vacuum": True})
            self.assertEqual(r_cl.status_code, 200)
            self.assertEqual(r_cl.json()["deleted_noise"], 1)
            self.assertTrue(r_cl.json()["vacuumed"])

    async def test_notification_config_and_blocked_ips_list(self) -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Save notification config & verify secret masking + channel detection
            r_put = await client.put(
                "/api/notifications/config",
                json={
                    "enabled": True,
                    "min_severity": "high",
                    "ntfy_url": "https://ntfy.sh/test-topic",
                    "ntfy_token": "tk_secret_123",
                    "webhook_url": "https://discord.com/api/webhooks/123/abc",
                },
            )
            self.assertEqual(r_put.status_code, 200)
            cfg = r_put.json()["config"]
            self.assertTrue(cfg["enabled"])
            self.assertTrue(cfg["has_ntfy_token"])
            self.assertNotIn("ntfy_token", cfg)
            self.assertEqual(cfg["configured_channels"], ["ntfy", "discord"])

            # Low-severity alert must be skipped when min_severity=high
            skip_res = await self.notifier.dispatch_alert({"severity": "low", "title": "Noise"}, force=False)
            self.assertEqual(skip_res.get("skipped"), "below_threshold")

            # Invalid URL rejected
            r_bad = await client.put("/api/notifications/config", json={"ntfy_url": "ftp://bad"})
            self.assertEqual(r_bad.status_code, 400)

            # Quick IP Block list, add, and remove
            r_b = await client.post("/api/ips/block-ip", json={"ip": "185.220.101.1"})
            self.assertEqual(r_b.status_code, 200)
            r_list = await client.get("/api/ips/blocked")
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(r_list.json()["ips"], [{"ip": "185.220.101.1", "active_on_router": True, "persisted": True}])

            r_u = await client.delete("/api/ips/block-ip?ip=185.220.101.1")
            self.assertEqual(r_u.status_code, 200)
            r_list2 = await client.get("/api/ips/blocked")
            self.assertEqual(r_list2.json()["ips"], [])

    async def test_scheduled_curfew_api_and_optional_dashboard_auth(self) -> None:
        host_macs, host_ips = get_sentinel_host_identities(force_refresh=True)
        host_ip = next(iter(host_ips), "192.168.8.166")
        host_mac = next(iter(host_macs), "7a:6c:50:9c:95:05")
        await self.db.upsert_device(host_mac, host_ip, hostname="SentinelHost")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Self-protection blocks scheduling curfew on Sentinel host
            r_self = await client.post(
                "/api/firewall/schedules",
                json={"name": "Bad", "start_time": "22:00", "stop_time": "07:00", "weekdays": ["Mon"], "src_mac": host_mac},
            )
            self.assertEqual(r_self.status_code, 400)

            # Valid curfew succeeds
            r_ok = await client.post(
                "/api/firewall/schedules",
                json={"name": "Zac Bedtime", "start_time": "22:00", "stop_time": "07:00", "weekdays": ["Mon", "Tue"], "src_mac": "50:91:e3:fb:bd:fe"},
            )
            self.assertEqual(r_ok.status_code, 200)
            self.assertTrue(r_ok.json()["section_id"].startswith("fs_sched_"))

            # Optional auth: enable password temporarily and verify middleware + login + logout
            orig_pw = settings.auth_password
            settings.auth_password = "super-secret-pass"
            try:
                r_st = await client.get("/api/auth/status")
                self.assertEqual(r_st.json(), {"auth_enabled": True, "authenticated": False, "username": ""})

                r_unauth = await client.get("/api/devices")
                self.assertEqual(r_unauth.status_code, 401)

                r_bad_login = await client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
                self.assertEqual(r_bad_login.status_code, 401)

                r_login = await client.post("/api/auth/login", json={"username": "admin", "password": "super-secret-pass"})
                self.assertEqual(r_login.status_code, 200)
                self.assertTrue(r_login.json()["authenticated"])

                r_authed = await client.get("/api/devices")
                self.assertEqual(r_authed.status_code, 200)

                r_out = await client.post("/api/auth/logout")
                self.assertEqual(r_out.status_code, 200)

                r_after_out = await client.get("/api/devices")
                self.assertEqual(r_after_out.status_code, 401)
            finally:
                settings.auth_password = orig_pw

    async def test_activity_trends_and_exports(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        await self.db.upsert_device("50:91:e3:fb:bd:fe", "192.168.8.177", hostname="zacsPC")
        await self.db.insert_dns_events(
            [
                {"ts": now_iso, "client_ip": "192.168.8.177", "domain": "example.com", "qtype": "A", "status": "allowed", "dedupe_key": "k1"},
                {"ts": now_iso, "client_ip": "192.168.8.177", "domain": "bad.xyz", "qtype": "A", "status": "blocked", "reason": "FilteredBlackList", "dedupe_key": "k2"},
            ]
        )
        await self.db.insert_syslog_event(
            {"ts": now_iso, "event_type": "firewall", "src_ip": "198.235.24.8", "dst_ip": "80.193.159.63", "message": "FLINT_SENTINEL_THREAT_IN: blocked"}
        )
        await self.db.create_alert(severity="high", category="dns_bypass", title="Bypass", src_ip="192.168.8.177", device_mac="50:91:e3:fb:bd:fe")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_tr = await client.get("/api/overview/trends?hours=24")
            self.assertEqual(r_tr.status_code, 200)
            tr = r_tr.json()
            self.assertEqual(len(tr["buckets"]), 24)
            self.assertEqual(tr["totals"]["dns_total"], 2)
            self.assertEqual(tr["totals"]["dns_blocked"], 1)
            self.assertEqual(tr["totals"]["ips_blocks"], 1)
            self.assertEqual(tr["totals"]["alerts_high_crit"], 1)

            r_csv = await client.get("/api/alerts/export?format=csv&severity=high")
            self.assertEqual(r_csv.status_code, 200)
            self.assertIn("text/csv", r_csv.headers["content-type"])
            self.assertIn("Bypass", r_csv.text)

            r_json = await client.get("/api/alerts/export?format=json")
            self.assertEqual(r_json.status_code, 200)
            self.assertEqual(r_json.json()["count"], 1)

            r_dev_csv = await client.get("/api/devices/50:91:e3:fb:bd:fe/timeline/export?format=csv")
            self.assertEqual(r_dev_csv.status_code, 200)
            self.assertIn("bad.xyz", r_dev_csv.text)

            r_dev_json = await client.get("/api/devices/50:91:e3:fb:bd:fe/timeline/export?format=json")
            self.assertEqual(r_dev_json.status_code, 200)
            self.assertEqual(r_dev_json.json()["device"]["ip"], "192.168.8.177")

    async def test_multi_device_custom_firewall_rule_and_reorder_api(self) -> None:
        host_macs, host_ips = get_sentinel_host_identities(force_refresh=True)
        host_ip = next(iter(host_ips), "192.168.8.166")
        host_mac = next(iter(host_macs), "7a:6c:50:9c:95:05")
        await self.db.upsert_device(host_mac, host_ip, hostname="SentinelHost")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Self-protection blocks router-reject rule if ANY MAC in src_macs is the Sentinel host
            r_self = await client.post(
                "/api/firewall/rules",
                json={
                    "name": "Bad Lockout",
                    "src": "lan",
                    "dest": "router",
                    "target": "REJECT",
                    "src_macs": ["50:91:e3:fb:bd:fe", host_mac],
                },
            )
            self.assertEqual(r_self.status_code, 400)

            # Create rule 1 (Block SSH for all LAN)
            r1 = await client.post(
                "/api/firewall/rules",
                json={"name": "Block Outbound SSH", "src": "lan", "dest": "wan", "target": "REJECT", "proto": "tcp", "dest_port": "22"},
            )
            self.assertEqual(r1.status_code, 200)
            id1 = r1.json()["section_id"]

            # Create rule 2 (Allow SSH for 2 laptops including Sentinel host — ACCEPT is allowed!)
            r2 = await client.post(
                "/api/firewall/rules",
                json={
                    "name": "Allow Laptops SSH",
                    "src": "lan",
                    "dest": "wan",
                    "target": "ACCEPT",
                    "proto": "tcp",
                    "dest_port": "22",
                    "src_macs": [host_mac, "aa:bb:cc:dd:ee:99"],
                },
            )
            self.assertEqual(r2.status_code, 200)
            id2 = r2.json()["section_id"]
            self.assertEqual(r2.json()["custom_rules"][1]["src_macs"], [host_mac.lower(), "aa:bb:cc:dd:ee:99"])

            # Reorder rule 2 ABOVE rule 1
            r_ord = await client.post("/api/firewall/rules/reorder", json={"rule_ids": [id2, id1]})
            self.assertEqual(r_ord.status_code, 200)
            self.assertEqual([r["id"] for r in r_ord.json()["custom_rules"]], [id2, id1])

            # Amend rule 2 in place (adds a 3rd laptop MAC and preserves position #1 above rule 1!)
            r_upd = await client.put(
                f"/api/firewall/rules/{id2}",
                json={
                    "name": "Allow 3 Laptops SSH",
                    "src": "lan",
                    "dest": "wan",
                    "target": "ACCEPT",
                    "proto": "tcp",
                    "dest_port": "22",
                    "src_macs": [host_mac, "aa:bb:cc:dd:ee:99", "aa:bb:cc:dd:ee:88"],
                },
            )
            self.assertEqual(r_upd.status_code, 200)
            updated_rules = r_upd.json()["custom_rules"]
            self.assertEqual([r["id"] for r in updated_rules], [id2, id1])
            self.assertEqual(updated_rules[0]["name"], "FS: Allow 3 Laptops SSH")
            self.assertEqual(len(updated_rules[0]["src_macs"]), 3)

            # Self-protection also blocks amending a rule into a router lockout of the Sentinel host
            r_upd_self = await client.put(
                f"/api/firewall/rules/{id2}",
                json={
                    "name": "Bad Amend",
                    "src": "lan",
                    "dest": "router",
                    "target": "REJECT",
                    "src_macs": [host_mac],
                },
            )
            self.assertEqual(r_upd_self.status_code, 400)

            # Invalid reorder returns 400
            r_bad = await client.post("/api/firewall/rules/reorder", json={"rule_ids": [id2]})
            self.assertEqual(r_bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
