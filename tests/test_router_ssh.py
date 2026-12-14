from __future__ import annotations

import unittest

from backend.app.collectors.router_ssh import RouterSSHClient

SAMPLE_NFT = """table inet fw4 {
\tchain input {
\t\ttype filter hook input priority filter; policy accept;
\t\tiifname "lo" accept comment "!fw4: Accept traffic from loopback"
\t\tct state vmap { established : accept, related : accept } comment "!fw4: Handle inbound flows"
\t\tjump input_lan comment "!fw4: Handle lan IPv4/IPv6 input traffic"
\t}
\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t\tjump forward_lan
\t}
}
table inet flint_sentinel {
\tset quarantined_macs {
\t\ttype ether_addr
\t}
\tset threat_ips {
\t\ttype ipv4_addr
\t\tflags interval
\t\tauto-merge
\t}
\tchain forward_guard {
\t\ttype filter hook forward priority -10; policy accept;
\t\tether saddr @quarantined_macs log prefix "FLINT_SENTINEL_QUARANTINE {test}: " drop
\t\tip daddr @threat_ips drop
\t}
}
"""


class MockRulesetSSH(RouterSSHClient):
    async def run(self, command: str, timeout: int = 12, input_text: str | None = None) -> str:
        if "cat /etc/config/firewall" in command:
            return "config defaults\n\toption input REJECT\n"
        if "nft -t list ruleset" in command:
            return SAMPLE_NFT
        return "line\n" * 200_000


class TestRouterSSH(unittest.IsolatedAsyncioTestCase):
    def test_parse_nft_ruleset_tables(self) -> None:
        tables = RouterSSHClient.parse_nft_ruleset_tables(SAMPLE_NFT)
        self.assertEqual(len(tables), 2)
        self.assertEqual(tables[0]["id"], "inet fw4")
        self.assertEqual(tables[0]["chains"], 2)
        self.assertEqual(tables[0]["sets"], 0)
        self.assertEqual(tables[0]["rules"], 4)
        self.assertEqual(tables[1]["id"], "inet flint_sentinel")
        self.assertEqual(tables[1]["chains"], 1)
        self.assertEqual(tables[1]["sets"], 2)
        self.assertEqual(tables[1]["rules"], 2)

    async def test_get_full_firewall_ruleset_sources_and_truncation(self) -> None:
        client = MockRulesetSSH()
        r_compact = await client.get_full_firewall_ruleset(source="nft_compact")
        self.assertTrue(r_compact["ok"])
        self.assertFalse(r_compact["truncated"])
        self.assertEqual(len(r_compact["tables"]), 2)

        r_uci = await client.get_full_firewall_ruleset(source="uci")
        self.assertTrue(r_uci["ok"])
        self.assertEqual(r_uci["tables"], [])
        self.assertIn("config defaults", r_uci["raw"])

        r_full = await client.get_full_firewall_ruleset(source="nft_full")
        self.assertTrue(r_full["ok"])
        self.assertTrue(r_full["truncated"])
        self.assertLessEqual(len(r_full["raw"]), 600_000)

    def test_build_policy_nft_batch(self) -> None:
        batch = RouterSSHClient.build_policy_nft_batch(
            default_vpn_mode="allow",
            vpn_allowed_macs=["aa:bb:cc:dd:ee:01"],
            vpn_blocked_macs=["aa:bb:cc:dd:ee:02"],
            vpn_strict_macs=["aa:bb:cc:dd:ee:02"],
            admin_blocked_macs=["aa:bb:cc:dd:ee:03"],
            vpn_blocked_gateways={
                "aa:bb:cc:dd:ee:01": ["188.240.57.101"],  # allowed MAC must be skipped
                "aa:bb:cc:dd:ee:02": ["188.240.57.101", "92.249.38.1"],
            },
        )
        self.assertIn("reject with tcp reset", batch)
        self.assertIn("meta l4proto { esp, gre }", batch)
        self.assertIn("3433", batch)
        self.assertIn("1443", batch)
        self.assertIn("aa:bb:cc:dd:ee:02 ip daddr { 188.240.57.101, 92.249.38.1 }", batch)
        self.assertNotIn("aa:bb:cc:dd:ee:01 ip daddr", batch)

    def test_build_conntrack_vpn_flush_script_sanitizes_inputs(self) -> None:
        script = RouterSSHClient.build_conntrack_vpn_flush_script(
            [
                {"ip": "192.168.8.155", "strict": True, "gateway_ips": ["188.240.57.101", "bad;rm -rf /"]},
                {"ip": "not-an-ip;evil", "strict": False, "gateway_ips": ["1.2.3.4"]},
            ]
        )
        self.assertIn("conntrack -D -s 192.168.8.155 -d 188.240.57.101", script)
        self.assertIn("conntrack -D -s 188.240.57.101 -d 192.168.8.155", script)
        self.assertIn("conntrack -D -s 192.168.8.155 -p udp --dport 443", script)
        self.assertNotIn("evil", script)
        self.assertNotIn("rm -rf", script)

    def test_custom_firewall_rule_validation(self) -> None:
        cmds = RouterSSHClient.build_custom_firewall_rule_commands(
            section_id="fs_rule_abcd1234",
            name="Block Outbound SSH",
            src="lan",
            dest="wan",
            target="REJECT",
            proto="tcp",
            dest_port="22, 2222",
        )
        self.assertTrue(any("dest_port='22 2222'" in c for c in cmds))
        with self.assertRaises(ValueError):
            RouterSSHClient.build_custom_firewall_rule_commands(
                section_id="bad_section",
                name="Invalid",
                src="lan",
                dest="wan",
                target="REJECT",
            )

    def test_custom_firewall_rule_multi_mac_and_uci_parsing(self) -> None:
        cmds = RouterSSHClient.build_custom_firewall_rule_commands(
            section_id="fs_rule_a1b2c3d4",
            name="Allow Laptops Outbound SSH",
            src="lan",
            dest="wan",
            target="ACCEPT",
            proto="tcp",
            src_macs=["AA:BB:CC:DD:EE:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:01"],
            dest_port="22",
        )
        self.assertIn("uci add_list firewall.fs_rule_a1b2c3d4.src_mac='aa:bb:cc:dd:ee:01'", cmds)
        self.assertIn("uci add_list firewall.fs_rule_a1b2c3d4.src_mac='aa:bb:cc:dd:ee:02'", cmds)
        self.assertEqual(sum(1 for c in cmds if "src_mac=" in c), 2)

        sample_uci = "\n".join(
            [
                "firewall.@defaults[0]=defaults",
                "firewall.fs_rule_a1b2c3d4=rule",
                "firewall.fs_rule_a1b2c3d4.name='FS: Allow Laptops Outbound SSH'",
                "firewall.fs_rule_a1b2c3d4.src='lan'",
                "firewall.fs_rule_a1b2c3d4.dest='wan'",
                "firewall.fs_rule_a1b2c3d4.src_mac='aa:bb:cc:dd:ee:01' 'aa:bb:cc:dd:ee:02'",
                "firewall.fs_rule_a1b2c3d4.target='ACCEPT'",
                "firewall.fs_rule_b46af563=rule",
                "firewall.fs_rule_b46af563.name='FS: Block Outbound SSH'",
                "firewall.fs_rule_b46af563.src='lan'",
                "firewall.fs_rule_b46af563.dest='wan'",
                "firewall.fs_rule_b46af563.target='REJECT'",
            ]
        )
        order, sections = RouterSSHClient._parse_uci_firewall_sections(sample_uci)
        self.assertEqual(order, ["@defaults[0]", "fs_rule_a1b2c3d4", "fs_rule_b46af563"])
        self.assertEqual(sections["fs_rule_a1b2c3d4"]["_list_src_mac"], ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"])

    def test_build_reorder_custom_rules_commands(self) -> None:
        all_secs = ["@defaults[0]", "@zone[0]", "fs_rule_aaaa1111", "fs_rule_bbbb2222", "fs_sched_9999aaaa", "fs_rule_cccc3333"]
        cmds = RouterSSHClient.build_reorder_custom_rules_commands(
            all_secs,
            ["fs_rule_cccc3333", "fs_rule_aaaa1111", "fs_rule_bbbb2222"],
        )
        self.assertEqual(cmds, ["uci reorder firewall.fs_rule_cccc3333=2"])
        # No-op when already in same order
        self.assertEqual(
            RouterSSHClient.build_reorder_custom_rules_commands(
                all_secs,
                ["fs_rule_aaaa1111", "fs_rule_bbbb2222", "fs_rule_cccc3333"],
            ),
            [],
        )
        # Reject mismatched or invalid IDs
        with self.assertRaises(ValueError):
            RouterSSHClient.build_reorder_custom_rules_commands(all_secs, ["fs_rule_aaaa1111"])
        with self.assertRaises(ValueError):
            RouterSSHClient.build_reorder_custom_rules_commands(all_secs, ["fs_sched_9999aaaa"])

    def test_parse_fw4_rule_counters(self) -> None:
        sample_fw4 = """table inet fw4 {
\tchain forward_lan {
\t\tmeta nfproto ipv4 tcp dport 22 ether saddr { 7a:6c:50:9c:95:05, aa:bb:cc:dd:ee:02 } counter packets 14 bytes 2048 log prefix "FS: Allow Laptops SSH: " jump accept_to_wan comment "!fw4: FS: Allow Laptops SSH"
\t\tmeta nfproto ipv4 tcp dport 6881-6889 counter packets 3 bytes 180 jump reject_to_wan comment "!fw4: FS: Block BitTorrent Ports (6881-6889)"
\t\tmeta nfproto ipv4 udp dport 6881-6889 counter packets 7 bytes 420 jump reject_to_wan comment "!fw4: FS: Block BitTorrent Ports (6881-6889)"
\t\tmeta nfproto ipv4 tcp dport 22 counter packets 0 bytes 0 jump reject_to_wan comment "!fw4: FS: Block Outbound SSH (Port 22)"
\t}
}"""
        counters = RouterSSHClient.parse_fw4_rule_counters(sample_fw4)
        self.assertEqual(counters["FS: Allow Laptops SSH"], {"packets": 14, "bytes": 2048})
        # Multi-protocol rule sums tcp + udp counters
        self.assertEqual(counters["FS: Block BitTorrent Ports (6881-6889)"], {"packets": 10, "bytes": 600})
        self.assertEqual(counters["FS: Block Outbound SSH (Port 22)"], {"packets": 0, "bytes": 0})

    def test_scheduled_curfew_commands_and_validation(self) -> None:
        cmds = RouterSSHClient.build_scheduled_curfew_commands(
            section_id="fs_sched_1234abcd",
            name="Kids Bedtime",
            start_time="22:00",
            stop_time="07:00",
            weekdays=["sun", "Mon", "Tue", "Wed", "Thu"],
            src="lan",
            dest="wan",
            src_mac="50:91:e3:fb:bd:fe",
        )
        joined = "\n".join(cmds)
        self.assertIn("uci set firewall.fs_sched_1234abcd.start_time='22:00:00'", joined)
        self.assertIn("uci set firewall.fs_sched_1234abcd.stop_time='07:00:00'", joined)
        self.assertIn("uci set firewall.fs_sched_1234abcd.weekdays='Mon Tue Wed Thu Sun'", joined)
        self.assertIn("uci set firewall.fs_sched_1234abcd.utc_time='0'", joined)
        self.assertIn("uci set firewall.fs_sched_1234abcd.src_mac='50:91:e3:fb:bd:fe'", joined)

        with self.assertRaises(ValueError):
            RouterSSHClient.build_scheduled_curfew_commands(
                section_id="fs_sched_1234abcd",
                name="Same Time",
                start_time="22:00",
                stop_time="22:00",
                weekdays=["Mon"],
            )
        with self.assertRaises(ValueError):
            RouterSSHClient.build_scheduled_curfew_commands(
                section_id="fs_sched_1234abcd",
                name="No Days",
                start_time="22:00",
                stop_time="07:00",
                weekdays=[],
            )


if __name__ == "__main__":
    unittest.main()
