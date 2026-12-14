from __future__ import annotations

import ipaddress
import unittest

from backend.app.collectors.router_ssh import parse_conntrack_line
from backend.app.collectors.syslog_server import is_noisy_syslog_event, parse_syslog_packet
from backend.app.detection.engine import (
    detect_dtls_ssl_vpn_by_ip,
    detect_udp_vpn_tunnels_by_ip,
    extract_active_vpn_gateways_by_ip,
    is_intercepted_dns_flow,
)
from backend.app.threat_intel import is_safe_public_network, parse_ip_feed


class TestDetectionAndSyslog(unittest.TestCase):
    def test_syslog_noise_filter(self) -> None:
        self.assertTrue(
            is_noisy_syslog_event(
                {"event_type": "firewall", "proto": "ICMP", "src_ip": "8.8.8.8", "message": "[1] drop wan in: SRC=8.8.8.8"}
            )
        )
        self.assertTrue(
            is_noisy_syslog_event(
                {"event_type": "firewall", "proto": "ICMP", "src_ip": "1.1.1.1", "message": "drop wan in: SRC=1.1.1.1"}
            )
        )
        self.assertFalse(
            is_noisy_syslog_event(
                {"event_type": "firewall", "proto": "TCP", "src_ip": "8.8.8.8", "message": "drop wan in: SRC=8.8.8.8"}
            )
        )
        self.assertFalse(
            is_noisy_syslog_event(
                {"event_type": "firewall", "proto": "ICMP", "src_ip": "45.155.205.1", "message": "drop wan in: SRC=45.155.205.1"}
            )
        )
        self.assertFalse(
            is_noisy_syslog_event(
                {"event_type": "firewall", "proto": "ICMP", "src_ip": "8.8.8.8", "message": "FLINT_SENTINEL_THREAT_IN: drop wan in"}
            )
        )

    def test_parse_syslog_packet_firewall_and_ssh(self) -> None:
        fw = parse_syslog_packet(
            "<4>Dec 10 10:15:00 GL-BE9300 kernel: FLINT_SENTINEL_THREAT_IN: IN=eth0 SRC=198.235.24.8 DST=80.193.159.63 PROTO=TCP DPT=5903"
        )
        self.assertEqual(fw["event_type"], "firewall")
        self.assertEqual(fw["src_ip"], "198.235.24.8")
        self.assertEqual(fw["dst_ip"], "80.193.159.63")
        self.assertEqual(fw["dst_port"], 5903)
        self.assertEqual(fw["proto"], "TCP")

        ssh = parse_syslog_packet(
            "<38>Dec 10 10:15:01 GL-BE9300 dropbear[123]: Bad password attempt for 'root' from 192.168.8.55:44122"
        )
        self.assertEqual(ssh["event_type"], "ssh")
        self.assertEqual(ssh["src_ip"], "192.168.8.55")

    def test_vpn_gateway_extraction_excludes_cdns(self) -> None:
        conns = [
            # SSL/DTLS VPN over 443 TCP+UDP
            {"src_ip": "192.168.8.50", "dst_ip": "185.125.190.10", "dst_port": 443, "proto": "tcp", "state": "ESTABLISHED", "assured": True},
            {"src_ip": "192.168.8.50", "dst_ip": "185.125.190.10", "dst_port": 443, "proto": "udp", "state": "", "assured": True},
            # Consumer QUIC CDN (Google) must NOT be flagged
            {"src_ip": "192.168.8.50", "dst_ip": "142.250.180.14", "dst_port": 443, "proto": "tcp", "state": "ESTABLISHED", "assured": True},
            {"src_ip": "192.168.8.50", "dst_ip": "142.250.180.14", "dst_port": 443, "proto": "udp", "state": "", "assured": True},
            # Dynamic-port UDP VPN (e.g. Surfshark on arbitrary UDP port)
            {"src_ip": "192.168.8.155", "dst_ip": "92.249.38.99", "dst_port": 48912, "proto": "udp", "state": "", "assured": True},
            {"src_ip": "192.168.8.155", "dst_ip": "104.18.38.176", "dst_port": 443, "proto": "tcp", "state": "ESTABLISHED", "assured": True},
        ]
        ssl_labels = detect_dtls_ssl_vpn_by_ip(conns)
        self.assertIn("192.168.8.50", ssl_labels)
        self.assertTrue(any("185.125.190.10" in lbl for lbl in ssl_labels["192.168.8.50"]))
        self.assertFalse(any("142.250.180.14" in lbl for lbl in ssl_labels["192.168.8.50"]))

        udp_labels = detect_udp_vpn_tunnels_by_ip(conns)
        self.assertIn("Dynamic UDP VPN Tunnel (92.249.38.99:48912)", udp_labels["192.168.8.155"])

        gws = extract_active_vpn_gateways_by_ip(conns)
        self.assertEqual(gws["192.168.8.50"], {"185.125.190.10"})
        self.assertEqual(gws["192.168.8.155"], {"92.249.38.99"})

    def test_threat_intel_private_and_broad_cidr_guardrails(self) -> None:
        raw = "\n".join(
            [
                "# comment",
                "192.168.8.0/24",
                "10.0.0.1",
                "100.64.0.0/10",
                "127.0.0.1",
                "0.0.0.0/1",
                "185.220.101.1",
                "45.155.205.0/24",
            ]
        )
        nets = parse_ip_feed(raw)
        as_str = {str(n) for n in nets}
        self.assertEqual(as_str, {"185.220.101.1/32", "45.155.205.0/24"})
        self.assertFalse(is_safe_public_network(ipaddress.IPv4Network("192.168.0.0/16")))
        self.assertFalse(is_safe_public_network(ipaddress.IPv4Network("2.0.0.0/7")))

    def test_conntrack_intercepted_force_dns_not_flagged_as_bypass(self) -> None:
        # Real Flint 3 conntrack line when Force-DNS DNAT redirects 8.8.8.8:53 -> 192.168.8.1:3053
        dnat_line = (
            "udp      17 29 src=192.168.8.158 dst=8.8.8.8 sport=53271 dport=53 packets=1 bytes=61 "
            "src=192.168.8.1 dst=192.168.8.158 sport=3053 dport=53271 packets=1 bytes=285 mark=0 use=2"
        )
        dnat_conn = parse_conntrack_line(dnat_line)
        self.assertIsNotNone(dnat_conn)
        assert dnat_conn is not None
        self.assertEqual(dnat_conn["reply_src_ip"], "192.168.8.1")
        self.assertEqual(dnat_conn["reply_src_port"], 3053)
        self.assertTrue(is_intercepted_dns_flow(dnat_conn, "192.168.8.1"))

        # Unintercepted direct bypass (reply comes back from public 8.8.8.8:53 to WAN IP)
        bypass_line = (
            "udp      17 29 src=192.168.8.158 dst=8.8.8.8 sport=53271 dport=53 packets=1 bytes=61 "
            "src=8.8.8.8 dst=80.193.159.63 sport=53 dport=53271 packets=1 bytes=285 mark=0 use=1"
        )
        bypass_conn = parse_conntrack_line(bypass_line)
        self.assertIsNotNone(bypass_conn)
        assert bypass_conn is not None
        self.assertEqual(bypass_conn["reply_src_ip"], "8.8.8.8")
        self.assertFalse(is_intercepted_dns_flow(bypass_conn, "192.168.8.1"))

        # DoT (port 853) is never considered Force-DNS intercepted
        dot_conn = {
            "dst_port": 853,
            "reply_src_ip": "192.168.8.1",
            "reply_src_port": 3053,
        }
        self.assertFalse(is_intercepted_dns_flow(dot_conn, "192.168.8.1"))


if __name__ == "__main__":
    unittest.main()
