"""Client DNS review must not treat a connected client as a DHCP reservation."""

import ipaddress
import json
import unittest
from unittest.mock import patch

import cli
from unifi_client_dns import review
from unifi_dns import plan

NAME = "camera.example.net"
IP = "192.168.10.8"
MAC = "02:00:00:00:00:01"


class ClientDNSReviewTests(unittest.TestCase):
    def setUp(self):
        self.entries = [{"hostname": NAME, "ipv4": IP, "mac": MAC}]
        self.clients = [{"ipAddress": IP, "macAddress": MAC}]
        self.records = [{"type": "A", "name": NAME, "content": IP, "proxied": False}]

    def compare(self, policies=()):
        return plan(
            self.records,
            policies,
            "example.net",
            ipaddress.ip_network("192.168.10.0/24"),
        )

    def observe(self, comparison, gateway):
        self.assertEqual(comparison["rows"][0]["hostname"], NAME)
        return {
            "rows": [
                {"type": "A", "name": NAME + ".", "status": "matched"},
                {
                    "type": "PTR",
                    "name": ipaddress.IPv4Address(IP).reverse_pointer + ".",
                    "status": "matched",
                },
            ]
        }

    def run_review(self, policies=()):
        return review(
            self.compare(policies),
            self.entries,
            self.clients,
            "192.168.10.1",
            observe=self.observe,
        )

    def test_exact_identity_with_existing_policy_is_review_only(self):
        report = self.run_review(
            [{"type": "A_RECORD", "domain": NAME, "ipv4Address": IP, "enabled": True}]
        )
        row = report["rows"][0]
        self.assertEqual(row["decision"], "reservation_and_client_dns_review")
        self.assertEqual(row["policy_status"], "matched")
        self.assertEqual(row["forward"], "matched")
        self.assertEqual(row["reverse"], "matched")
        self.assertEqual(row["reservation"], "unknown")
        self.assertEqual(row["client_dns"], "unknown")
        self.assertNotIn(MAC, json.dumps(report))
        self.assertNotIn("operations", report)

    def test_unobserved_and_conflicting_clients(self):
        self.clients = []
        self.assertEqual(
            self.run_review()["rows"][0]["decision"], "client_not_observed"
        )
        self.clients = [{"ipAddress": IP, "macAddress": "02:00:00:00:00:02"}]
        self.assertEqual(
            self.run_review()["rows"][0]["decision"], "client_identity_conflict"
        )
        self.clients.append({"ipAddress": IP, "macAddress": MAC})
        self.assertEqual(self.run_review()["rows"][0]["decision"], "ambiguous_client")

    def test_retired_missing_mac_and_aliases_excluded(self):
        for change, expected in (
            ({"retired": True}, "retired"),
            ({"mac": None}, "missing_declared_mac"),
            ({"aliases": ["alias.example.net"]}, "dns_or_alias_review"),
        ):
            with self.subTest(change=change):
                self.entries = [{"hostname": NAME, "ipv4": IP, "mac": MAC, **change}]
                row = self.run_review()["rows"][0]
                self.assertEqual(row["decision"], expected)
                self.assertEqual(row["forward"], "not_checked")

    def test_shared_cloudflare_address_excluded(self):
        self.records.append({**self.records[0], "name": "alias.example.net"})
        self.assertEqual(
            self.run_review()["rows"][0]["decision"], "dns_or_alias_review"
        )

    def test_cli_dispatch(self):
        with patch.object(cli.subprocess, "run") as process:
            process.return_value.returncode = 0
            self.assertEqual(
                cli.main(["unifi", "client-dns-review", NAME, "--json"]), 0
            )
            process.assert_called_once_with(
                [
                    cli.sys.executable,
                    "/app/unifi_client_dns.py",
                    "--json",
                    "--",
                    NAME,
                ],
                check=False,
            )
