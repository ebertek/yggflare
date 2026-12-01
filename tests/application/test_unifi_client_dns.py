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

    def configured(self, **changes):
        return {
            "mac": MAC,
            "use_fixedip": True,
            "fixed_ip": IP,
            "local_dns_record_enabled": False,
            "local_dns_record": "",
            **changes,
        }

    def configured_review(self, configurations):
        return review(
            self.compare(),
            self.entries,
            self.clients,
            "192.168.10.1",
            observe=self.observe,
            configurations=configurations,
        )

    def test_offline_reserved_client_is_candidate(self):
        self.clients = []
        report = self.configured_review([self.configured()])
        row = report["rows"][0]
        self.assertEqual(row["decision"], "client_dns_candidate")
        self.assertEqual(row["reservation"], "matched")
        self.assertEqual(row["client_dns"], "disabled")
        self.assertFalse(row["connected_identity"])
        self.assertEqual(row["reverse"], "matched")
        self.assertNotIn(MAC, json.dumps(report))

    def test_existing_client_dns_separate_from_gateway_replies(self):
        report = self.configured_review(
            [self.configured(local_dns_record_enabled=True, local_dns_record=NAME)]
        )
        self.assertEqual(report["rows"][0]["decision"], "client_dns_configured")
        self.assertEqual(report["client_configuration_counts"]["local_dns_enabled"], 1)

    def test_reservation_and_name_conflicts(self):
        for changes, decision in (
            ({"use_fixedip": False}, "reservation_disabled"),
            ({"fixed_ip": "192.168.10.9"}, "reservation_mismatch"),
            (
                {"local_dns_record_enabled": True, "local_dns_record": "other.test"},
                "client_dns_name_conflict",
            ),
        ):
            with self.subTest(changes=changes):
                row = self.configured_review([self.configured(**changes)])["rows"][0]
                self.assertEqual(row["decision"], decision)
                self.assertEqual(row["forward"], "not_checked")

    def test_duplicate_configuration_and_address_conflicts(self):
        row = self.configured_review([self.configured(), self.configured()])["rows"][0]
        self.assertEqual(row["decision"], "ambiguous_client_configuration")
        row = self.configured_review(
            [self.configured(), self.configured(mac="02:00:00:00:00:02")]
        )["rows"][0]
        self.assertEqual(row["decision"], "reservation_address_conflict")

    def test_invalid_configuration_fails_closed(self):
        with self.assertRaises(ValueError):
            self.configured_review([self.configured(use_fixedip="true")])

    def test_alias_exclusion_retains_configuration_evidence(self):
        self.entries[0]["aliases"] = ["alias.example.net"]
        report = self.configured_review([self.configured()])
        row = report["rows"][0]
        self.assertEqual(row["decision"], "dns_or_alias_review")
        self.assertEqual(row["configuration_decision"], "client_dns_candidate")
        self.assertEqual(row["reservation"], "matched")
        self.assertEqual(row["client_dns"], "disabled")
        self.assertEqual(row["declared_alias_count"], 1)
        self.assertEqual(row["declared_companion_count"], 0)
        self.assertEqual(row["forward"], "not_checked")
        self.assertEqual(
            report["excluded_configuration_counts"], {"client_dns_candidate": 1}
        )
        self.assertNotIn("operations", report)

    def test_conflicting_alias_reservation_is_not_a_candidate(self):
        self.entries[0]["additional_ipv4"] = ["192.168.11.8"]
        row = self.configured_review([self.configured(fixed_ip="192.168.10.9")])[
            "rows"
        ][0]
        self.assertEqual(row["decision"], "dns_or_alias_review")
        self.assertEqual(row["configuration_decision"], "reservation_mismatch")
        self.assertEqual(row["declared_companion_count"], 1)
        self.assertEqual(row["forward"], "not_checked")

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
