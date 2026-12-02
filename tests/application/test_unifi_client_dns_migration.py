"""Migration preflight binds evidence and protects non-automatic policies."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

import cli
from unifi_client_dns_migration import (
    MigrationError,
    migration_report,
    verified_pilots,
)
from unifi_reconcile_plan import policy_fingerprint

NAME = "device.example.net"
IP = "192.168.10.8"
MAC = "00:11:22:33:44:55"
ID = "01234567-89ab-cdef-0123-456789abcdef"
OP = {
    "operation": "create",
    "type": "A_RECORD",
    "domain": NAME,
    "ipv4Address": IP,
    "enabled": True,
    "ttlSeconds": 300,
}


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.policies = [
            {
                "id": ID,
                **{key: value for key, value in OP.items() if key != "operation"},
            }
        ]
        self.ledger = {
            "owned": [{"operation": OP.copy(), "manual": False, "policy_id": ID}],
            "pending": None,
            "pilot_verified": True,
        }
        self.live = SimpleNamespace(
            comparison={},
            config=("192.168.10.1",),
            target="target",
            inputs="inputs",
            policies_id=policy_fingerprint(self.policies),
            key="secret-key",
            token="secret-token",
        )
        self.entries = [{"hostname": NAME, "ipv4": IP, "mac": MAC}]
        self.configurations = [
            {
                "_id": ID,
                "mac": MAC,
                "use_fixedip": True,
                "fixed_ip": IP,
                "local_dns_record_enabled": False,
                "local_dns_record": "",
            }
        ]
        self.row = {
            "address": IP,
            "decision": "client_dns_candidate",
            "reservation": "matched",
            "client_dns": "disabled",
            "policy_status": "matched",
            "forward": "matched",
            "reverse": "matched",
            "connected_identity": True,
        }

    def report(self):
        with patch(
            "unifi_client_dns_migration.review", return_value={"rows": [self.row]}
        ):
            return migration_report(
                self.live,
                self.entries,
                [],
                self.configurations,
                self.policies,
                self.ledger,
                {(NAME, IP)},
                NAME,
                "a" * 64,
            )

    def test_exact_preflight_binds_settings_and_hides_identity(self):
        report = self.report()
        self.assertNotEqual(
            report["before_settings_digest"], report["expected_settings_digest"]
        )
        self.assertNotIn(ID, str(report))
        self.assertNotIn(MAC, str(report))
        self.assertEqual(report, self.report())
        self.configurations[0]["note"] = "changed"
        self.assertNotEqual(report["fingerprint"], self.report()["fingerprint"])

    def test_protected_and_pending_policies(self):
        self.ledger["owned"][0]["manual"] = True
        with self.assertRaises(MigrationError):
            self.report()
        self.ledger["owned"][0]["manual"] = False
        self.ledger["owned"][0]["legacy"] = "a" * 64
        with self.assertRaises(MigrationError):
            self.report()
        del self.ledger["owned"][0]["legacy"]
        self.ledger["pending"] = {}
        with self.assertRaises(MigrationError):
            self.report()

    def test_user_defined_origin_is_supported_and_bound(self):
        before = self.report()
        self.policies[0]["metadata"] = {"origin": "USER_DEFINED"}
        self.live.policies_id = policy_fingerprint(self.policies)
        after = self.report()
        self.assertNotEqual(before["policy_digest"], after["policy_digest"])
        self.assertNotEqual(before["fingerprint"], after["fingerprint"])

    def test_unrecognized_origin_and_fields_block(self):
        for metadata in (
            {"origin": "SYSTEM_DEFINED"},
            {"origin": "DERIVED"},
            {"origin": "unknown"},
            {"origin": "USER_DEFINED", "extra": True},
            {"origin": None},
            [],
        ):
            with self.subTest(metadata=metadata):
                self.policies[0]["metadata"] = metadata
                self.live.policies_id = policy_fingerprint(self.policies)
                with self.assertRaises(MigrationError):
                    self.report()
        self.policies[0]["metadata"] = {"origin": "USER_DEFINED"}
        self.policies[0]["unexpected"] = True
        self.live.policies_id = policy_fingerprint(self.policies)
        with self.assertRaises(MigrationError):
            self.report()

    def test_metadata_and_stale_client_settings_block(self):
        self.policies[0]["metadata"] = {"name": "custom"}
        self.live.policies_id = policy_fingerprint(self.policies)
        with self.assertRaises(MigrationError):
            self.report()
        del self.policies[0]["metadata"]
        self.live.policies_id = policy_fingerprint(self.policies)
        self.configurations[0]["local_dns_record"] = "different.example.net"
        with self.assertRaises(MigrationError):
            self.report()

    def test_offline_client_blocks(self):
        self.row["connected_identity"] = False
        with self.assertRaises(MigrationError):
            self.report()

    def test_linked_pilot_required(self):
        first = {
            "hostname": NAME,
            "target": "target",
            "status": "verified",
            "stage": "verified",
            "acknowledgement": "empty",
            "fingerprint": "a" * 64,
        }
        second = {
            **first,
            "fingerprint": "b" * 64,
            "compatibility_fingerprint": "a" * 64,
            "before_settings_digest": "c" * 64,
            "expected_settings_digest": "d" * 64,
        }
        self.assertEqual(verified_pilots(first, second, "target"), "b" * 64)
        second["status"] = "pending"
        with self.assertRaises(MigrationError):
            verified_pilots(first, second, "target")

    def test_cli_dispatch(self):
        with patch.object(cli.subprocess, "run") as process:
            process.return_value.returncode = 0
            self.assertEqual(
                cli.main(["unifi", "client-dns-migration-plan", NAME, "--json"]), 0
            )
            process.assert_called_once_with(
                [
                    cli.sys.executable,
                    "/app/unifi_client_dns_migration.py",
                    "--json",
                    "--",
                    NAME,
                ],
                check=False,
            )
