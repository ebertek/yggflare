"""Hybrid DNS preferences must not authorize policy migration or deletion."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cli
import unifi_hybrid_dns
from unifi_hybrid_dns import assess
from unifi_hybrid_status import HYBRID_SUMMARY, saved

NAME = "device.example.net"
IP = "192.168.10.8"
OP = {
    "operation": "create",
    "type": "A_RECORD",
    "domain": NAME,
    "ipv4Address": IP,
    "enabled": True,
    "ttlSeconds": 300,
}
POLICY = {"id": "policy-id", **{k: v for k, v in OP.items() if k != "operation"}}


class HybridDNSTests(unittest.TestCase):
    def setUp(self):
        self.comparison = {
            "source_zone": "example.net",
            "configured_lan": "192.168.10.0/24",
            "rows": [
                {
                    "hostname": NAME,
                    "address": IP,
                    "status": "matched",
                    "local_policy_status": "matched",
                    "in_configured_lan": True,
                }
            ],
        }
        self.client = {
            "hostname": NAME,
            "address": IP,
            "decision": "client_dns_candidate",
            "reservation": "matched",
            "client_dns": "disabled",
            "connected_identity": True,
            "forward": "matched",
            "reverse": "matched",
        }
        self.clients = {
            "rows": [self.client],
            "client_configuration_counts": {
                "records": 1,
                "fixed_ip": 1,
                "local_dns_enabled": 0,
            },
        }
        self.policies = [POLICY.copy()]
        self.ledger = {
            "owned": [
                {"operation": OP.copy(), "manual": False, "policy_id": "policy-id"}
            ],
            "pending": None,
            "pilot_verified": True,
        }
        self.targets = {(NAME, IP)}
        self.preview = {"rows": []}
        self.indexed = []

    def report(self):
        return assess(
            self.comparison,
            self.clients,
            self.preview,
            self.policies,
            self.ledger,
            self.targets,
            self.indexed,
        )

    def assert_choice(self, backend, reason, savings=0):
        report = self.report()
        row = report["rows"][0]
        self.assertEqual(row["backend"], backend)
        self.assertEqual(row["reason"], reason)
        self.assertEqual(report["capacity"]["potential_policy_savings"], savings)
        self.assertNotIn("operations", report)

    def absent_policy(self):
        self.comparison["rows"][0].update(
            status="candidate", local_policy_status="absent"
        )
        self.policies.clear()
        self.ledger["owned"].clear()

    def test_owned_migration_candidate(self):
        self.assert_choice("client_dns", "migration_candidate", 1)
        self.client.update(decision="client_dns_configured", client_dns="matched")
        self.assert_choice("client_dns", "duplicate_backend_review", 1)

    def test_migration_metadata_matches_preflight(self):
        self.policies[0]["metadata"] = {"origin": "USER_DEFINED"}
        self.assert_choice("client_dns", "migration_candidate", 1)
        self.policies[0]["metadata"] = {"origin": "DERIVED"}
        self.assert_choice("review", "policy_metadata_review")
        self.policies[0]["metadata"] = {"origin": "USER_DEFINED", "extra": True}
        self.assert_choice("review", "policy_metadata_review")
        self.policies[0]["metadata"] = {"origin": "USER_DEFINED"}
        self.policies[0]["extra"] = True
        self.assert_choice("review", "policy_metadata_review")

    def test_client_dns_without_policy(self):
        self.absent_policy()
        self.assert_choice("client_dns", "enablement_candidate")
        self.client.update(decision="client_dns_configured", client_dns="matched")
        self.assert_choice("client_dns", "client_dns_verified")
        self.client["reverse"] = "nodata"
        self.assert_choice("review", "configured_dns_not_verified")

    def test_manual_legacy_and_unowned_policies_protected(self):
        owned = self.ledger["owned"][0]
        owned["manual"] = True
        self.assert_choice("policy_engine", "protected_existing_policy")
        owned.update(manual=False, legacy="digest")
        self.assert_choice("policy_engine", "protected_existing_policy")
        self.ledger["owned"].clear()
        self.assert_choice("policy_engine", "protected_existing_policy")

    def test_policy_drift_and_pending_block_savings(self):
        self.policies[0]["ttlSeconds"] = 60
        self.assert_choice("review", "ownership_conflict")
        self.policies[0]["ttlSeconds"] = 300
        self.ledger["pending"] = {}
        self.assert_choice("review", "migration_prerequisites_incomplete")

    def test_offline_or_unverified_candidate_not_counted(self):
        self.client["connected_identity"] = False
        self.assert_choice("review", "migration_waiting_for_connected_identity")
        self.policies[0]["metadata"] = {"origin": "DERIVED"}
        self.assert_choice("review", "policy_metadata_review")
        del self.policies[0]["metadata"]
        self.ledger["pending"] = {}
        self.assert_choice("review", "migration_prerequisites_incomplete")
        self.ledger["pending"] = None
        self.client.update(connected_identity=True, reverse="nodata")
        self.assert_choice("review", "migration_prerequisites_incomplete")

    def test_enablement_waits_for_exact_connected_identity(self):
        self.absent_policy()
        self.client["connected_identity"] = False
        self.assert_choice("review", "enablement_waiting_for_connected_identity")
        self.client["connected_identity"] = True
        self.assert_choice("client_dns", "enablement_candidate")
        self.client.update(connected_identity=False, reverse="nodata")
        self.assert_choice("review", "enablement_prerequisites_incomplete")

    def test_nonclient_policy_fallback(self):
        self.clients["rows"] = []
        self.assert_choice("policy_engine", "existing_policy")
        self.absent_policy()
        self.preview["rows"] = [{"hostname": NAME, "status": "proposed_create"}]
        self.assert_choice("policy_engine", "policy_create_candidate")
        self.indexed.append(("identity", IP, True, NAME))
        self.assert_choice("review", "existing_client_dns_requires_review")

    def test_already_resolves_does_not_authorize_policy(self):
        self.clients["rows"] = []
        self.absent_policy()
        self.preview["rows"] = [{"hostname": NAME, "status": "already_resolves"}]
        self.assert_choice("review", "already_resolves_source_unknown")

    def test_undeclared_and_conflicting_hosts(self):
        self.targets.clear()
        self.assert_choice("review", "not_uniquely_declared")
        self.targets.add((NAME, IP))
        self.client["decision"] = "client_dns_name_conflict"
        self.assert_choice("review", "client_evidence_conflict")

    def test_planner_preserves_client_review_details(self):
        self.client.update(
            decision="dns_or_alias_review", reason="unresolved_canonical_name"
        )
        self.assert_choice("policy_engine", "existing_policy")
        self.assertEqual(
            self.report()["rows"][0]["client_review_reason"],
            "unresolved_canonical_name",
        )

    def test_command_saves_aggregate_and_failed_refresh_preserves_it(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            with (
                patch.object(unifi_hybrid_dns, "Path", return_value=data),
                patch.object(
                    unifi_hybrid_dns, "run", return_value=self.report()
                ) as run,
                patch("unifi_hybrid_dns.time.time", return_value=2000),
                patch("sys.argv", ["unifi_hybrid_dns", "--json"]),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(unifi_hybrid_dns.main(), 0)
                run.side_effect = ValueError("unavailable")
                self.assertEqual(unifi_hybrid_dns.main(), 2)
            summary = saved(data, now=2001)["assessment"]
            self.assertTrue(summary["fresh"])
            self.assertEqual(summary["backend_counts"]["client_dns"], 1)
            self.assertEqual(summary["backend_counts"]["review"], 0)
            self.assertNotIn(NAME, (data / HYBRID_SUMMARY).read_text())

    def test_cli_dispatch(self):
        with patch.object(cli.subprocess, "run") as process:
            process.return_value.returncode = 0
            self.assertEqual(cli.main(["unifi", "hybrid-dns-plan", "--json"]), 0)
            process.assert_called_once_with(
                [cli.sys.executable, "/app/unifi_hybrid_dns.py", "--json"],
                check=False,
            )
