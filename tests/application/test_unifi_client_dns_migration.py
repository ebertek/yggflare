"""Migration preflight binds evidence and protects non-automatic policies."""

import fcntl
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cli
from traefik_inventory import read, write
from unifi_client_dns_migration import (
    MIGRATION_ENABLE_STATE,
    MigrationError,
    enable_preview,
    migration_report,
    original_dns_name_mode,
    reconcile_intent,
    recover_enablement,
    removal_review,
    rollback_review,
    run_enable,
    verification_binding,
    verified_pilots,
    verify_rollback,
)
from unifi_client_dns_pilot import ClientPutRejected, PilotError, settings_digest
from unifi_reconcile_plan import fingerprint, policy_fingerprint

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
        prepare = patch(
            "unifi_client_dns_migration.prepare_client_put",
            return_value="/fixture-only/client/path",
        )
        self.prepare = prepare.start()
        self.addCleanup(prepare.stop)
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
            site=ID,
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

    def test_preflight_distinguishes_original_dns_name_shapes(self):
        fingerprints = set()
        expected_digests = set()
        for mode, fields in (
            ("omitted", {}),
            ("null", {"local_dns_record": None}),
            ("empty", {"local_dns_record": ""}),
            ("retained_hostname", {"local_dns_record": NAME}),
        ):
            with self.subTest(mode=mode):
                client = self.configurations[0]
                client.pop("local_dns_record", None)
                client.update(fields)
                report = self.report()
                self.assertEqual(report["original_dns_name_mode"], mode)
                self.assertNotIn(ID, str(report))
                self.assertNotIn(MAC, str(report))
                fingerprints.add(report["fingerprint"])
                expected_digests.add(report["expected_settings_digest"])
        self.assertEqual(len(fingerprints), 4)
        self.assertEqual(len(expected_digests), 1)

    def test_protected_and_pending_policies(self):
        self.ledger["owned"][0]["manual"] = True
        with self.assertRaisesRegex(MigrationError, "Manual or legacy"):
            self.report()
        self.ledger["owned"][0]["manual"] = False
        self.ledger["owned"][0]["legacy"] = "a" * 64
        with self.assertRaises(MigrationError):
            self.report()
        del self.ledger["owned"][0]["legacy"]
        owned = self.ledger["owned"].pop()
        with self.assertRaisesRegex(MigrationError, "unmanaged policy protected"):
            self.report()
        self.ledger["owned"].append(owned)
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
        second["status"] = "verified"
        with self.assertRaisesRegex(MigrationError, "Verified client DNS pilot"):
            verified_pilots(first, second, "different-target")
        second["compatibility_fingerprint"] = "e" * 64
        with self.assertRaisesRegex(MigrationError, "inconsistent"):
            verified_pilots(first, second, "target")

    def test_modified_owned_policy_blocks_preflight(self):
        self.policies[0]["ttlSeconds"] += 1
        self.live.policies_id = policy_fingerprint(self.policies)
        with self.assertRaisesRegex(MigrationError, "prerequisites are incomplete"):
            self.report()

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

    def test_cli_dispatch_recovery(self):
        with patch.object(cli.subprocess, "run") as process:
            process.return_value.returncode = 0
            self.assertEqual(
                cli.main(["unifi", "client-dns-migration-enable-verify", NAME]), 0
            )
            process.assert_called_once_with(
                [
                    cli.sys.executable,
                    "/app/unifi_client_dns_migration.py",
                    "--verify-enable",
                    "--",
                    NAME,
                ],
                check=False,
            )

    def test_cli_dispatch_rollback_review(self):
        with patch.object(cli.subprocess, "run") as process:
            process.return_value.returncode = 0
            self.assertEqual(
                cli.main(
                    ["unifi", "client-dns-migration-rollback-review", NAME, "--json"]
                ),
                0,
            )
            process.assert_called_once_with(
                [
                    cli.sys.executable,
                    "/app/unifi_client_dns_migration.py",
                    "--review-rollback",
                    "--json",
                    "--",
                    NAME,
                ],
                check=False,
            )

    def test_reconstruct_original_dns_name_shape_without_exporting_settings(self):
        current = {
            **self.configurations[0],
            "local_dns_record": NAME,
            "local_dns_record_enabled": True,
            "note": "fixture-private-note",
        }
        baseline = {**current, "local_dns_record_enabled": False}
        del baseline["local_dns_record"]
        for mode, before in (
            ("omitted", baseline),
            ("null", {**baseline, "local_dns_record": None}),
            ("empty", {**baseline, "local_dns_record": ""}),
            ("retained_hostname", {**baseline, "local_dns_record": NAME}),
        ):
            with self.subTest(mode=mode):
                digest = settings_digest(before)
                self.assertEqual(original_dns_name_mode(current, NAME, digest), mode)
                with self.assertRaisesRegex(MigrationError, "cannot be uniquely"):
                    original_dns_name_mode({**current, "note": "changed"}, NAME, digest)

    def test_rollback_review_rechecks_bound_client_ledger_and_policy(self):
        data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = data / MIGRATION_ENABLE_STATE
        current = {
            **self.configurations[0],
            "local_dns_record": NAME,
            "local_dns_record_enabled": True,
        }
        before = self.report()
        declaration = fingerprint(self.entries[0])
        state = {
            "version": 1,
            "hostname": NAME,
            "target": self.live.target,
            "address": IP,
            "status": "verified",
            "stage": "enabled_policy_retained",
            "acknowledgement": "full",
            "policy_digest": before["policy_digest"],
            "pilot_fingerprint": before["pilot_fingerprint"],
            "expected_settings_digest": before["expected_settings_digest"],
            "before_settings_digest": before["before_settings_digest"],
            "declaration_digest": declaration,
            "verification_binding": verification_binding(
                self.live, ID, declaration, self.ledger
            ),
        }
        write(path, state)
        context = (
            self.live,
            {**before, "before_settings_digest": settings_digest(current)},
            ID,
            declaration,
            self.ledger,
        )
        with (
            patch("unifi_client_dns_migration.load_context", return_value=context),
            patch("unifi_client_dns_migration.load_ledger", return_value=self.ledger),
            patch(
                "unifi_client_dns_migration.all_rows", return_value=self.policies
            ) as policies,
            patch(
                "unifi_client_dns_migration.get_client_configurations",
                return_value=[current],
            ) as configurations,
        ):
            report = rollback_review(data, NAME)
            self.assertEqual(report["original_dns_name_mode"], "empty")
            self.assertFalse(report["original_dns_enabled"])
            self.assertTrue(report["policy_retained"])
            self.assertFalse(report["rollback_authorized"])
            self.assertNotIn(ID, str(report))
            self.assertEqual(read(path), state)
            configurations.return_value = [{**current, "note": "changed"}]
            with self.assertRaisesRegex(MigrationError, "Client settings changed"):
                rollback_review(data, NAME)
            configurations.return_value = [current]
            policies.return_value = []
            with self.assertRaisesRegex(MigrationError, "evidence changed"):
                rollback_review(data, NAME)
            write(path, {**state, "status": "pending", "stage": "acknowledged"})
            with self.assertRaisesRegex(MigrationError, "bound, verified enablement"):
                rollback_review(data, NAME)

    def test_external_rollback_verification_matches_exact_original_shape(self):
        data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = data / MIGRATION_ENABLE_STATE
        declaration = fingerprint(self.entries[0])
        client = self.configurations[0]
        client["note"] = "private-fixture-note"
        for mode, value in (
            ("omitted", None),
            ("null", None),
            ("empty", ""),
            ("retained_hostname", NAME),
        ):
            with self.subTest(mode=mode):
                client["local_dns_record"] = value
                if mode == "omitted":
                    del client["local_dns_record"]
                before = self.report()
                state = {
                    "version": 1,
                    "hostname": NAME,
                    "target": self.live.target,
                    "address": IP,
                    "status": "verified",
                    "stage": "enabled_policy_retained",
                    "acknowledgement": "full",
                    "policy_digest": before["policy_digest"],
                    "pilot_fingerprint": before["pilot_fingerprint"],
                    "expected_settings_digest": before["expected_settings_digest"],
                    "before_settings_digest": before["before_settings_digest"],
                    "declaration_digest": declaration,
                    "verification_binding": verification_binding(
                        self.live, ID, declaration, self.ledger
                    ),
                }
                write(path, state)
                context = (self.live, before, ID, declaration, self.ledger)
                with (
                    patch(
                        "unifi_client_dns_migration.load_context", return_value=context
                    ) as load,
                    patch(
                        "unifi_client_dns_migration.load_ledger",
                        return_value=self.ledger,
                    ),
                    patch(
                        "unifi_client_dns_migration.all_rows",
                        return_value=self.policies,
                    ),
                    patch(
                        "unifi_client_dns_migration.get_client_configurations",
                        return_value=[client],
                    ) as reread,
                    patch("unifi_client_dns_migration.put_same_value") as put,
                ):
                    report = verify_rollback(data, NAME)
                    self.assertTrue(report["restored_settings_match"])
                    self.assertTrue(report["policy_retained"])
                    self.assertEqual(report["original_dns_name_mode"], mode)
                    self.assertNotIn(ID, str(report))
                    self.assertNotIn("private-fixture-note", str(report))
                    self.assertEqual(read(path), state)
                    load.assert_called_once_with(data, NAME, enabled=False)
                    reread.return_value = [{**client, "local_dns_record_enabled": True}]
                    with self.assertRaisesRegex(MigrationError, "settings changed"):
                        verify_rollback(data, NAME)
                    wrong = {**before, "before_settings_digest": "0" * 64}
                    load.return_value = (self.live, wrong, ID, declaration, self.ledger)
                    with self.assertRaisesRegex(MigrationError, "verification failed"):
                        verify_rollback(data, NAME)
                    put.assert_not_called()

    def test_cli_dispatches_rollback_readback_with_json(self):
        with patch.object(cli.subprocess, "run") as process:
            process.return_value.returncode = 0
            self.assertEqual(
                cli.main(
                    ["unifi", "client-dns-migration-rollback-verify", NAME, "--json"]
                ),
                0,
            )
        self.assertEqual(
            process.call_args.args[0][-5:],
            [
                "/app/unifi_client_dns_migration.py",
                "--verify-rollback",
                "--json",
                "--",
                NAME,
            ],
        )

    def test_removal_review_requires_verified_bound_evidence_and_no_dependencies(self):
        data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = data / MIGRATION_ENABLE_STATE
        declaration = fingerprint(self.entries[0])
        report = self.report()
        state = {
            "version": 1,
            "hostname": NAME,
            "target": self.live.target,
            "address": IP,
            "status": "verified",
            "stage": "enabled_policy_retained",
            "acknowledgement": "full",
            "policy_digest": report["policy_digest"],
            "pilot_fingerprint": report["pilot_fingerprint"],
            "expected_settings_digest": report["expected_settings_digest"],
            "declaration_digest": declaration,
            "verification_binding": verification_binding(
                self.live, ID, declaration, self.ledger
            ),
        }
        write(path, state)
        context = (
            self.live,
            {
                **report,
                "before_settings_digest": report["expected_settings_digest"],
            },
            ID,
            declaration,
            self.ledger,
        )
        with (
            patch("unifi_client_dns_migration.load_context", return_value=context),
            patch("unifi_client_dns_migration.load_ledger", return_value=self.ledger),
            patch(
                "unifi_client_dns_migration.load_inventory_entries",
                return_value=self.entries,
            ),
            patch(
                "unifi_client_dns_migration.load_retained_dns", return_value=[]
            ) as retained,
            patch("unifi_client_dns_migration.all_rows", return_value=self.policies),
            patch(
                "unifi_client_dns_migration.check_policy_dependencies"
            ) as dependencies,
            patch(
                "unifi_client_dns_migration.query_with_ttl",
                side_effect=[("answered", [IP], 71), ("answered", [NAME + "."], 120)],
            ),
        ):
            result = removal_review(data, NAME)
            self.assertTrue(result["policy_retained"])
            self.assertFalse(result["independent_dns_verified"])
            self.assertFalse(result["policy_removal_authorized"])
            self.assertEqual(result["observed_a_ttl_seconds"], 71)
            self.assertEqual(result["observed_ptr_ttl_seconds"], 120)
            self.assertNotIn(ID, str(result))
            self.assertEqual(read(path), state)
            dependencies.assert_called_once_with(
                self.live, OP, self.policies, ID, preserve_primary=True
            )
            retained.return_value = [
                {"hostname": "alias.example.net", "type": "CNAME", "content": NAME}
            ]
            with self.assertRaisesRegex(MigrationError, "Private DNS declaration"):
                removal_review(data, NAME)
            write(path, {**state, "status": "pending", "stage": "acknowledged"})
            with self.assertRaisesRegex(MigrationError, "bound, verified enablement"):
                removal_review(data, NAME)
            write(path, {**state, "policy_digest": "0" * 64})
            with self.assertRaisesRegex(MigrationError, "verification failed"):
                removal_review(data, NAME)
            dependencies.assert_called_once()

    def context(self):
        return self.live, self.report(), ID, "declaration", self.ledger

    def test_recover_acknowledged_enablement_without_replay(self):
        before = self.context()
        after = (
            self.live,
            {
                **before[1],
                "before_settings_digest": before[1]["expected_settings_digest"],
            },
            ID,
            "declaration",
            self.ledger,
        )
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            path = data / MIGRATION_ENABLE_STATE
            with (
                patch(
                    "unifi_client_dns_migration.load_context", return_value=before
                ) as load,
                patch(
                    "unifi_client_dns_migration.getenv",
                    return_value="/run/secrets/unifi_api_key",
                ),
                patch(
                    "unifi_client_dns_migration.get_client_configurations",
                    return_value=self.configurations,
                ),
                patch(
                    "unifi_client_dns_migration.put_same_value", return_value="partial"
                ) as put,
            ):
                approval = enable_preview(data, NAME)[1]["fingerprint"]
                load.side_effect = [before, OSError("readback unavailable")]
                with self.assertRaises(OSError):
                    run_enable(data, NAME, approval)
                pending = read(path)
                self.assertEqual(pending["stage"], "acknowledged")
                load.side_effect = None
                load.return_value = (*after[:3], "changed declaration", after[4])
                with self.assertRaisesRegex(MigrationError, "verification failed"):
                    recover_enablement(data, NAME)
                self.assertEqual(read(path), pending)
                load.return_value = after
                self.assertIn("owned policy retained", recover_enablement(data, NAME))
                self.assertEqual(read(path)["status"], "verified")
                with self.assertRaises(MigrationError):
                    recover_enablement(data, NAME)
                put.assert_called_once()

    def test_enablement_keeps_policy_and_journals(self):
        before = self.context()
        after_report = {
            **before[1],
            "before_settings_digest": before[1]["expected_settings_digest"],
        }
        after = self.live, after_report, ID, "declaration", self.ledger
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            with (
                patch(
                    "unifi_client_dns_migration.load_context", return_value=before
                ) as load,
                patch(
                    "unifi_client_dns_migration.getenv",
                    return_value="/run/secrets/unifi_api_key",
                ),
                patch(
                    "unifi_client_dns_migration.get_client_configurations",
                    return_value=self.configurations,
                ),
                patch("unifi_client_dns_migration.put_same_value") as put,
            ):
                plan = enable_preview(data, NAME)[1]
                self.assertNotEqual(plan["fingerprint"], before[1]["fingerprint"])
                self.assertEqual(
                    plan["payload"],
                    {"local_dns_record": NAME, "local_dns_record_enabled": True},
                )

                def acknowledge(*_args, **_kwargs):
                    self.assertEqual(
                        read(data / MIGRATION_ENABLE_STATE)["stage"], "intent"
                    )
                    return "full"

                put.side_effect = acknowledge
                load.side_effect = [before, after]
                result = run_enable(data, NAME, plan["fingerprint"])
                self.assertIn("owned policy retained", result)
                self.assertEqual(
                    read(data / MIGRATION_ENABLE_STATE)["stage"],
                    "enabled_policy_retained",
                )
                put.assert_called_once()
                with self.assertRaises(MigrationError):
                    enable_preview(data, NAME)

    def test_stale_approval_does_not_write(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            with (
                patch(
                    "unifi_client_dns_migration.load_context",
                    return_value=self.context(),
                ),
                patch(
                    "unifi_client_dns_migration.getenv",
                    return_value="/run/secrets/unifi_api_key",
                ),
                patch("unifi_client_dns_migration.put_same_value") as put,
            ):
                with self.assertRaises(MigrationError):
                    run_enable(data, NAME, "0" * 64)
                self.assertFalse((data / MIGRATION_ENABLE_STATE).exists())
                put.assert_not_called()

    def test_unknown_outcome_blocks_replay(self):
        before = self.context()
        cases = (
            (OSError("private transport details"), "client_put_transport", None),
            (
                PilotError("private acknowledgement details"),
                "client_put_acknowledgement",
                None,
            ),
            (ClientPutRejected(403), "gateway_http_status", 403),
        )
        for error, failure_stage, status in cases:
            with (
                self.subTest(failure_stage=failure_stage),
                tempfile.TemporaryDirectory() as temp,
                patch("unifi_client_dns_migration.load_context", return_value=before),
                patch(
                    "unifi_client_dns_migration.getenv",
                    return_value="/run/secrets/unifi_api_key",
                ),
                patch(
                    "unifi_client_dns_migration.get_client_configurations",
                    return_value=self.configurations,
                ),
                patch(
                    "unifi_client_dns_migration.put_same_value", side_effect=error
                ) as put,
            ):
                data = Path(temp)
                approval = enable_preview(data, NAME)[1]["fingerprint"]
                with self.assertRaisesRegex(MigrationError, failure_stage) as raised:
                    run_enable(data, NAME, approval)
                self.assertNotIn("private", str(raised.exception))
                journal = read(data / MIGRATION_ENABLE_STATE)
                self.assertEqual(journal["stage"], "intent")
                self.assertEqual(journal["status"], "pending")
                self.assertNotIn("acknowledgement", journal)
                self.assertEqual(journal["failure_stage"], failure_stage)
                self.assertEqual(journal.get("gateway_http_status"), status)
                self.assertNotIn("private", str(journal))
                with self.assertRaisesRegex(MigrationError, "acknowledged journal"):
                    recover_enablement(data, NAME)
                with self.assertRaises(MigrationError):
                    run_enable(data, NAME, approval)
                put.assert_called_once()

    def intent_fixture(self):
        self.live.target = "c" * 64
        before = self.context()
        return (*before[:3], "d" * 64, before[4])

    def test_pre_dispatch_failure_requires_new_approval_and_preserves_receipt(self):
        before = self.intent_fixture()
        with (
            tempfile.TemporaryDirectory() as temp,
            patch("unifi_client_dns_migration.load_context", return_value=before),
            patch(
                "unifi_client_dns_migration.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_migration.get_client_configurations",
                return_value=self.configurations,
            ),
            patch("unifi_client_dns_migration.put_same_value") as put,
        ):
            data = Path(temp)
            active = data / MIGRATION_ENABLE_STATE
            old_approval = enable_preview(data, NAME)[1]["fingerprint"]
            self.prepare.side_effect = OSError("private TLS route")
            with self.assertRaisesRegex(MigrationError, "before PUT dispatch"):
                run_enable(data, NAME, old_approval)
            raw = active.read_bytes()
            report = reconcile_intent(data, NAME)
            self.assertTrue(report["release_eligible"])
            self.assertEqual(report["prior_outcome"], "proved_not_dispatched")
            with self.assertRaisesRegex(MigrationError, "fresh fingerprint"):
                reconcile_intent(data, NAME, old_approval)
            self.assertEqual(active.read_bytes(), raw)
            reconcile_intent(data, NAME, report["fingerprint"])
            self.assertFalse(active.exists())
            (receipt,) = list(data.glob("unifi-migration-intent-*.json"))
            evidence = json.loads(receipt.read_bytes())
            self.assertEqual(evidence["original_journal_utf8"].encode(), raw)
            self.assertEqual(
                evidence["review"]["journal_sha256"], hashlib.sha256(raw).hexdigest()
            )
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(
                enable_preview(data, NAME)[1]["fingerprint"], old_approval
            )
            with self.assertRaisesRegex(MigrationError, "fresh enable plan"):
                run_enable(data, NAME, old_approval)
            put.assert_not_called()

    def test_resume_archiving_after_release_metadata_write_failure(self):
        before = self.intent_fixture()
        with (
            tempfile.TemporaryDirectory() as temp,
            patch("unifi_client_dns_migration.load_context", return_value=before),
            patch(
                "unifi_client_dns_migration.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_migration.get_client_configurations",
                return_value=self.configurations,
            ),
            patch("unifi_client_dns_migration.put_same_value") as put,
        ):
            data = Path(temp)
            active = data / MIGRATION_ENABLE_STATE
            self.prepare.side_effect = OSError("read-only preparation failed")
            with self.assertRaises(MigrationError):
                run_enable(data, NAME, enable_preview(data, NAME)[1]["fingerprint"])
            raw = active.read_bytes()
            preview = reconcile_intent(data, NAME)
            with patch("unifi_migration_intent.write", side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    reconcile_intent(data, NAME, preview["fingerprint"])
            self.assertEqual(active.read_bytes(), raw)
            (receipt,) = list(data.glob("unifi-migration-intent-*.json"))
            recorded = receipt.read_bytes()
            reconcile_intent(data, NAME, preview["fingerprint"])
            self.assertFalse(active.exists())
            self.assertEqual(receipt.read_bytes(), recorded)
            put.assert_not_called()

    def test_old_intent_with_original_settings_is_still_ambiguous(self):
        before = self.intent_fixture()
        with (
            tempfile.TemporaryDirectory() as temp,
            patch(
                "unifi_client_dns_migration.load_context", return_value=before
            ) as load,
            patch(
                "unifi_client_dns_migration.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_migration.get_client_configurations",
                return_value=self.configurations,
            ),
            patch(
                "unifi_client_dns_migration.put_same_value",
                side_effect=ClientPutRejected(403),
            ) as put,
        ):
            data = Path(temp)
            active = data / MIGRATION_ENABLE_STATE
            with self.assertRaises(MigrationError):
                run_enable(data, NAME, enable_preview(data, NAME)[1]["fingerprint"])
            raw = active.read_bytes()
            report = reconcile_intent(data, NAME)
            self.assertEqual(report["current_client_dns"], "original")
            self.assertEqual(report["prior_outcome"], "uncertain")
            with self.assertRaisesRegex(MigrationError, "lacks proof"):
                reconcile_intent(data, NAME, report["fingerprint"])
            self.assertEqual(active.read_bytes(), raw)
            self.assertFalse(list(data.glob("unifi-migration-intent-*.json")))
            current = {
                **before[1],
                "client_dns": "matched",
                "before_settings_digest": before[1]["expected_settings_digest"],
            }
            load.return_value = (before[0], current, *before[2:])
            changed = reconcile_intent(data, NAME)
            self.assertEqual(changed["current_client_dns"], "expected_enabled")
            self.assertEqual(changed["prior_outcome"], "uncertain")
            with self.assertRaisesRegex(MigrationError, "lacks proof"):
                reconcile_intent(data, NAME, changed["fingerprint"])
            self.assertEqual(active.read_bytes(), raw)
            put.assert_called_once()

    def test_reconcile_fails_on_intent_or_live_drift_and_concurrent_writer(self):
        before = self.intent_fixture()
        with (
            tempfile.TemporaryDirectory() as temp,
            patch(
                "unifi_client_dns_migration.load_context", return_value=before
            ) as load,
            patch(
                "unifi_client_dns_migration.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_migration.get_client_configurations",
                return_value=self.configurations,
            ),
            patch("unifi_client_dns_migration.put_same_value") as put,
        ):
            data = Path(temp)
            active = data / MIGRATION_ENABLE_STATE
            self.prepare.side_effect = OSError("route blocked")
            with self.assertRaises(MigrationError):
                run_enable(data, NAME, enable_preview(data, NAME)[1]["fingerprint"])
            raw = active.read_bytes()
            preview = reconcile_intent(data, NAME)
            with (data / "unifi-apply.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    reconcile_intent(data, NAME, preview["fingerprint"])
            changed = {**before[1], "policy_digest": "0" * 64}
            load.return_value = (before[0], changed, *before[2:])
            with self.assertRaisesRegex(MigrationError, "verification failed"):
                reconcile_intent(data, NAME, preview["fingerprint"])
            self.assertEqual(active.read_bytes(), raw)

            def concurrent_change(*_args, **_kwargs):
                active.write_bytes(raw + b"\n")
                return before

            load.side_effect = concurrent_change
            with self.assertRaisesRegex(MigrationError, "intent changed"):
                reconcile_intent(data, NAME, preview["fingerprint"])
            self.assertEqual(active.read_bytes(), raw + b"\n")
            put.assert_not_called()
