"""Private automatic planner evidence is bounded and does not authorize writes."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import unifi_create_status as status

NAME = "phone.example.invalid"
OTHER = "other.example.invalid"
ADDRESS = "192.168.10.20"
OTHER_ADDRESS = "192.168.10.21"
TARGET = "a" * 64
PAIR = (NAME, ADDRESS)
OTHER_PAIR = (OTHER, OTHER_ADDRESS)
OPERATION = {"domain": NAME, "ipv4Address": ADDRESS}


class CreateStatusTests(unittest.TestCase):
    def setUp(self):
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_exact_planner_projection(self):
        rows = [
            {"hostname": NAME, "address": ADDRESS, "status": "candidate"},
            {"hostname": OTHER, "address": OTHER_ADDRESS, "status": "candidate"},
        ]
        missing = ("missing.example.invalid", "192.168.10.22")
        report = {
            "rows": [{"hostname": NAME, "status": "already_resolves"}],
            "operations": [],
        }
        result = status.project(
            {"rows": rows},
            {PAIR, missing},
            {"owned": []},
            report,
            matching_owned_ids=set(),
        )
        self.assertEqual(
            result,
            {
                PAIR: "already_resolves",
                OTHER_PAIR: "declaration_excluded",
                missing: "source_missing",
            },
        )
        report["operations"] = [OPERATION]
        self.assertEqual(
            status.project(
                {"rows": rows}, {PAIR}, {"owned": []}, report, matching_owned_ids=set()
            )[PAIR],
            "proposed_create",
        )

    def test_source_mismatch_and_excluded_declarations_are_distinct(self):
        rows = [{"hostname": NAME, "address": OTHER_ADDRESS, "status": "candidate"}]
        excluded = {OTHER_PAIR: "declaration_shared_address"}
        result = status.project(
            {"rows": rows},
            {PAIR},
            {"owned": []},
            {"operations": []},
            excluded,
            matching_owned_ids=set(),
        )
        self.assertEqual(result[PAIR], "source_address_mismatch")
        self.assertEqual(result[OTHER_PAIR], "declaration_shared_address")
        status.observe(self.data, TARGET, result, now=1000)
        aggregate = status.aggregate(self.data, now=1000)
        self.assertEqual(aggregate["unfulfilled_since"], 1000)
        self.assertIsNone(aggregate["eligible_since"])
        row = next(
            row
            for row in status.saved(self.data, now=1000)["rows"]
            if row["hostname"] == OTHER
        )
        self.assertIsNone(row["unfulfilled_since"])

    def test_owned_scope_does_not_infer_verified_dns(self):
        policy_id = str(UUID(int=2))
        ledger = {"owned": [{"operation": OPERATION, "policy_id": policy_id}]}
        rows = [
            {"hostname": NAME, "address": ADDRESS, "status": "matched"},
            {"hostname": OTHER, "address": ADDRESS, "status": "candidate"},
        ]
        result = status.project(
            {"rows": rows},
            {PAIR, (OTHER, ADDRESS)},
            ledger,
            {"operations": []},
            matching_owned_ids={policy_id},
        )
        self.assertEqual(result[PAIR], "owned_matching_policy")
        self.assertEqual(result[(OTHER, ADDRESS)], "owned_address_conflict")
        rows[0]["status"] = "local_conflict"
        self.assertEqual(
            status.project(
                {"rows": rows},
                {PAIR},
                ledger,
                {"operations": []},
                matching_owned_ids={policy_id},
            )[PAIR],
            "owned_review",
        )

    def test_transition_and_continuous_age_survive_reopening_state(self):
        status.observe(self.data, TARGET, {PAIR: "already_resolves"}, now=1000)
        status.observe(self.data, TARGET, {PAIR: "proposed_create"}, now=1060)
        status.observe(self.data, TARGET, {PAIR: "proposed_create"}, now=1120)
        evidence = status.saved(self.data, now=1120)["rows"][0]
        self.assertEqual(evidence["first_seen"], 1000)
        self.assertEqual(evidence["eligible_since"], 1060)
        self.assertEqual(evidence["unfulfilled_since"], 1060)
        self.assertEqual(len(evidence["transitions"]), 2)
        aggregate = status.aggregate(self.data, now=1120)
        self.assertEqual(aggregate["counts"]["proposed_create"], 1)
        self.assertEqual(aggregate["eligible_since"], 1060)
        self.assertNotIn(NAME, json.dumps(aggregate))
        self.assertNotIn(ADDRESS, json.dumps(aggregate))
        self.assertFalse(status.aggregate(self.data, now=1400)["fresh"])
        self.assertNotIn("counts", status.aggregate(self.data, now=1400))
        status.observe(self.data, TARGET, {PAIR: "proposed_create"}, now=1400)
        self.assertEqual(status.aggregate(self.data, now=1400)["eligible_since"], 1400)

    def test_failure_breaks_continuity_and_no_zero_filled_backlog(self):
        status.observe(self.data, TARGET, {PAIR: "proposed_create"}, now=1000)
        with patch.object(status.time, "time", return_value=1010):
            status.invalidate(self.data, "failed")
        aggregate = status.aggregate(self.data, now=1010)
        self.assertTrue(aggregate["available"])
        self.assertFalse(aggregate["fresh"])
        self.assertNotIn("counts", aggregate)
        status.observe(self.data, TARGET, {PAIR: "proposed_create"}, now=1060)
        self.assertEqual(status.aggregate(self.data, now=1060)["eligible_since"], 1060)

    def test_verified_candidate_removed_from_backlog_without_reaging_others(self):
        status.observe(
            self.data,
            TARGET,
            {PAIR: "proposed_create", OTHER_PAIR: "proposed_create"},
            now=1000,
        )
        with patch.object(status.time, "time", return_value=1010):
            status.invalidate(self.data, "mutation")
        status.mark_verified(self.data, TARGET, OPERATION, now=1020)
        aggregate = status.aggregate(self.data, now=1020)
        self.assertEqual(aggregate["counts"]["proposed_create"], 1)
        self.assertEqual(aggregate["eligible_since"], 1000)
        self.assertEqual(aggregate["sampled_at"], 1000)
        self.assertEqual(aggregate["counts"]["owned_matching_policy"], 1)

    def test_lifecycle_does_not_backdate_unknown_acknowledgement(self):
        entry = {"operation": OPERATION, "policy_id": str(UUID(int=2))}
        status.record_event(self.data, entry, "verified_at", target=TARGET, now=1000)
        status.record_event(
            self.data, entry, "notice_accepted_at", target=TARGET, now=1010
        )
        status.record_event(
            self.data, entry, "notice_accepted_at", target=TARGET, now=1020
        )
        item = status.lifecycle(self.data, now=1020)[entry["policy_id"]]
        self.assertNotIn("acknowledged_at", item)
        self.assertEqual(item["verified_at"], 1000)
        self.assertEqual(item["notice_accepted_at"], 1010)
        with patch.object(status.time, "time", return_value=1020):
            result = status.private_report(self.data, NAME)
        self.assertEqual(result["lifecycle"], [item])
        self.assertNotIn(entry["policy_id"], json.dumps(result))
        self.assertEqual(status.lifecycle(self.data, now=1020, target="b" * 64), {})

    def test_corrupt_observations_do_not_emit_empty_success(self):
        status.observe(self.data, TARGET, {PAIR: "proposed_create"}, now=1000)
        path = self.data / status.FILE
        value = json.loads(path.read_text())
        for broken in ({"reason": []}, {"complete": False}):
            path.write_text(json.dumps({**value, **broken}))
            self.assertEqual(
                status.aggregate(self.data, now=1000),
                {"available": False, "fresh": False},
            )
        value["rows"][0]["eligible_since"] = "invalid"
        path.write_text(json.dumps(value))
        self.assertEqual(
            status.aggregate(self.data, now=1000),
            {"available": False, "fresh": False},
        )

    def test_scheduler_settings_are_bounded_and_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(status.scheduler_settings(), (False, 600))
        with patch.dict(
            os.environ,
            {
                "YGGFLARE_UNIFI_AUTO_APPLY": "true",
                "YGGFLARE_UNIFI_APPLY_INTERVAL_SECONDS": "3600",
            },
        ):
            self.assertEqual(status.scheduler_settings(), (True, 4140))
        with patch.dict(os.environ, {"YGGFLARE_UNIFI_APPLY_INTERVAL_SECONDS": "bogus"}):
            self.assertIsNone(status.scheduler_settings()[1])
