"""Simulated Cloudflare input withdrawal preserves live DNS and ownership."""

import ipaddress
import unittest
from dataclasses import replace
from unittest.mock import patch

import cli
import unifi_cloudflare_cutover as cutover
from unifi_dns import CANONICAL_TAG, plan
from unifi_reconcile_plan import LiveInputs, policy_fingerprint

LAN = ipaddress.IPv4Network("10.4.20.0/23")
ZONE = "ygg.nu"
NAME = "device.ygg.nu"
ALIAS = "alias.ygg.nu"
ADDRESS = "10.4.20.20"
POLICIES = [
    {
        "id": "policy",
        "type": "A_RECORD",
        "domain": NAME,
        "ipv4Address": ADDRESS,
        "enabled": True,
    }
]
PRIMARY = {
    "id": "1" * 32,
    "type": "A",
    "name": NAME,
    "content": ADDRESS,
    "proxied": False,
    "tags": [CANONICAL_TAG],
}


def live(records, policies=POLICIES):
    return LiveInputs(
        ("10.4.20.1",),
        "site",
        "private-key",
        "private-token",
        "target",
        policy_fingerprint(policies),
        "inputs",
        plan(records, policies, ZONE, LAN),
        tuple(records),
    )


def observe(_gateway, _name, kind):
    return "answered", [ADDRESS if kind == "A" else NAME + "."]


class CutoverReviewTest(unittest.TestCase):
    def test_removing_the_source_hides_the_name_despite_live_policy_and_dns(self):
        result = cutover.review(
            live([PRIMARY]),
            NAME,
            POLICIES,
            [{"hostname": NAME}],
            [],
            {(NAME, ADDRESS)},
            observe=observe,
        )
        self.assertEqual(result["declaration"], "static_inventory")
        self.assertEqual(result["current_policy_status"], "matched")
        self.assertEqual(result["gateway_forward"], "matched")
        self.assertEqual(result["gateway_reverse"], "matched")
        self.assertEqual(result["simulated_reverse_expectation"]["selection"], "absent")
        self.assertFalse(result["simulated_planner_has_hostname"])
        self.assertFalse(result["resolver_independence_verified"])

    def test_shared_alias_changes_canonical_selection_and_preserves_dependencies(self):
        alias = {**PRIMARY, "id": "2" * 32, "name": ALIAS, "tags": []}
        wildcard = {
            **PRIMARY,
            "id": "3" * 32,
            "name": "*.ygg.nu",
            "content": "10.4.20.19",
        }
        retained = [{"hostname": ALIAS, "type": "CNAME", "content": NAME + "."}]
        result = cutover.review(
            live([PRIMARY, alias, wildcard]),
            NAME,
            POLICIES,
            [],
            retained,
            {(NAME, ADDRESS)},
            observe=observe,
        )
        self.assertEqual(result["declaration"], "compose")
        self.assertEqual(
            result["current_reverse_expectation"]["selection"], "cloudflare_tag"
        )
        self.assertEqual(
            result["current_reverse_expectation"]["canonical_hostname"], NAME
        )
        self.assertEqual(
            result["simulated_reverse_expectation"]["canonical_hostname"], ALIAS
        )
        self.assertEqual(result["retained_dns_references"], 1)
        self.assertEqual(result["other_internal_record_references"], 2)

    def test_rejects_noncanonical_hostname_ambiguous_proxy_and_policy_drift(self):
        for selected, records, policies in (
            (NAME.upper(), [PRIMARY], POLICIES),
            (NAME, [PRIMARY, {**PRIMARY, "id": "2" * 32}], POLICIES),
            (NAME, [{**PRIMARY, "proxied": True}], POLICIES),
            (NAME, [PRIMARY], []),
        ):
            with (
                self.subTest(selected=selected, records=records),
                patch("test_unifi_cloudflare_cutover.observe") as query,
            ):
                with self.assertRaises(ValueError):
                    cutover.review(
                        live(records), selected, policies, [], [], set(), observe=query
                    )
                query.assert_not_called()

    def test_run_refuses_results_when_live_source_changes(self):
        first = live([PRIMARY])
        with (
            patch.object(
                cutover,
                "load_live",
                side_effect=[first, replace(first, inputs="drift")],
            ),
            patch.object(cutover, "all_rows", return_value=POLICIES),
            patch.object(cutover, "load_inventory_entries", return_value=[]),
            patch.object(cutover, "load_retained_dns", return_value=[]),
            patch.object(cutover, "automatic_targets", return_value=set()),
            patch.object(cutover, "review", return_value={}),
            self.assertRaisesRegex(ValueError, "evidence changed"),
        ):
            cutover.run(NAME)

    def test_cli_dispatches_exact_hostname(self):
        with patch.object(cli.subprocess, "run") as child:
            child.return_value.returncode = 0
            self.assertEqual(
                cli.main(["unifi", "cloudflare-cutover-review", NAME, "--json"]), 0
            )
        self.assertEqual(
            child.call_args.args[0][-4:],
            ["/app/unifi_cloudflare_cutover.py", "--json", "--", NAME],
        )
