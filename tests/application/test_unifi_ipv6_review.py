"""Offline IPv6 migration assessment and scope checks."""

import io
import ipaddress
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cli
import dns.message
import dns.rrset
import metrics
import web
from job_status import UNIFI_IPV6_JOB, write_jobs
from mcp_server import InventoryTools, enabled_tools
from unifi_dns_verify import query
from unifi_ipv6_review import (
    compare,
    main,
    network_settings,
    parse_ra,
    run,
    sample_ra,
    scopes,
)
from unifi_ipv6_status import FILENAME, FRESH_SECONDS, save_assessment, saved

ZONE = "example.invalid"
PREFIX = ipaddress.IPv6Network("fd00:1234::/64")
IP = "fd00:1234::20"
NAME = f"host.{ZONE}"


def record(name=NAME, address=IP, **extra):
    return {"name": name, "type": "AAAA", "content": address, "proxied": False, **extra}


class IPv6AssuranceTests(unittest.TestCase):
    def setUp(self):
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.started = int(time.time())
        self.report = {
            "scopes": [str(PREFIX)],
            "networks": [{"status": "reported", "network_id": "private-network"}],
            "dns": {
                "replies": [
                    {"type": "AAAA", "status": "matched", "name": NAME},
                    {"type": "PTR", "status": "timeout", "name": IP},
                ]
            },
            "router_advertisements": {
                "status": "sampled",
                "interfaces": [
                    {
                        "status": "no_reply",
                        "interface": "private-interface",
                        "routers": [],
                    },
                    {
                        "status": "observed",
                        "routers": [
                            {"rdnss": [{"scope": "outside_scope", "address": IP}]}
                        ],
                    },
                ],
            },
        }

    def test_partial_assessment_uses_same_read_only_views(self):
        with (
            patch("sys.argv", ["unifi_ipv6_review", "--save-summary"]),
            patch("unifi_ipv6_review.run", return_value=self.report) as collect,
            patch("unifi_ipv6_review.Path", return_value=self.data),
            patch("unifi_ipv6_review.time.time", return_value=self.started),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(main(), 0)
        collect.assert_called_once_with(require_scope=True)
        self.assertNotIn(NAME, output.getvalue())
        document = (self.data / FILENAME).read_text()
        for value in (str(PREFIX), IP, NAME, "private-network", "private-interface"):
            self.assertNotIn(value, document)
        write_jobs(
            self.data,
            {"version": 1, "jobs": {UNIFI_IPV6_JOB: {"status": "failed"}}},
        )
        status = saved(self.data, now=self.started)
        self.assertTrue(status["fresh"])
        self.assertFalse(status["complete"])
        self.assertEqual(status["last_collection"], "failed")
        self.assertEqual(status["dhcpv6_dns_delivery"], "not_observed")
        self.assertEqual(status["counts"]["ra_interfaces"]["no_reply"], 1)
        self.assertEqual(status["counts"]["rdnss_observations"]["outside_scope"], 1)
        with patch("unifi_ipv6_status.saved", return_value=status):
            self.assertEqual(InventoryTools().get_unifi_ipv6_status(), status)
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(cli.main(["unifi", "ipv6-status", "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue()), status)
            self.assertIn(
                "outside_scope", web.render("unifi", {}, {"view": ["ipv6-status"]})
            )
        sample = metrics.render(
            self.data, self.data, now=self.started + FRESH_SECONDS + 1
        ).decode()
        self.assertIn("yggflare_unifi_ipv6_fresh 0", sample)
        self.assertIn("yggflare_unifi_ipv6_aaaa_matched 1", sample)
        self.assertIn("yggflare_unifi_ipv6_ptr_unavailable 1", sample)
        self.assertNotIn(IP, sample)
        tool = "get_unifi_ipv6_status"
        for groups in ("unifi", "unifi,inventory", "unifi,cloudflare"):
            self.assertNotIn(tool, enabled_tools({"YGGFLARE_MCP_TOOL_GROUPS": groups}))
        self.assertIn(
            tool,
            enabled_tools({"YGGFLARE_MCP_TOOL_GROUPS": "unifi,inventory,cloudflare"}),
        )

    def test_failed_collection_preserves_summary_and_invalid_counts_are_omitted(self):
        self.report["router_advertisements"] = {"status": "disabled", "interfaces": []}
        save_assessment(self.data, self.report, self.started)
        path = self.data / FILENAME
        previous = path.read_text()
        with (
            patch("sys.argv", ["unifi_ipv6_review", "--save-summary"]),
            patch("unifi_ipv6_review.run", side_effect=ValueError("private secret")),
            redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(main(), 2)
        self.assertEqual(path.read_text(), previous)
        self.assertNotIn("private secret", errors.getvalue())
        self.assertNotIn("ra_interfaces", saved(self.data)["counts"])
        document = json.loads(previous)
        document["counts"]["aaaa"]["matched"] = True
        path.write_text(json.dumps(document))
        self.assertFalse(saved(self.data)["available"])
        sample = metrics.render(self.data, self.data).decode()
        self.assertIn("yggflare_unifi_ipv6_available 0", sample)
        self.assertNotIn("yggflare_unifi_ipv6_aaaa_matched ", sample)

    def test_periodic_scope_is_required_before_api_calls(self):
        with (
            patch.dict(os.environ, {"YGGFLARE_DISCOVERY_IPV6_CIDRS": ""}),
            patch("unifi_ipv6_review.load_live") as live,
            self.assertRaisesRegex(ValueError, "explicit discovery scope"),
        ):
            run(require_scope=True)
        live.assert_not_called()


class IPv6ReviewTests(unittest.TestCase):
    def test_dual_stack_and_aaaa_ptr_queries(self):
        def request(gateway, name, kind):
            self.assertEqual(gateway, "192.168.10.1")
            return ("answered", [IP]) if kind == "AAAA" else ("answered", [NAME + "."])

        report = compare(
            [record(), {"name": NAME, "type": "A", "content": "192.168.10.20"}],
            [
                {
                    "type": "AAAA_RECORD",
                    "domain": NAME,
                    "enabled": True,
                    "ipv6Address": IP,
                }
            ],
            ZONE,
            [PREFIX],
            "192.168.10.1",
            request,
        )
        self.assertEqual(report["counts"], {"matched": 2})
        self.assertEqual(report["records"][0]["policy_status"], "matched")

    def test_shared_addresses_need_explicit_tag(self):
        alias = f"alias.{ZONE}"
        for tags, expected in (
            ([], None),
            ("not-a-list-yggflare:canonical", None),
            (42, None),
            (["yggflare:canonical"], [NAME + "."]),
        ):
            result = compare(
                [record(tags=tags), record(alias)],
                [],
                ZONE,
                [PREFIX],
                "192.168.10.1",
                lambda gateway, name, kind: (
                    "answered",
                    [IP] if kind == "AAAA" else [NAME + "."],
                ),
            )
            ptr = next(row for row in result["replies"] if row["type"] == "PTR")
            self.assertEqual(ptr["expected"], expected)

    def test_outside_and_proxied_addresses_are_never_queried(self):
        with patch("unifi_ipv6_review.query") as request:
            report = compare(
                [record(address="fd00:9999::1"), record(f"proxy.{ZONE}", proxied=True)],
                [],
                ZONE,
                [PREFIX],
                "192.168.10.1",
                request,
            )
            request.assert_not_called()
        self.assertEqual(report["replies"], [])
        self.assertEqual(
            report["record_counts"],
            {"ambiguous_or_ineligible": 1, "outside_configured_scope": 1},
        )

    def test_aaaa_wire_reply_parser(self):
        def answer(request, gateway, **kwargs):
            reply = dns.message.make_response(request)
            reply.answer.append(dns.rrset.from_text(NAME + ".", 300, "IN", "AAAA", IP))
            return reply, False

        with patch("dns.query.udp_with_fallback", side_effect=answer):
            self.assertEqual(
                query("192.168.10.1", NAME + ".", "AAAA"), ("answered", [IP])
            )

    def test_network_config_is_not_dhcpv6_delivery(self):
        result = network_settings(
            {
                "ipv6Configuration": {
                    "interfaceType": "STATIC",
                    "clientAddressAssignment": {
                        "slaacEnabled": True,
                        "dhcpConfiguration": {},
                    },
                    "routerAdvertisement": {"priority": "HIGH"},
                    "dnsServerIpAddressesOverride": [IP],
                }
            }
        )
        self.assertEqual(result["dns_selection"], "explicit")
        self.assertEqual(result["dns_overrides"], [IP])
        self.assertTrue(result["dhcpv6_configured"])
        self.assertEqual(result["dhcpv6_dns_delivery"], "not_observed")
        self.assertEqual(network_settings({})["status"], "not_reported")
        self.assertEqual(
            network_settings({"ipv6Configuration": {}})["dns_selection"], "unknown"
        )

    def test_ra_reports_external_and_link_local_without_probing(self):
        raw = (
            "Stateful address conf.: No\nStateful other conf.: Yes\n"
            "Recursive DNS server: fe80::1\nRecursive DNS server: 2001:4860:4860::8888\n"
            "DNS server lifetime: 600 (0x258) seconds\nfrom fe80::2\n"
        )
        row = parse_ra(raw, [PREFIX])[0]
        self.assertFalse(row["managed"])
        self.assertTrue(row["other"])
        self.assertEqual(
            [item["scope"] for item in row["rdnss"]], ["link_local", "outside_scope"]
        )
        self.assertEqual(row["rdnss"][0]["lifetime_seconds"], 600)
        self.assertEqual(parse_ra(raw.split("from ")[0], [PREFIX]), [])

    def test_ra_no_reply_distinct_from_disabled_and_scope_validation(self):
        with patch("subprocess.run") as execute:
            execute.return_value.returncode = 2
            result = sample_ra(
                {
                    "YGGFLARE_DISCOVERY_RA": "true",
                    "YGGFLARE_DISCOVERY_INTERFACES": "eth0",
                },
                [PREFIX],
                execute,
            )
            self.assertEqual(result["interfaces"][0]["status"], "no_reply")
            self.assertEqual(sample_ra({}, [], execute)["status"], "disabled")
            execute.assert_called_once()
        with self.assertRaises(ValueError):
            scopes({"YGGFLARE_DISCOVERY_IPV6_CIDRS": "fd00::/48"})
