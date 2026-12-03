"""Offline canonical selection and direct DNS verification checks."""

import ipaddress
import unittest
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
from unifi_dns import CANONICAL_TAG, plan
from unifi_dns_verify import query, query_with_ttl, verify

LAN = ipaddress.IPv4Network("192.168.10.0/24")
GATEWAY = "192.168.10.1"
ZONE = "example.invalid"
IP = "192.168.10.2"


def record(label, *, tagged=False, proxied=False):
    return {
        "name": f"{label}.{ZONE}",
        "type": "A",
        "content": IP,
        "proxied": proxied,
        "tags": [CANONICAL_TAG] if tagged else [],
    }


class UniFiDNSVerificationTests(unittest.TestCase):
    def test_canonical_selection_is_explicit_and_order_independent(self):
        for records, status, name in (
            ([record("b")], "unique", f"b.{ZONE}"),
            ([record("a"), record("b")], "ambiguous", None),
            ([record("a"), record("b", tagged=True)], "cloudflare_tag", f"b.{ZONE}"),
            (
                [record("a", tagged=True), record("b", tagged=True)],
                "conflicting_tags",
                None,
            ),
            (
                [record("a", proxied=True), record("b", tagged=True)],
                "ineligible_alias",
                None,
            ),
        ):
            with self.subTest(status=status):
                result = plan(records, [], ZONE, LAN)
                reverse = result["reverse_expectations"]
                self.assertEqual(
                    reverse,
                    plan(list(reversed(records)), [], ZONE, LAN)[
                        "reverse_expectations"
                    ],
                )
                self.assertEqual(reverse[0]["canonical_hostname"], name)
                self.assertEqual(reverse[0]["selection"], status)

    def test_queries_each_alias_and_deduplicates_ptr(self):
        desired = plan([record("a"), record("b", tagged=True)], [], ZONE, LAN)

        def request(gateway, name, kind):
            self.assertEqual(gateway, GATEWAY)
            if kind == "PTR":
                self.assertEqual(name, "2.10.168.192.in-addr.arpa.")
                return "answered", [f"b.{ZONE}."]
            return "answered", [IP] if name == f"b.{ZONE}." else [IP, GATEWAY]

        report = verify(desired, GATEWAY, request=request)
        self.assertEqual(report["counts"], {"matched": 2, "mismatch": 1})
        self.assertEqual(
            verify(desired, GATEWAY, f"B.{ZONE}.", request)["counts"], {"matched": 2}
        )
        with self.assertRaises(ValueError):
            verify(desired, GATEWAY, "outside.invalid", request)

    def test_distinguishes_dns_protocol_outcomes(self):
        def response(req, gateway, **kwargs):
            self.assertEqual(gateway, GATEWAY)
            return dns.message.make_response(req), False

        name = f"b.{ZONE}."
        with patch("dns.query.udp_with_fallback", side_effect=response):
            self.assertEqual(query(GATEWAY, name, "A"), ("nodata", []))

        def unexpected(req, gateway, **kwargs):
            reply, _ = response(req, gateway, **kwargs)
            reply.answer.append(
                dns.rrset.from_text(name, 60, "IN", "CNAME", "else.invalid.")
            )
            return reply, False

        with patch("dns.query.udp_with_fallback", side_effect=unexpected):
            self.assertEqual(query(GATEWAY, name, "A"), ("unexpected_answer", []))

        with patch("dns.query.udp_with_fallback", side_effect=dns.exception.Timeout):
            self.assertEqual(query(GATEWAY, name, "A"), ("timeout", []))

    def test_transport_and_protocol_failures_are_distinct(self):
        name = f"b.{ZONE}."
        for failure, expected in (
            (OSError("private transport detail"), "transport_error"),
            (dns.exception.FormError("private protocol detail"), "query_error"),
        ):
            with (
                self.subTest(expected=expected),
                patch("dns.query.udp_with_fallback", side_effect=failure),
            ):
                self.assertEqual(query(GATEWAY, name, "A"), (expected, []))

    def test_exact_reply_includes_observed_ttl(self):
        name = f"b.{ZONE}."

        def answer(req, gateway, **kwargs):
            reply = dns.message.make_response(req)
            reply.answer.append(dns.rrset.from_text(name, 93, "IN", "A", IP))
            return reply, False

        with patch("dns.query.udp_with_fallback", side_effect=answer):
            self.assertEqual(query_with_ttl(GATEWAY, name, "A"), ("answered", [IP], 93))

    def test_servfail_without_answers_is_distinct_from_unexpected_reply(self):
        name = f"b.{ZONE}."

        def reply_with_error(req, gateway, **kwargs):
            reply = dns.message.make_response(req)
            reply.set_rcode(dns.rcode.SERVFAIL)
            return reply, False

        with patch("dns.query.udp_with_fallback", side_effect=reply_with_error):
            self.assertEqual(query(GATEWAY, name, "A"), ("servfail", []))

        def contradictory_reply(req, gateway, **kwargs):
            reply, fallback = reply_with_error(req, gateway, **kwargs)
            reply.answer.append(dns.rrset.from_text(name, 60, "IN", "A", IP))
            return reply, fallback

        with patch("dns.query.udp_with_fallback", side_effect=contradictory_reply):
            self.assertEqual(query(GATEWAY, name, "A"), ("unexpected_answer", []))

    def test_matching_record_with_unexpected_answer_cannot_verify(self):
        name = f"b.{ZONE}."
        for owner, rdclass, rdtype, value in (
            ("other.invalid.", "IN", "A", IP),
            (name, "CH", "TXT", '"unrelated"'),
            (name, "IN", "CNAME", "other.invalid."),
        ):
            with self.subTest(owner=owner, rdclass=rdclass, rdtype=rdtype):

                def answer(req, gateway, **kwargs):
                    reply = dns.message.make_response(req)
                    reply.answer.append(dns.rrset.from_text(name, 60, "IN", "A", IP))
                    reply.answer.append(
                        dns.rrset.from_text(owner, 60, rdclass, rdtype, value)
                    )
                    return reply, False

                with patch("dns.query.udp_with_fallback", side_effect=answer):
                    self.assertEqual(
                        query(GATEWAY, name, "A"), ("unexpected_answer", [])
                    )

    def test_truncated_or_mismatched_response_cannot_verify(self):
        name = f"b.{ZONE}."
        for fault in ("truncated", "wrong_id", "wrong_question"):
            with self.subTest(fault=fault):

                def answer(req, gateway, **kwargs):
                    reply = dns.message.make_response(req)
                    reply.answer.append(dns.rrset.from_text(name, 60, "IN", "A", IP))
                    if fault == "truncated":
                        reply.flags |= dns.flags.TC
                    elif fault == "wrong_id":
                        reply.id = (req.id + 1) % 65536
                    else:
                        reply.question = []
                    return reply, False

                with patch("dns.query.udp_with_fallback", side_effect=answer):
                    self.assertEqual(
                        query(GATEWAY, name, "A"), ("unexpected_answer", [])
                    )

    def test_nxdomain_with_cname_is_not_absence(self):
        name = f"b.{ZONE}."

        def reply_with_alias(req, gateway, **kwargs):
            reply = dns.message.make_response(req)
            reply.set_rcode(dns.rcode.NXDOMAIN)
            reply.answer.append(
                dns.rrset.from_text(name, 60, "IN", "CNAME", "else.invalid.")
            )
            return reply, False

        with patch("dns.query.udp_with_fallback", side_effect=reply_with_alias):
            self.assertEqual(query(GATEWAY, name, "A"), ("unexpected_answer", []))
