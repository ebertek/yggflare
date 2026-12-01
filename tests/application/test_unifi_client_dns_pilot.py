"""Client DNS compatibility pilots never intentionally alter DNS values."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from unifi_client_dns_pilot import (
    ENABLE_STATE,
    STATE,
    PilotError,
    acknowledgement_kind,
    put_same_value,
    enable_preview,
    run,
    run_enable,
    settings_digest,
)

NAME = "device.example.net"
ADDRESS = "192.168.10.8"
IDENTIFIER = "12345678-1234-1234-1234-123456789abc"
APPROVAL = "a" * 64


class ClientDNSPilotTests(unittest.TestCase):
    def setUp(self):
        self.live = SimpleNamespace(target="b" * 64, key="test-key", config=(), site="")
        self.report = {
            "hostname": NAME,
            "address": ADDRESS,
            "fingerprint": APPROVAL,
            "settings_digest": "c" * 64,
            "payload": {"local_dns_record": NAME, "local_dns_record_enabled": True},
        }
        self.inputs = self.live, self.report, IDENTIFIER

    def test_digest_ignores_telemetry_not_reservation(self):
        row = {"fixed_ip": ADDRESS, "last_seen": 1}
        self.assertEqual(settings_digest(row), settings_digest({**row, "last_seen": 2}))
        self.assertNotEqual(
            settings_digest(row), settings_digest({**row, "fixed_ip": "192.168.10.9"})
        )

    def test_put_uses_only_dns_fields(self):
        acknowledgement = {
            "_id": IDENTIFIER,
            "local_dns_record": NAME,
            "local_dns_record_enabled": True,
            "use_fixedip": True,
            "fixed_ip": ADDRESS,
        }
        with (
            patch(
                "unifi_client_dns_pilot.client_configuration_path",
                return_value="/proxy/network/api/s/default/rest/user",
            ),
            patch("unifi_client_dns_pilot.connection") as connection,
            patch(
                "unifi_client_dns_pilot.response_json",
                return_value={"meta": {"rc": "ok"}, "data": [acknowledgement]},
            ),
        ):
            connection.return_value.getresponse.return_value.status = 200
            self.assertEqual(put_same_value(self.live, self.report, IDENTIFIER), "full")
        request = connection.return_value.request
        self.assertEqual(request.call_args.args[0], "PUT")
        self.assertTrue(request.call_args.args[1].endswith("/" + IDENTIFIER))
        self.assertEqual(
            json.loads(request.call_args.kwargs["body"]), self.report["payload"]
        )
        connection.return_value.close.assert_called_once()

    def test_sparse_success_acknowledgements(self):
        for rows, expected in (
            ([], "empty"),
            ([{}], "partial"),
            ([{"_id": IDENTIFIER}], "partial"),
            ([{"local_dns_record": NAME}], "partial"),
        ):
            with self.subTest(rows=rows):
                self.assertEqual(
                    acknowledgement_kind(rows, self.report, IDENTIFIER), expected
                )

    def test_acknowledgement_conflicts_fail_closed(self):
        for rows in (
            [{"_id": "other"}],
            [{"id": "other"}],
            [{"local_dns_record": "other.test"}],
            [{"local_dns_record_enabled": False}],
            [{"use_fixedip": 1}],
            [{"fixed_ip": "192.168.10.9"}],
            [{}, {}],
        ):
            with self.subTest(rows=rows), self.assertRaises(PilotError):
                acknowledgement_kind(rows, self.report, IDENTIFIER)

    def test_http_status_is_reported_without_response_body(self):
        with (
            patch(
                "unifi_client_dns_pilot.client_configuration_path",
                return_value="/proxy/network/api/s/default/rest/user",
            ),
            patch("unifi_client_dns_pilot.connection") as connection,
            self.assertRaisesRegex(PilotError, "HTTP 403"),
        ):
            response = connection.return_value.getresponse.return_value
            response.status = 403
            put_same_value(self.live, self.report, IDENTIFIER)
        response.read.assert_not_called()
        connection.return_value.close.assert_called_once()

    def test_journal_before_put_and_verify(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "unifi_client_dns_pilot.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch("unifi_client_dns_pilot.load_pilot", return_value=self.inputs),
            patch(
                "unifi_client_dns_pilot.load_ledger",
                return_value={"pending": None, "owned": []},
            ),
            patch("unifi_client_dns_pilot.put_same_value") as put,
        ):
            data = Path(folder)

            def inspect_pending(*args):
                self.assertEqual(
                    json.loads((data / STATE).read_text())["status"], "pending"
                )
                return "empty"

            put.side_effect = inspect_pending
            stages = []
            run(data, NAME, APPROVAL, on_stage=stages.append)
            state = json.loads((data / STATE).read_text())
            self.assertEqual(state["status"], "verified")
            self.assertEqual(state["stage"], "verified")
            self.assertEqual(state["acknowledgement"], "empty")
            self.assertIn("put_request_or_acknowledgement", stages)
            self.assertIn("post_write_verification", stages)
            put.assert_called_once()

    def test_uncertain_write_not_replayed(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "unifi_client_dns_pilot.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch("unifi_client_dns_pilot.load_pilot", return_value=self.inputs),
            patch(
                "unifi_client_dns_pilot.load_ledger",
                return_value={"pending": None, "owned": []},
            ),
            patch("unifi_client_dns_pilot.put_same_value", side_effect=OSError) as put,
        ):
            data = Path(folder)
            with self.assertRaises(OSError):
                run(data, NAME, APPROVAL)
            with self.assertRaises(ValueError):
                run(data, NAME, APPROVAL)
            put.assert_called_once()

    def test_acknowledged_but_unverified_is_not_replayed(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "unifi_client_dns_pilot.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_pilot.load_pilot",
                side_effect=[self.inputs, OSError("private diagnostic")],
            ),
            patch(
                "unifi_client_dns_pilot.load_ledger",
                return_value={"pending": None, "owned": []},
            ),
            patch(
                "unifi_client_dns_pilot.put_same_value", return_value="partial"
            ) as put,
        ):
            data = Path(folder)
            with self.assertRaises(OSError):
                run(data, NAME, APPROVAL)
            state = json.loads((data / STATE).read_text())
            self.assertEqual(state["status"], "pending")
            self.assertEqual(state["stage"], "acknowledged")
            self.assertEqual(state["acknowledgement"], "partial")
            with self.assertRaises(PilotError):
                run(data, NAME, APPROVAL)
            put.assert_called_once()

    def test_stale_approval_does_not_write(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "unifi_client_dns_pilot.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch("unifi_client_dns_pilot.load_pilot", return_value=self.inputs),
            patch(
                "unifi_client_dns_pilot.load_ledger",
                return_value={"pending": None, "owned": []},
            ),
            patch("unifi_client_dns_pilot.put_same_value") as put,
            self.assertRaises(ValueError),
        ):
            run(Path(folder), NAME, "d" * 64)
        put.assert_not_called()

    def test_enable_requires_verified_same_client_pilot(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch("unifi_client_dns_pilot.load_pilot", return_value=self.inputs),
            self.assertRaises(PilotError),
        ):
            enable_preview(Path(folder), NAME)

    def test_enable_journals_and_checks_expected_state(self):
        report = {
            **self.report,
            "compatibility_fingerprint": "e" * 64,
            "expected_settings_digest": "f" * 64,
        }
        after = {**self.report, "settings_digest": "f" * 64}
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "unifi_client_dns_pilot.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_pilot.enable_preview",
                return_value=(self.live, report, IDENTIFIER),
            ),
            patch(
                "unifi_client_dns_pilot.load_pilot",
                return_value=(self.live, after, IDENTIFIER),
            ),
            patch(
                "unifi_client_dns_pilot.put_same_value", return_value="empty"
            ) as put,
        ):
            data = Path(folder)
            run_enable(data, NAME, APPROVAL)
            state = json.loads((data / ENABLE_STATE).read_text())
            self.assertEqual(state["status"], "verified")
            self.assertEqual(state["acknowledgement"], "empty")
            put.assert_called_once()

    def test_enable_unchanged_state_not_verified(self):
        report = {
            **self.report,
            "compatibility_fingerprint": "e" * 64,
            "expected_settings_digest": "f" * 64,
        }
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "unifi_client_dns_pilot.getenv",
                return_value="/run/secrets/unifi_api_key",
            ),
            patch(
                "unifi_client_dns_pilot.enable_preview",
                return_value=(self.live, report, IDENTIFIER),
            ),
            patch("unifi_client_dns_pilot.load_pilot", return_value=self.inputs),
            patch(
                "unifi_client_dns_pilot.put_same_value", return_value="empty"
            ),
        ):
            data = Path(folder)
            with self.assertRaises(PilotError):
                run_enable(data, NAME, APPROVAL)
            state = json.loads((data / ENABLE_STATE).read_text())
            self.assertEqual(state["status"], "pending")
            self.assertEqual(state["stage"], "acknowledged")
