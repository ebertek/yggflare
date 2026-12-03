"""Scoped probe configuration, independent check results and snapshot regressions."""

import json
import os
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import probe_inventory as probes

ENV = {"YGGFLARE_PROBES_ENABLED": "true", "YGGFLARE_LAN_CIDR": "192.168.1.0/24"}
TARGET = {
    "name": "demo",
    "hostname": "demo.invalid",
    "address": "192.168.1.20",
    "port": 443,
    "scheme": "https",
    "checks": ["dns", "tcp", "tls", "http"],
    "expected_statuses": [200, 302],
}


class ProbeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def config(self, target=TARGET):
        (self.root / "probes.json").write_text(
            json.dumps({"version": 1, "targets": [target]})
        )

    def declared_config(self, hosts, targets):
        (self.root / "static-hosts.json").write_text(
            json.dumps({"version": 1, "hosts": hosts})
        )
        (self.root / "probes.json").write_text(
            json.dumps({"version": 1, "targets": targets})
        )

    def test_inventory_probe_reconciles_exact_changed_declaration(self):
        env = {
            **ENV,
            "YGGFLARE_LAN_CIDR": "10.4.20.0/23",
            "YGGFLARE_PROBES_INVENTORY_TARGETS": "true",
        }
        host = {
            "hostname": "demo.ygg.nu",
            "ipv4": "10.4.20.20",
            "ports": [{"port": 443, "protocol": "tcp"}],
        }
        selected = {
            "name": "inventory-demo",
            "hostname": host["hostname"],
            "port": 443,
            "checks": ["tcp"],
        }
        self.declared_config([host], [selected])
        with self.assertRaisesRegex(ValueError, "require opt-in"):
            probes.settings(self.root, ENV)
        with patch.object(probes.socket, "create_connection") as connect:
            result = probes.refresh(self.root, self.root, env)
            connect.assert_called_once_with(("10.4.20.20", 443), timeout=3)
        self.assertEqual(result["items"][0]["target_source"], "static_inventory")
        status = probes.saved(self.root, self.root, env)
        self.assertTrue(status["available"])
        self.assertEqual(status["configured_checks"][0]["address"], "10.4.20.20")
        self.declared_config([{**host, "ipv4": "10.4.20.21"}], [selected])
        self.assertFalse(probes.saved(self.root, self.root, env)["available"])
        with patch.object(probes.socket, "create_connection") as connect:
            probes.refresh(self.root, self.root, env)
            connect.assert_called_once_with(("10.4.20.21", 443), timeout=3)

    def test_inventory_probe_rejects_unproven_endpoints_and_preserves_manual(self):
        env = {
            **ENV,
            "YGGFLARE_LAN_CIDR": "10.4.20.0/23",
            "YGGFLARE_PROBES_INVENTORY_TARGETS": "true",
        }
        host = {
            "hostname": "demo.ygg.nu",
            "ipv4": "10.4.20.20",
            "ports": [{"port": 443, "protocol": "tcp"}],
            "aliases": ["alias.ygg.nu"],
        }
        target = {
            "name": "inventory-demo",
            "hostname": host["hostname"],
            "port": 443,
            "checks": ["tcp"],
        }
        other = {"hostname": "other.ygg.nu", "ipv4": "10.4.20.22"}
        cases = (
            ([host], [{**target, "hostname": "alias.ygg.nu"}]),
            ([host], [{**target, "port": 444}]),
            ([{**host, "retired": True}], [target]),
            ([{**host, "ports": [{"port": 443, "protocol": "udp"}]}], [target]),
            ([host, {**other, "ipv4": host["ipv4"]}], [target]),
            ([host, {**other, "additional_ipv4": [host["ipv4"]]}], [target]),
            ([host], [target, {**target, "name": "duplicate"}]),
        )
        for hosts, targets in cases:
            with (
                self.subTest(hosts=hosts, targets=targets),
                self.assertRaises(ValueError),
            ):
                self.declared_config(hosts, targets)
                probes.settings(self.root, env)
        manual = {
            **target,
            "name": "manual",
            "address": host["ipv4"],
            "checks": ["tls"],
        }
        self.declared_config([host], [target, manual])
        rows = probes.settings(self.root, env)
        self.assertEqual([row["target"] for row in rows], ["manual"])
        self.assertEqual(rows[0]["checks"], ["tls"])
        self.assertNotIn("target_source", rows[0])

    def test_scope_and_fixed_configuration(self):
        self.assertIsNone(probes.settings(self.root, {}))
        self.config()
        target = probes.settings(self.root, ENV)[0]
        self.assertEqual(target["address"], "192.168.1.20")
        for changes in (
            {"address": "8.8.8.8"},
            {"hostname": "bad\r\nHost: x"},
            {"path": "/private"},
            {"port": 0},
            {"checks": ["shell"]},
            {"scheme": "http"},
            {"http_method": "POST"},
            {"http_method": "GET\r\nHost: x"},
            {"http_method": "GET", "checks": ["tcp"]},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.config({**TARGET, **changes})
                probes.settings(self.root, ENV)

    def test_docker_config_mount_is_explicit_and_read_only(self):
        self.config()
        mount = self.root / "mounted.json"
        mount.write_text(
            json.dumps(
                {"version": 1, "targets": [{**TARGET, "address": "192.168.1.21"}]}
            )
        )
        mount.chmod(0o644)
        env = {**ENV, "YGGFLARE_PROBES_CONFIG_FILE": "/yggflare-probes.json"}
        with (
            patch.object(probes, "CONFIG_MOUNT", mount),
            patch.object(
                probes.os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)
            ) as info,
        ):
            self.assertEqual(
                probes.settings(self.root, env)[0]["address"], "192.168.1.21"
            )
            info.return_value = SimpleNamespace(f_flag=0)
            with self.assertRaises(ValueError):
                probes.settings(self.root, env)
            info.return_value = SimpleNamespace(f_flag=os.ST_RDONLY)
            mount.chmod(0o666)
            with self.assertRaises(ValueError):
                probes.settings(self.root, env)
            mount.unlink()
            with self.assertRaises(OSError):
                probes.settings(self.root, env)
            mount.symlink_to(self.root / "probes.json")
            with self.assertRaises(OSError):
                probes.settings(self.root, env)
            with self.assertRaises(ValueError):
                probes.settings(
                    self.root, {**env, "YGGFLARE_PROBES_CONFIG_FILE": "/etc/passwd"}
                )
            self.assertEqual(
                probes.settings(self.root, ENV)[0]["address"], TARGET["address"]
            )

    def test_dns_and_tcp_are_separate(self):
        self.config()
        target = probes.settings(self.root, ENV)[0]
        with patch.object(
            probes.socket,
            "getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.21", 0))
            ],
        ):
            result = probes.probe(target, "dns")
            self.assertEqual(result["status"], "mismatch")
            self.assertFalse(result["expected_address_match"])
        with patch.object(probes.socket, "create_connection") as connect:
            result = probes.probe(target, "tcp")
            self.assertEqual(result["status"], "connected")
            connect.assert_called_once_with(("192.168.1.20", 443), timeout=3)

    def test_tls_invalid_and_http_head_no_redirect(self):
        self.config()
        target = probes.settings(self.root, ENV)[0]
        with (
            patch.object(probes, "connect"),
            patch.object(
                probes, "tls_socket", side_effect=ssl.SSLCertVerificationError("SECRET")
            ),
        ):
            result = probes.probe(target, "tls")
            self.assertFalse(result["tls_verified"])
            self.assertNotIn("SECRET", str(result))
        target["scheme"] = "http"
        with (
            patch.object(probes, "connect") as connect,
            patch.object(probes.http.client, "HTTPResponse") as response,
        ):
            response.return_value.status = 302
            result = probes.probe(target, "http")
            self.assertTrue(result["expected_status_match"])
            self.assertEqual(result["http_status"], 302)
            raw = connect.return_value.__enter__.return_value
            sent = raw.sendall.call_args.args[0]
            self.assertTrue(sent.startswith(b"HEAD / HTTP/1.1\r\n"))
            self.assertNotIn(b"Authorization", sent)
            response.return_value.close.assert_called_once()
            connect.assert_called_once()

    def test_opt_in_get_reads_headers_only_and_invalidates_head_snapshot(self):
        self.config()
        head = probes.settings(self.root, ENV)
        self.config({**TARGET, "http_method": "GET"})
        targets = probes.settings(self.root, ENV)
        self.assertNotEqual(probes.fingerprint(head), probes.fingerprint(targets))
        target = targets[0]
        with (
            patch.object(probes, "connect") as connect,
            patch.object(probes, "tls_socket") as tls,
            patch.object(probes.http.client, "HTTPResponse") as response,
        ):
            response.return_value.status = 200
            result = probes.probe(target, "http")
            self.assertTrue(result["expected_status_match"])
            self.assertEqual(result["http_method"], "GET")
            tls.assert_called_once()
            sent = tls.return_value.sendall.call_args.args[0]
            self.assertTrue(sent.startswith(b"GET / HTTP/1.1\r\n"))
            self.assertNotIn(b"Authorization", sent)
            response.assert_called_once_with(tls.return_value, method="GET")
            response.return_value.read.assert_not_called()
            response.return_value.close.assert_called_once()
            connect.assert_called_once()
        planned = probes.saved(self.root, self.root, ENV)
        self.assertEqual(
            [
                row["http_method"]
                for row in planned["configured_checks"]
                if row["check"] == "http"
            ],
            ["GET"],
        )

    def test_probe_coverage_separates_plan_results_and_expected_status(self):
        from evidence_summary import probe_coverage

        self.config()
        planned = probes.saved(self.root, self.root, ENV)
        self.assertFalse(planned["available"])
        self.assertEqual(len(planned["configured_checks"]), 4)
        self.assertIsNone(
            probe_coverage(planned["configured_checks"], [], False, False)[
                "passed_checks"
            ]
        )
        outcomes = {
            "dns": {"status": "matched", "expected_address_match": True},
            "tcp": {"status": "connected"},
            "tls": {"status": "verified", "tls_verified": True},
            "http": {"status": "response_received", "expected_status_match": False},
        }
        probes.refresh(
            self.root,
            self.root,
            ENV,
            lambda target, check: {
                **{
                    key: target[key]
                    for key in ("target", "hostname", "address", "port", "scheme")
                },
                "check": check,
                **outcomes[check],
            },
        )
        snapshot = probes.saved(self.root, self.root, ENV)
        summary = probe_coverage(
            snapshot["configured_checks"], snapshot["items"], True, True
        )
        self.assertEqual(summary["passed_checks"], 3)
        self.assertEqual(summary["failed_checks"], 1)
        self.assertEqual(summary["configured_checks"], 4)
        document = json.loads((self.root / "probe-view.json").read_text())
        document["items"].pop()
        (self.root / "probe-view.json").write_text(json.dumps(document))
        self.assertFalse(probes.saved(self.root, self.root, ENV)["available"])

    def test_failed_collection_retains_last_good_and_invalidates_changed_config(self):
        self.config()
        probes.refresh(
            self.root,
            self.root,
            ENV,
            lambda target, check: {
                **{
                    key: target[key]
                    for key in ("target", "hostname", "address", "port", "scheme")
                },
                "check": check,
                "status": "check_failed",
            },
        )
        original = probes.saved(self.root, self.root, ENV)
        self.assertTrue(original["fresh"])
        self.assertEqual(len(original["items"]), 4)

        def fail(*args):
            raise ValueError("SECRET")

        with self.assertRaises(ValueError):
            probes.refresh(self.root, self.root, ENV, fail)
        after = probes.saved(self.root, self.root, ENV)
        self.assertEqual(after["items"], original["items"])
        self.assertFalse(after["fresh"])
        self.config({**TARGET, "address": "192.168.1.22"})
        self.assertFalse(probes.saved(self.root, self.root, ENV)["available"])
