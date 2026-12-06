import os
import ssl
import subprocess
import threading
import unittest
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPSConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import web
from metrics_auth import MetricsAuth

TOKEN = "fixture-only-" + "x" * 36


class MetricsAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        root = Path(directory.name)
        cls.cert, cls.key, cls.token = (
            root / name for name in ("cert", "key", "token")
        )
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-days",
                "2",
                "-subj",
                "/CN=metrics-fixture",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                str(cls.key),
                "-out",
                str(cls.cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.token.write_text(TOKEN + "\n")
        for path in (cls.token, cls.cert, cls.key):
            path.chmod(0o600)

    @contextmanager
    def config(self):
        with (
            patch.dict(
                os.environ, {"YGGFLARE_METRICS_AUTH_ENABLED": "true"}, clear=True
            ),
            patch("metrics_auth.CERT_FILE", self.cert),
            patch("metrics_auth.KEY_FILE", self.key),
            patch("metrics_auth.TOKEN_FILE", self.token),
        ):
            yield

    @contextmanager
    def server(self, handler, *, secure=True):
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            if secure:
                with self.config():
                    auth = MetricsAuth.from_env(metrics_enabled=True)
                server.metrics_auth = auth
                server.socket = auth.context.wrap_socket(
                    server.socket, server_side=True, do_handshake_on_connect=False
                )
            else:
                server.metrics_separate = True
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                yield server.server_address[1]
            finally:
                server.shutdown()
                thread.join()

    def request(self, port, path, headers=(), *, method="GET", trusted=True):
        context = (
            ssl.create_default_context(cafile=str(self.cert))
            if trusted
            else ssl.create_default_context()
        )
        conn = HTTPSConnection("127.0.0.1", port, timeout=3, context=context)
        try:
            conn.putrequest(method, path)
            for name, value in headers:
                conn.putheader(name, value)
            conn.endheaders()
            result = conn.getresponse()
            return result.status, result.read()
        finally:
            conn.close()

    def test_https_requires_verified_peer_and_exact_bearer_before_rendering(self):
        with patch.object(web, "render_metrics", return_value=b"metric 1\n") as render:
            with self.server(web.MetricsHandler) as port:
                good = ("Authorization", f"Bearer {TOKEN}")
                for headers in (
                    (),
                    (("Authorization", "Bearer invalid"),),
                    (("X-Forwarded-Authorization", f"Bearer {TOKEN}"),),
                    (good, good),
                ):
                    self.assertEqual(
                        self.request(port, "/metrics", headers), (401, b"")
                    )
                with self.assertRaises(ssl.SSLCertVerificationError):
                    self.request(port, "/metrics", (good,), trusted=False)
                self.assertEqual(self.request(port, "/inventory", (good,))[0], 404)
                render.assert_not_called()
                self.assertEqual(
                    self.request(port, "/metrics", (good,)), (200, b"metric 1\n")
                )
                self.assertEqual(
                    self.request(port, "/metrics", (good,), method="HEAD"), (200, b"")
                )

    def test_shared_web_listener_does_not_expose_metrics(self):
        with patch.dict(os.environ, {"YGGFLARE_METRICS_ENABLED": "true"}):
            with self.server(web.Handler, secure=False) as port:
                with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
                    client.request("GET", "/metrics")
                    self.assertEqual(client.getresponse().status, 404)

    def test_authentication_fails_closed_on_missing_or_insecure_files(self):
        with self.config():
            with self.assertRaisesRegex(ValueError, "requires enabled metrics"):
                MetricsAuth.from_env(metrics_enabled=False)
            with patch("metrics_auth.TOKEN_FILE", self.token.with_name("absent")):
                with self.assertRaisesRegex(
                    ValueError, "Invalid private metrics bearer"
                ):
                    MetricsAuth.from_env(metrics_enabled=True)
            with patch("metrics_auth.CERT_FILE", self.cert.with_name("absent")):
                with self.assertRaisesRegex(ValueError, "Invalid metrics TLS"):
                    MetricsAuth.from_env(metrics_enabled=True)
            self.key.chmod(0o644)
            try:
                with self.assertRaisesRegex(ValueError, "Invalid metrics TLS"):
                    MetricsAuth.from_env(metrics_enabled=True)
            finally:
                self.key.chmod(0o600)
