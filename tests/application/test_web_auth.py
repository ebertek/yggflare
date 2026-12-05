import os
import re
import threading
import unittest
from contextlib import contextmanager
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlencode

import web
from web_auth import (
    ATTEMPT_WINDOW,
    CHALLENGE_COOKIE,
    HASHER,
    MAX_PEER_ATTEMPTS,
    SESSION_COOKIE,
    SESSION_SECONDS,
    WebAuth,
    https_origin,
    local_target,
)

ORIGIN = "https://inventory.example.test"
PASSWORD = "fixture-only application password"


@contextmanager
def http_server(handler, auth=None, *, ipv6=False):
    if ipv6:
        server = web.IPv6ThreadingHTTPServer(("::1", 0), handler)
    else:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.web_auth = auth
    with server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        connection = HTTPConnection(*server.server_address[:2], timeout=3)
        try:
            yield connection
        finally:
            connection.close()
            server.shutdown()
            thread.join(3)


class WebAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = HASHER.hash(PASSWORD)

    def setUp(self):
        self.now = 10
        self.auth = WebAuth([ORIGIN], self.password_hash, clock=lambda: self.now)
        self.cookies = {}

    def send(self, connection, method, path, *, form=None, headers=None):
        request_headers = {"Host": ORIGIN.removeprefix("https://")}
        if self.cookies:
            request_headers["Cookie"] = "; ".join(
                f"{key}={value}" for key, value in self.cookies.items()
            )
        body = None
        if form is not None:
            request_headers["Origin"] = ORIGIN
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form)
        request_headers.update(headers or {})
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        content = response.read().decode()
        for key, value in response.getheaders():
            if key.lower() == "set-cookie":
                for name, morsel in SimpleCookie(value).items():
                    if morsel["max-age"] == "0":
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = morsel.value
        return response, content

    def sign_in(self, connection, target="/", password=PASSWORD, headers=None):
        self.send(connection, "GET", "/login")
        return self.send(
            connection,
            "POST",
            "/login",
            form={
                "csrf": self.cookies[CHALLENGE_COOKIE],
                "next": target,
                "password": password,
            },
            headers=headers,
        )

    def test_native_login_gates_pages_and_exports_before_loading_data(self):
        with patch.object(web, "model", return_value={"hosts": []}) as model:
            with http_server(web.Handler, self.auth) as connection:
                for path in (
                    "/",
                    "/unifi",
                    "/operations",
                    "/api/inventory.json",
                    "/api/inventory.csv",
                    "/new-route",
                ):
                    for method in ("GET", "HEAD"):
                        response, body = self.send(connection, method, path)
                        self.assertEqual(response.status, 303)
                        self.assertTrue(
                            response.getheader("Location").startswith("/login?")
                        )
                        self.assertEqual(body, "")
                model.assert_not_called()
                response, body = self.sign_in(connection, "/api/inventory.json?x=y")
                self.assertEqual(
                    response.getheader("Location"), "/api/inventory.json?x=y"
                )
                self.assertEqual(body, "")
                cookies = [
                    value for key, value in response.getheaders() if key == "Set-Cookie"
                ]
                self.assertTrue(
                    all(
                        "Secure; HttpOnly; SameSite=Strict" in value
                        for value in cookies
                    )
                )
                response, body = self.send(connection, "GET", "/api/inventory.json")
                self.assertEqual((response.status, body), (200, "[]"))
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                model.assert_called_once()

    def test_logout_requires_csrf_and_revokes_original_token(self):
        with http_server(web.Handler, self.auth) as connection:
            self.sign_in(connection)
            token = self.cookies[SESSION_COOKIE]
            with patch.object(
                web,
                "model",
                return_value={"hosts": [], "scanned_at": "", "warnings": []},
            ):
                response, body = self.send(connection, "GET", "/inventory")
            self.assertEqual(response.status, 200)
            csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
            response, _ = self.send(
                connection, "POST", "/logout", form={"csrf": "wrong"}
            )
            self.assertEqual(response.status, 403)
            response, _ = self.send(connection, "POST", "/logout", form={"csrf": csrf})
            self.assertEqual(response.status, 303)
            response, _ = self.send(
                connection,
                "GET",
                "/",
                headers={"Cookie": f"{SESSION_COOKIE}={token}"},
            )
            self.assertEqual(response.status, 303)
            self.assertIsNone(self.auth.session(token))

    def test_session_expires_and_displays_expiration(self):
        with http_server(web.Handler, self.auth) as connection:
            self.sign_in(connection)
            self.now += SESSION_SECONDS
            response, _ = self.send(connection, "GET", "/inventory")
            response, body = self.send(
                connection, "GET", response.getheader("Location")
            )
            self.assertEqual(response.status, 200)
            self.assertIn("Your session expired.", body)

    def test_spoofed_headers_cross_origin_and_missing_csrf_are_rejected(self):
        with http_server(web.Handler, self.auth) as connection:
            response, _ = self.send(
                connection,
                "GET",
                "/api/inventory.json",
                headers={"X-Forwarded-User": "admin", "X-Forwarded-Proto": "https"},
            )
            self.assertEqual(response.status, 303)
            response, _ = self.send(
                connection,
                "GET",
                "/login",
                headers={
                    "Host": "127.0.0.1",
                    "X-Forwarded-Host": "inventory.example.test",
                },
            )
            self.assertEqual(response.getheader("Location"), ORIGIN + "/")
            self.assertNotIn(CHALLENGE_COOKIE, self.cookies)
            self.send(connection, "GET", "/login")
            form = {
                "csrf": self.cookies[CHALLENGE_COOKIE],
                "next": "/",
                "password": PASSWORD,
            }
            for headers in (
                {"Origin": "https://unrelated.example.test"},
                {"Origin": "http://inventory.example.test"},
                {"Host": "127.0.0.1", "X-Forwarded-Host": "inventory.example.test"},
                {"Cookie": ""},
            ):
                response, _ = self.send(
                    connection, "POST", "/login", form=form, headers=headers
                )
                self.assertEqual(response.status, 403)
            self.assertNotIn(SESSION_COOKIE, self.cookies)

    def test_invalid_password_rate_limit_uses_peer_and_recovers(self):
        with http_server(web.Handler, self.auth) as connection:
            for index in range(MAX_PEER_ATTEMPTS):
                response, body = self.sign_in(
                    connection,
                    password="wrong",
                    headers={"X-Forwarded-For": f"192.0.2.{index}"},
                )
                self.assertEqual(response.status, 401)
                self.assertIn("Invalid password.", body)
                self.assertNotIn("wrong", body)
            response, _ = self.sign_in(connection)
            self.assertEqual(response.status, 429)
            self.assertIsNone(self.cookies.get(SESSION_COOKIE))
            self.now += ATTEMPT_WINDOW
            response, _ = self.sign_in(connection)
            self.assertEqual(response.status, 303)

    def test_session_fixation_is_rotated_and_untrusted_redirects_rejected(self):
        with http_server(web.Handler, self.auth) as connection:
            _, first_token = self.auth.login(PASSWORD, "fixture", None)
            self.cookies[SESSION_COOKIE] = first_token
            self.cookies[CHALLENGE_COOKIE] = "A" * 43
            response, _ = self.send(
                connection,
                "POST",
                "/login",
                form={
                    "csrf": "A" * 43,
                    "next": "//unrelated.example.test",
                    "password": PASSWORD,
                },
            )
            self.assertEqual(response.getheader("Location"), "/")
            self.assertNotEqual(self.cookies[SESSION_COOKIE], first_token)
            self.assertIsNone(self.auth.session(first_token))
        for value in (
            "//unrelated.example.test",
            "/%2funrelated.example.test",
            "/\\unrelated.example.test",
            "/%0aevil",
            "https://unrelated.example.test/",
            "/logout",
            "/login?next=/",
        ):
            self.assertEqual(local_target(value), "/")
        self.assertEqual(local_target("/probes?offset=2"), "/probes?offset=2")

    def test_password_hash_must_be_private_and_valid(self):
        with TemporaryDirectory() as directory:
            password_file = Path(directory) / "hash"
            env = {
                "YGGFLARE_WEB_AUTH_ENABLED": "true",
                "YGGFLARE_WEB_AUTH_ORIGINS": ORIGIN,
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch("web_auth.PASSWORD_FILE", password_file),
            ):
                with self.assertRaisesRegex(ValueError, "Invalid private Web"):
                    WebAuth.from_env()
                password_file.write_text(self.password_hash)
                password_file.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "Invalid private Web"):
                    WebAuth.from_env()
                password_file.chmod(0o600)
                self.assertIsInstance(WebAuth.from_env(), WebAuth)
                password_file.write_text(
                    self.password_hash.replace("65536", "99999999")
                )
                with self.assertRaisesRegex(ValueError, "Argon2id profile"):
                    WebAuth.from_env()

    def test_metrics_has_no_ui_routes(self):
        with patch.object(web, "render_metrics", return_value=b"demo 1\n"):
            with http_server(web.MetricsHandler) as connection:
                response, body = self.send(connection, "GET", "/metrics")
                self.assertEqual((response.status, body), (200, "demo 1\n"))
                response, body = self.send(connection, "HEAD", "/metrics")
                self.assertEqual((response.status, body), (200, ""))
                for path in ("/", "/login", "/operations", "/api/inventory.json"):
                    response, _ = self.send(connection, "GET", path)
                    self.assertEqual(response.status, 404)
        with http_server(web.Handler, self.auth) as connection:
            response, _ = self.send(connection, "GET", "/metrics")
            self.assertEqual(response.status, 404)

    def test_ipv6_listener_and_exact_origin(self):
        origin = https_origin("https://[::1]:9443")
        with http_server(
            web.Handler, WebAuth([origin], self.password_hash), ipv6=True
        ) as connection:
            response, _ = self.send(
                connection, "GET", "/", headers={"Host": "[::1]:9443"}
            )
            self.assertEqual(response.status, 303)
        for value in (
            ORIGIN + "/",
            "http://inventory.example.test",
            "https://a@b",
            ORIGIN + ":443",
        ):
            with self.assertRaises(ValueError):
                https_origin(value)
