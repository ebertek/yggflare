"""Password authentication for the browser listener."""

import ipaddress
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import unquote, urlsplit

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError
from listener_tls import server_context
from private_files import private_read
from yggflare_env import getenv

ORIGIN_CERT_FILE = Path("/run/secrets/web_origin_tls_cert")
ORIGIN_KEY_FILE = Path("/run/secrets/web_origin_tls_key")
ORIGIN_CLIENT_CA_FILE = Path("/run/secrets/web_origin_client_ca")
PASSWORD_FILE = Path("/run/secrets/web_password_hash")
SESSION_COOKIE = "__Host-yggflare-session"
CHALLENGE_COOKIE = "__Host-yggflare-login"
SESSION_SECONDS = 8 * 60 * 60
CHALLENGE_SECONDS = 300
ATTEMPT_WINDOW = 60
MAX_ATTEMPTS = 15
MAX_PEER_ATTEMPTS = 5
MAX_SESSIONS = 128
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
PHC = re.compile(
    r"\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}\Z"
)
HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def origin_tls(*, web_auth_enabled):
    """Require the configured proxy peer before accepting browser HTTP."""
    enabled = getenv("YGGFLARE_WEB_ORIGIN_MTLS_ENABLED", "false")
    if enabled not in ("true", "false"):
        raise ValueError("YGGFLARE_WEB_ORIGIN_MTLS_ENABLED must be true or false")
    if enabled == "false":
        return None
    if not web_auth_enabled:
        raise ValueError("Web origin mutual TLS requires browser authentication")
    try:
        return server_context(
            ORIGIN_CERT_FILE, ORIGIN_KEY_FILE, client_ca=ORIGIN_CLIENT_CA_FILE
        )
    except (OSError, ValueError):
        raise ValueError(
            "Invalid Web origin TLS certificate, key or client CA"
        ) from None


def https_origin(value):
    """Use a configured HTTPS authority without consulting forwarded headers."""
    reason = "Invalid YGGFLARE_WEB_AUTH_ORIGINS HTTPS origin"
    if not value.isascii() or not value.startswith("https://"):
        raise ValueError(reason)
    authority = value.removeprefix("https://")
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        port = parts.port
        if ":" in host:
            ipaddress.IPv6Address(host)
        else:
            labels = host.split(".")
            if len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", text)
                for text in labels
            ):
                raise ValueError(reason)
        expected = f"[{host}]" if ":" in host else host
        if port is not None and port != 443 and port > 0:
            expected += f":{port}"
        if authority != expected:
            raise ValueError(reason)
    except ValueError:
        raise ValueError(reason) from None
    return value


def local_target(value):
    """Permit only paths that a browser resolves on the current origin."""
    if len(value) > 2048 or not value.isascii() or not value.startswith("/"):
        return "/"
    decoded = unquote(value)
    if (
        decoded.startswith("//")
        or "\\" in decoded
        or "#" in decoded
        or any(ord(char) <= 32 or ord(char) == 127 for char in decoded)
        or urlsplit(decoded).path.rstrip("/") in {"/login", "/logout"}
    ):
        return "/"
    return value


def cookie_header(name, token, lifetime):
    return (
        f"{name}={token}; Max-Age={lifetime}; Path=/; Secure; HttpOnly; SameSite=Strict"
    )


def cookie_value(headers, name):
    values = headers.get_all("Cookie", [])
    if len(values) != 1 or len(values[0]) > 4096:
        return None
    matches = [
        item.strip()
        for item in values[0].split(";")
        if item.strip().startswith(name + "=")
    ]
    if len(matches) != 1:
        return None
    try:
        value = SimpleCookie(matches[0])[name].value
    except (CookieError, KeyError):
        return None
    return value if TOKEN.fullmatch(value) else None


@dataclass(frozen=True, repr=False)
class Session:
    expires_at: float
    csrf: str


class WebAuth:
    def __init__(self, origins, password_hash, clock=time.monotonic):
        self.origins = dict.fromkeys(origins)
        self.password_hash = password_hash
        self.clock = clock
        self.sessions = {}
        self.lock = threading.Lock()
        self.verify_lock = threading.Lock()
        self.attempts = deque()
        self.peer_attempts = defaultdict(deque)

    @classmethod
    def from_env(cls):
        enabled = getenv("YGGFLARE_WEB_AUTH_ENABLED", "false")
        if enabled not in ("true", "false"):
            raise ValueError("YGGFLARE_WEB_AUTH_ENABLED must be true or false")
        if enabled == "false":
            return None
        origins = tuple(
            https_origin(value)
            for value in getenv("YGGFLARE_WEB_AUTH_ORIGINS", "").split(",")
        )
        if len(origins) > 8 or len(set(origins)) != len(origins):
            raise ValueError("Invalid YGGFLARE_WEB_AUTH_ORIGINS origin count")
        try:
            password_hash = private_read(PASSWORD_FILE, 256).decode("ascii").strip()
        except (ValueError, UnicodeError):
            raise ValueError("Invalid private Web password hash file") from None
        if not PHC.fullmatch(password_hash):
            raise ValueError(
                "Web password hash must use the documented Argon2id profile"
            )
        return cls(origins, password_hash)

    def authority(self, headers):
        hosts = headers.get_all("Host", [])
        if len(hosts) == 1:
            origin = "https://" + hosts[0].lower()
            if origin in self.origins:
                return origin
        return None

    def _expire_sessions(self, now):
        for token, session in tuple(self.sessions.items()):
            if session.expires_at <= now:
                del self.sessions[token]

    def session(self, token):
        with self.lock:
            self._expire_sessions(self.clock())
            return self.sessions.get(token)

    def revoke(self, token):
        with self.lock:
            self.sessions.pop(token, None)

    def _charge_attempt(self, peer):
        with self.lock:
            cutoff = self.clock() - ATTEMPT_WINDOW
            while self.attempts and self.attempts[0][0] <= cutoff:
                _, expired_peer = self.attempts.popleft()
                attempts = self.peer_attempts[expired_peer]
                attempts.popleft()
                if not attempts:
                    del self.peer_attempts[expired_peer]
            if (
                len(self.attempts) >= MAX_ATTEMPTS
                or len(self.peer_attempts.get(peer, ())) >= MAX_PEER_ATTEMPTS
            ):
                return False
            now = self.clock()
            self.attempts.append((now, peer))
            self.peer_attempts[peer].append(now)
            return True

    def login(self, password, peer, previous):
        """Return a new session or signal that the caller should retry later."""
        if not self._charge_attempt(peer) or not self.verify_lock.acquire(
            blocking=False
        ):
            return 429, None
        try:
            HASHER.verify(self.password_hash, password)
        except VerificationError:
            return 401, None
        finally:
            self.verify_lock.release()
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = self.clock()
            self._expire_sessions(now)
            if len(self.sessions) >= MAX_SESSIONS and previous not in self.sessions:
                return 429, None
            self.sessions.pop(previous, None)
            self.sessions[token] = Session(
                now + SESSION_SECONDS, secrets.token_urlsafe(32)
            )
        return 303, token
