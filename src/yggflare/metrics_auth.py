"""Authenticated TLS settings for the dedicated metrics listener."""

import hmac
import re
import ssl
from dataclasses import dataclass
from pathlib import Path

from private_files import private_read
from yggflare_env import getenv

TOKEN_FILE = Path("/run/secrets/metrics_bearer_token")
CERT_FILE = Path("/run/secrets/metrics_tls_cert")
KEY_FILE = Path("/run/secrets/metrics_tls_key")
TOKEN = re.compile(rb"[A-Za-z0-9._~-]{32,256}")


@dataclass(frozen=True, repr=False)
class MetricsAuth:
    token: bytes
    context: ssl.SSLContext

    @classmethod
    def from_env(cls, *, metrics_enabled):
        enabled = getenv("YGGFLARE_METRICS_AUTH_ENABLED", "false")
        if enabled not in ("true", "false"):
            raise ValueError("YGGFLARE_METRICS_AUTH_ENABLED must be true or false")
        if enabled == "false":
            return None
        if not metrics_enabled:
            raise ValueError("Metrics authentication requires enabled metrics")
        try:
            token = private_read(TOKEN_FILE, 258).removesuffix(b"\n")
        except ValueError:
            raise ValueError("Invalid private metrics bearer token file") from None
        if not TOKEN.fullmatch(token):
            raise ValueError("Invalid private metrics bearer token file")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            private_read(CERT_FILE, 16384)
            private_read(KEY_FILE, 16384)
            context.load_cert_chain(CERT_FILE, KEY_FILE, password=lambda: b"")
        except (OSError, ValueError):
            raise ValueError("Invalid metrics TLS certificate or private key") from None
        return cls(token, context)

    def authorized(self, headers):
        values = headers.get_all("Authorization", [])
        if len(values) != 1 or len(values[0]) > 263 or not values[0].isascii():
            return False
        scheme, separator, token = values[0].partition(" ")
        return (
            separator == " "
            and scheme.lower() == "bearer"
            and hmac.compare_digest(token.encode("ascii"), self.token)
        )
