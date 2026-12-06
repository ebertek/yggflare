"""TLS configuration for private HTTP listeners."""

import ssl

from private_files import private_read


def server_context(cert, key, *, client_ca=None):
    """Load fixed private files and optionally require a verified client."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    private_read(cert, 16384)
    private_read(key, 16384)
    context.load_cert_chain(cert, key, password=lambda: b"")
    if client_ca is not None:
        context.load_verify_locations(
            cadata=private_read(client_ca, 16384).decode("ascii")
        )
        context.verify_mode = ssl.CERT_REQUIRED
    return context
