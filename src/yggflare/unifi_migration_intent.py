"""Private, byte-preserving evidence for an unacknowledged client DNS attempt."""

import hashlib
import json
import os
import re
import tempfile

from private_files import private_read
from traefik_inventory import read, unique_object, write
from unifi_api import hostname

MAX_INTENT_BYTES = 8192
MAX_RECEIPT_BYTES = 4 * MAX_INTENT_BYTES
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
OPERATION_ID = re.compile(r"[a-f0-9]{32}\Z")
NOT_DISPATCHED = "client_put_preparation"
LAST_RELEASE = "unifi-migration-last-release.json"
BOUND_DIGESTS = (
    "target",
    "fingerprint",
    "preflight_fingerprint",
    "pilot_fingerprint",
    "policy_digest",
    "before_settings_digest",
    "expected_settings_digest",
    "declaration_digest",
    "verification_binding",
)


def read_intent(path, selected):
    raw = private_read(path, MAX_INTENT_BYTES)
    state = json.loads(raw, object_pairs_hook=unique_object)
    if (
        not isinstance(state, dict)
        or type(state.get("version")) is not int
        or state["version"] != 1
        or not selected
        or hostname(selected) != selected
        or state.get("hostname") != selected
        or state.get("stage") != "intent"
        or state.get("status") != "pending"
        or "acknowledgement" in state
        or not all(
            isinstance(state.get(key), str) and DIGEST.fullmatch(state[key])
            for key in BOUND_DIGESTS
        )
        or state["before_settings_digest"] == state["expected_settings_digest"]
    ):
        raise ValueError("An exact, bound, unacknowledged migration intent is required")
    return raw, state


def proven_not_dispatched(state):
    operation_id = state.get("operation_id")
    return (
        isinstance(operation_id, str)
        and bool(OPERATION_ID.fullmatch(operation_id))
        and state.get("failure_stage") == NOT_DISPATCHED
        and "gateway_http_status" not in state
    )


def release_generation(data):
    path = data / LAST_RELEASE
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    record = read(path)
    identity = record.get("journal_sha256")
    if not isinstance(identity, str) or not DIGEST.fullmatch(identity):
        raise ValueError("Invalid migration release history")
    receipt = json.loads(
        private_read(
            data / f"unifi-migration-intent-{identity}.json", MAX_RECEIPT_BYTES
        ),
        object_pairs_hook=unique_object,
    )
    if (
        not isinstance(receipt, dict)
        or type(receipt.get("version")) is not int
        or receipt["version"] != 1
    ):
        raise ValueError("Invalid migration release receipt")
    raw = receipt.get("original_journal_utf8")
    review = receipt.get("review")
    if (
        not isinstance(raw, str)
        or hashlib.sha256(raw.encode()).hexdigest() != identity
        or not isinstance(review, dict)
        or review.get("journal_sha256") != identity
        or review.get("release_eligible") is not True
    ):
        raise ValueError("Invalid migration release receipt")
    return identity


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def archive_and_release(path, raw, review):
    """Publish a no-replace durable receipt before relinquishing the active intent."""
    identity = hashlib.sha256(raw).hexdigest()
    receipt = path.with_name(f"unifi-migration-intent-{identity}.json")
    payload = json.dumps(
        {
            "version": 1,
            "original_journal_utf8": raw.decode("utf-8"),
            "review": review,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    if len(payload) > MAX_RECEIPT_BYTES:
        raise ValueError("Migration intent receipt exceeds its private size limit")
    if private_read(path, MAX_INTENT_BYTES) != raw:
        raise ValueError("Migration intent changed during reconciliation")
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".unifi-intent-"
    ) as temporary:
        temporary.write(payload)
        temporary.flush()
        os.fsync(temporary.fileno())
        try:
            os.link(temporary.name, receipt, follow_symlinks=False)
        except FileExistsError:
            if private_read(receipt, MAX_RECEIPT_BYTES) != payload:
                raise ValueError(
                    "Existing migration intent receipt conflicts"
                ) from None
    sync_directory(path.parent)
    if private_read(path, MAX_INTENT_BYTES) != raw:
        raise ValueError("Migration intent changed after archiving")
    write(
        path.with_name(LAST_RELEASE),
        {"version": 1, "journal_sha256": identity},
        durable=True,
    )
    path.unlink()
    sync_directory(path.parent)
