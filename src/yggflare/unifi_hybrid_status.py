"""Aggregate saved UniFi DNS evidence for operator views and metrics."""

import re
import time

from traefik_inventory import read, write
from unifi_api import hostname

MIGRATION_ENABLE_STATE = "unifi-client-dns-migration-enable.json"
HYBRID_SUMMARY = "unifi-hybrid-dns-summary.json"
FRESH_SECONDS = 900
BACKENDS = ("client_dns", "policy_engine", "review")
CAPACITY = ("live_policies", "owned_policies", "potential_policy_savings")
CLIENT_COUNTS = ("records", "fixed_ip", "local_dns_enabled")
ACKNOWLEDGEMENTS = ("full", "partial", "empty")
DIGEST = re.compile(r"[0-9a-f]{64}")


def save_assessment(data, report, started_at):
    """Persist only bounded aggregate fields from a successful explicit plan."""
    write(
        data / HYBRID_SUMMARY,
        {
            "version": 1,
            "started_at": started_at,
            "backend_counts": {key: report["counts"].get(key, 0) for key in BACKENDS},
            "capacity": {key: report["capacity"][key] for key in CAPACITY},
            "client_configuration_counts": {
                key: report["client_configuration_counts"][key] for key in CLIENT_COUNTS
            },
            "pending_policy_operation": report["pending_policy_operation"],
        },
    )


def _counts(document, keys):
    return (
        isinstance(document, dict)
        and document.keys() == set(keys)
        and all(
            type(value) is int and 0 <= value <= 2**32 for value in document.values()
        )
    )


def _assessment(document, now):
    started_at = document.get("started_at")
    backends = document.get("backend_counts")
    capacity = document.get("capacity")
    clients = document.get("client_configuration_counts")
    pending = document.get("pending_policy_operation")
    if (
        type(started_at) is not int
        or not 0 < started_at <= now
        or not _counts(backends, BACKENDS)
        or not _counts(capacity, CAPACITY)
        or not _counts(clients, CLIENT_COUNTS)
        or type(pending) is not bool
        or capacity["potential_policy_savings"]
        > min(
            capacity["live_policies"],
            capacity["owned_policies"],
            backends["client_dns"],
        )
        or max(clients["fixed_ip"], clients["local_dns_enabled"]) > clients["records"]
    ):
        return {"available": False, "fresh": False}
    return {
        "available": True,
        "fresh": now - started_at <= FRESH_SECONDS,
        "started_at": started_at,
        "backend_counts": backends,
        "capacity": capacity,
        "client_configuration_counts": clients,
        "pending_policy_operation": pending,
    }


def migration_enablement(path):
    """Publish only a fixed status, including for journals from before recovery."""
    try:
        path.lstat()
    except FileNotFoundError:
        return "not_started"
    except OSError:
        return "unavailable"
    journal = read(path)
    name = journal.get("hostname")
    if (
        not name
        or hostname(name) != name
        or not all(
            _digest(journal.get(key))
            for key in (
                "target",
                "fingerprint",
                "preflight_fingerprint",
                "pilot_fingerprint",
                "policy_digest",
                "before_settings_digest",
                "expected_settings_digest",
                "declaration_digest",
            )
        )
    ):
        return "unavailable"
    state = (journal.get("status"), journal.get("stage"))
    acknowledgement = journal.get("acknowledgement")
    if state == ("pending", "intent") and "acknowledgement" not in journal:
        return "operator_review"
    if acknowledgement in ACKNOWLEDGEMENTS:
        if state == ("pending", "acknowledged"):
            return (
                "pending_verification"
                if _digest(journal.get("verification_binding"))
                else "operator_review"
            )
        if state == ("verified", "enabled_policy_retained"):
            return "enabled_policy_retained"
    return "unavailable"


def _digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def saved(data, *, now=None):
    now = time.time() if now is None else now
    return {
        "assessment": _assessment(read(data / HYBRID_SUMMARY), now),
        "migration_enablement": migration_enablement(data / MIGRATION_ENABLE_STATE),
    }
