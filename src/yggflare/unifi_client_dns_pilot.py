"""Explicitly approved, same-value client DNS API compatibility pilot."""

import argparse
import fcntl
import hmac
import http.client
import json
import signal
import sys
from pathlib import Path

from cloudflare_api import CloudflareError
from cloudflare_static_dns import load_inventory_entries
from traefik_inventory import read, write
from unifi_api import (
    all_rows,
    client_configuration_path,
    client_configuration_rows,
    connection,
    get_client_configurations,
    hostname,
    response_json,
    row_id,
)
from unifi_apply import DIGEST, UNIFI_KEY_FILE, load_ledger
from unifi_client_dns import declared_mac, review
from unifi_inventory import mac
from unifi_reconcile_plan import fingerprint, load_live
from yggflare_env import getenv

STATE = "unifi-client-dns-pilot.json"
ENABLE_STATE = "unifi-client-dns-enable.json"
# Compare known configuration fields, not transient network telemetry.
SETTINGS = (
    "_id",
    "mac",
    "site_id",
    "name",
    "display_name",
    "note",
    "noted",
    "blocked",
    "is_guest",
    "usergroup_id",
    "network_members_group_ids",
    "virtual_network_override_enabled",
    "virtual_network_override_id",
    "fixed_ap_enabled",
    "fixed_ap_mac",
    "use_fixedip",
    "fixed_ip",
    "local_dns_record_enabled",
    "local_dns_record",
)


class PilotError(ValueError):
    """Fixed diagnostic safe for operator output."""


class ClientPutRejected(PilotError):
    """The gateway returned a valid non-success HTTP status."""

    def __init__(self, status):
        super().__init__(f"UniFi client PUT returned HTTP {status}")
        self.status = status


def settings_digest(row):
    return fingerprint({field: row[field] for field in SETTINGS if field in row})


def pilot_inputs(live, entries, clients, configurations, selected, *, enable=False):
    if not selected or hostname(selected) != selected:
        raise PilotError("Select one exact hostname")
    result = review(
        live.comparison,
        entries,
        clients,
        live.config[0],
        selected,
        configurations=configurations,
    )["rows"][0]
    decision = "client_dns_candidate" if enable else "client_dns_configured"
    dns_status = "disabled" if enable else "matched"
    if (
        result["decision"] != decision
        or result["reservation"] != "matched"
        or result["client_dns"] != dns_status
        or result["policy_status"] != "absent"
        or result["forward"] != "matched"
        or result["reverse"] != "matched"
        or not result["connected_identity"]
    ):
        raise PilotError(
            "Pilot requires a connected client in the expected DNS state without a policy"
        )
    entry = next(item for item in entries if item["hostname"] == selected)
    matches = [
        row for row in configurations if mac(row.get("mac")) == declared_mac(entry)
    ]
    if len(matches) != 1:
        raise PilotError("Pilot client configuration is not unique")
    row = matches[0]
    identifier = row_id(row.get("_id"))
    if sum(other.get("_id") == identifier for other in configurations) != 1:
        raise PilotError("Pilot client identifier is not unique")
    if (
        row.get("local_dns_record") != selected
        or row.get("local_dns_record_enabled") is not (not enable)
        or row.get("use_fixedip") is not True
        or row.get("fixed_ip") != result["address"]
    ):
        raise PilotError("Pilot requires exact unchanged DNS and reservation settings")
    report = {
        "mode": (
            "client_dns_enable_pilot" if enable else "same_value_client_dns_pilot"
        ),
        "hostname": selected,
        "address": result["address"],
        "payload": {
            "local_dns_record": selected,
            "local_dns_record_enabled": True,
        },
        "method": "PUT",
        "policy_status": "absent",
        "forward": "matched",
        "reverse": "matched",
        "settings_digest": settings_digest(row),
    }
    if enable:
        report["before"] = {"local_dns_record_enabled": False}
        report["expected_settings_digest"] = settings_digest(
            {**row, "local_dns_record_enabled": True}
        )
    report["fingerprint"] = fingerprint(
        {
            "report": report,
            "target": live.target,
            "inputs": live.inputs,
            "client": identifier,
        }
    )
    encoded = json.dumps(report)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise PilotError("Pilot report contains a credential echo")
    return report, identifier


def load_pilot(selected, *, enable=False):
    live = load_live()
    entries = load_inventory_entries(Path("/config/static-hosts.json"))
    clients = all_rows(live.config, live.key, "clients", live.site)
    configurations = get_client_configurations(live.config, live.key, live.site)
    report, identifier = pilot_inputs(
        live, entries, clients, configurations, selected, enable=enable
    )
    return live, report, identifier


def acknowledgement_kind(rows, report, identifier):
    """Distinguish sparse success envelopes from contradictory client data."""
    if not rows:
        return "empty"
    if len(rows) != 1:
        raise PilotError("Pilot acknowledgement contains multiple client rows")
    row = rows[0]
    expected = {
        "_id": identifier,
        "local_dns_record": report["hostname"],
        "local_dns_record_enabled": True,
        "use_fixedip": True,
        "fixed_ip": report["address"],
    }
    # Some API versions may return an alternative identity field.
    if "id" in row and row["id"] != identifier:
        raise PilotError("Pilot acknowledgement conflicts in field: id")
    conflicts = [
        field
        for field, value in expected.items()
        if field in row and (type(row[field]) is not type(value) or row[field] != value)
    ]
    if conflicts:
        raise PilotError(
            "Pilot acknowledgement conflicts in fields: " + ", ".join(conflicts)
        )
    return "full" if expected.keys() <= row.keys() else "partial"


def prepare_client_put(live, identifier):
    """Resolve the fixed, verified site and client path using reads only."""
    base = client_configuration_path(live.config, live.key, live.site)
    return base + "/" + row_id(identifier)


def put_same_value(live, report, identifier, *, prepared_path=None):
    """Send only the approved DNS fields, once, to the exact client."""
    path = (
        prepared_path
        if prepared_path is not None
        else prepare_client_put(live, identifier)
    )
    conn = connection(live.config)
    try:
        conn.request(
            "PUT",
            path,
            body=json.dumps(report["payload"]).encode(),
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-API-Key": live.key,
            },
        )
        response = conn.getresponse()
        if response.status != 200:
            status = response.status
            if type(status) is int and 100 <= status <= 599:
                raise ClientPutRejected(status)
            raise PilotError("UniFi client PUT returned an invalid HTTP status")
        rows = client_configuration_rows(response_json(response, 200))
    finally:
        conn.close()
    return acknowledgement_kind(rows, report, identifier)


def ignore_stage(_stage):
    """Default callback for library callers."""


def run(data, selected, approval=None, *, on_stage=None):
    if on_stage is None:
        on_stage = ignore_stage
    on_stage("preflight")
    if approval is None:
        return load_pilot(selected)[1]
    if not DIGEST.fullmatch(approval):
        raise PilotError("Pilot requires a SHA-256 fingerprint")
    if getenv("YGGFLARE_UNIFI_API_KEY_FILE") != UNIFI_KEY_FILE:
        raise PilotError("Pilot requires the mounted UniFi API key secret")
    path = data / STATE
    on_stage("writer_lock")
    with (data / "unifi-apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        on_stage("previous_pilot_journal")
        if (data / ENABLE_STATE).exists():
            raise PilotError(
                "Enablement pilot journal exists; preserve compatibility evidence"
            )
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            previous = read(path)
            if previous.get("status") != "verified":
                raise PilotError("Previous pilot outcome requires manual review")
        on_stage("live_revalidation")
        live, report, identifier = load_pilot(selected)
        on_stage("policy_ownership")
        ledger = load_ledger(data / "unifi-ownership.json", live.target)
        if ledger["pending"] is not None:
            raise PilotError("Pending policy operation blocks the pilot")
        if any(
            entry["operation"]["domain"] == selected
            or entry["operation"]["ipv4Address"] == report["address"]
            for entry in ledger["owned"]
        ):
            raise PilotError("Owned policy identity blocks the pilot")
        on_stage("approval_fingerprint")
        if not hmac.compare_digest(report["fingerprint"], approval):
            raise PilotError("Pilot inputs changed; review a fresh fingerprint")
        state = {
            "version": 1,
            "target": live.target,
            "hostname": selected,
            "fingerprint": approval,
            "status": "pending",
            "stage": "intent",
        }
        on_stage("journal_intent")
        write(path, state, durable=True)
        on_stage("put_request_or_acknowledgement")
        acknowledgement = put_same_value(live, report, identifier)
        on_stage("journal_acknowledgement")
        state["acknowledgement"] = acknowledgement
        state["stage"] = "acknowledged"
        write(path, state, durable=True)
        on_stage("post_write_verification")
        refreshed, checked, current_id = load_pilot(selected)
        if (
            refreshed.target != live.target
            or current_id != identifier
            or checked["settings_digest"] != report["settings_digest"]
            or checked["address"] != report["address"]
        ):
            raise PilotError(
                "Pilot settings changed unexpectedly; manual review required"
            )
        on_stage("journal_verified")
        state["status"] = "verified"
        state["stage"] = "verified"
        write(path, state, durable=True)
        return (
            f"Client DNS same-value PUT accepted ({acknowledgement} acknowledgement); "
            "existing settings and A/PTR verified"
        )


def enable_preview(data, selected):
    live, report, identifier = load_pilot(selected, enable=True)
    compatibility = read(data / STATE)
    if (
        compatibility.get("target") != live.target
        or compatibility.get("hostname") != selected
        or compatibility.get("status") != "verified"
        or compatibility.get("stage") != "verified"
        or compatibility.get("acknowledgement") not in {"full", "partial", "empty"}
        or not DIGEST.fullmatch(str(compatibility.get("fingerprint", "")))
    ):
        raise PilotError("Verified compatibility pilot for the same client is required")
    if (data / ENABLE_STATE).exists():
        raise PilotError("Enablement pilot already attempted; inspect its journal")
    ledger = load_ledger(data / "unifi-ownership.json", live.target)
    if ledger["pending"] is not None or any(
        entry["operation"]["domain"] == selected
        or entry["operation"]["ipv4Address"] == report["address"]
        for entry in ledger["owned"]
    ):
        raise PilotError("Policy ownership or pending operation blocks enablement")
    report["compatibility_fingerprint"] = compatibility["fingerprint"]
    report["fingerprint"] = fingerprint(report)
    return live, report, identifier


def run_enable(data, selected, approval=None, *, on_stage=ignore_stage):
    """One explicit, state-changing trial on the already tested client."""
    on_stage("enable_preflight")
    if approval is None:
        return enable_preview(data, selected)[1]
    if not DIGEST.fullmatch(approval):
        raise PilotError("Enablement requires a SHA-256 fingerprint")
    if getenv("YGGFLARE_UNIFI_API_KEY_FILE") != UNIFI_KEY_FILE:
        raise PilotError("Enablement requires the mounted UniFi API key secret")
    path = data / ENABLE_STATE
    on_stage("writer_lock")
    with (data / "unifi-apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        on_stage("enable_revalidation")
        live, report, identifier = enable_preview(data, selected)
        if not hmac.compare_digest(report["fingerprint"], approval):
            raise PilotError("Enablement inputs changed; review a fresh fingerprint")
        state = {
            "version": 1,
            "target": live.target,
            "hostname": selected,
            "fingerprint": approval,
            "compatibility_fingerprint": report["compatibility_fingerprint"],
            "before_settings_digest": report["settings_digest"],
            "expected_settings_digest": report["expected_settings_digest"],
            "status": "pending",
            "stage": "intent",
        }
        on_stage("journal_intent")
        write(path, state, durable=True)
        on_stage("put_request_or_acknowledgement")
        state["acknowledgement"] = put_same_value(live, report, identifier)
        state["stage"] = "acknowledged"
        on_stage("journal_acknowledgement")
        write(path, state, durable=True)
        on_stage("post_write_verification")
        refreshed, checked, current_id = load_pilot(selected)
        if (
            refreshed.target != live.target
            or current_id != identifier
            or checked["settings_digest"] != report["expected_settings_digest"]
            or checked["address"] != report["address"]
        ):
            raise PilotError("Enablement did not preserve the expected client settings")
        state["status"] = "verified"
        state["stage"] = "verified"
        on_stage("journal_verified")
        write(path, state, durable=True)
        return "Client DNS enabled through API; expected settings and A/PTR verified"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("fingerprint", nargs="?")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--enable", action="store_true")
    args = parser.parse_args()
    stage = "preflight"

    def record_stage(value):
        nonlocal stage
        stage = value

    signal.alarm(180)
    try:
        operation = run_enable if args.enable else run
        result = operation(
            Path("/data"), args.hostname, args.fingerprint, on_stage=record_stage
        )
        print(
            json.dumps(result, indent=2, sort_keys=True)
            if isinstance(result, dict)
            else result
        )
        return 0
    except PilotError as error:
        print(f"Client DNS pilot stopped at {stage}: {error}.", file=sys.stderr)
        return 2
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        http.client.HTTPException,
        CloudflareError,
    ):
        print(
            f"Client DNS pilot stopped at {stage}; inspect the configuration "
            "and pilot journal before retrying.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
