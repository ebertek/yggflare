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


def settings_digest(row):
    return fingerprint({field: row[field] for field in SETTINGS if field in row})


def pilot_inputs(live, entries, clients, configurations, selected):
    if not selected or hostname(selected) != selected:
        raise ValueError("Select one exact hostname")
    result = review(
        live.comparison,
        entries,
        clients,
        live.config[0],
        selected,
        configurations=configurations,
    )["rows"][0]
    if (
        result["decision"] != "client_dns_configured"
        or result["reservation"] != "matched"
        or result["client_dns"] != "matched"
        or result["policy_status"] != "absent"
        or result["forward"] != "matched"
        or result["reverse"] != "matched"
        or not result["connected_identity"]
    ):
        raise ValueError(
            "Pilot requires a connected, configured client without a policy"
        )
    entry = next(item for item in entries if item["hostname"] == selected)
    matches = [
        row for row in configurations if mac(row.get("mac")) == declared_mac(entry)
    ]
    if len(matches) != 1:
        raise ValueError("Pilot client configuration is not unique")
    row = matches[0]
    identifier = row_id(row.get("_id"))
    if sum(other.get("_id") == identifier for other in configurations) != 1:
        raise ValueError("Pilot client identifier is not unique")
    if (
        row.get("local_dns_record") != selected
        or row.get("local_dns_record_enabled") is not True
        or row.get("use_fixedip") is not True
        or row.get("fixed_ip") != result["address"]
    ):
        raise ValueError("Pilot requires exact unchanged DNS and reservation settings")
    report = {
        "mode": "same_value_client_dns_pilot",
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
        raise ValueError("Pilot report contains a credential echo")
    return report, identifier


def load_pilot(selected):
    live = load_live()
    entries = load_inventory_entries(Path("/config/static-hosts.json"))
    clients = all_rows(live.config, live.key, "clients", live.site)
    configurations = get_client_configurations(live.config, live.key, live.site)
    report, identifier = pilot_inputs(live, entries, clients, configurations, selected)
    return live, report, identifier


def put_same_value(live, report, identifier):
    """Send only the already verified DNS fields, once, to the exact client."""
    path = client_configuration_path(live.config, live.key, live.site)
    path += "/" + row_id(identifier)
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
        rows = client_configuration_rows(response_json(conn.getresponse(), 200))
    finally:
        conn.close()
    if (
        len(rows) != 1
        or rows[0].get("_id") != identifier
        or rows[0].get("local_dns_record") != report["hostname"]
        or rows[0].get("local_dns_record_enabled") is not True
        or rows[0].get("use_fixedip") is not True
        or rows[0].get("fixed_ip") != report["address"]
    ):
        raise ValueError("Pilot acknowledgement did not match the requested settings")


def run(data, selected, approval=None):
    if approval is None:
        return load_pilot(selected)[1]
    if not DIGEST.fullmatch(approval):
        raise ValueError("Pilot requires a SHA-256 fingerprint")
    if getenv("YGGFLARE_UNIFI_API_KEY_FILE") != UNIFI_KEY_FILE:
        raise ValueError("Pilot requires the mounted UniFi API key secret")
    path = data / STATE
    with (data / "unifi-apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            previous = read(path)
            if previous.get("status") != "verified":
                raise ValueError("Previous pilot outcome requires manual review")
        live, report, identifier = load_pilot(selected)
        ledger = load_ledger(data / "unifi-ownership.json", live.target)
        if ledger["pending"] is not None:
            raise ValueError("Pending policy operation blocks the pilot")
        if any(
            entry["operation"]["domain"] == selected
            or entry["operation"]["ipv4Address"] == report["address"]
            for entry in ledger["owned"]
        ):
            raise ValueError("Owned policy identity blocks the pilot")
        if not hmac.compare_digest(report["fingerprint"], approval):
            raise ValueError("Pilot inputs changed; review a fresh fingerprint")
        state = {
            "version": 1,
            "target": live.target,
            "hostname": selected,
            "fingerprint": approval,
            "status": "pending",
        }
        write(path, state, durable=True)
        put_same_value(live, report, identifier)
        refreshed, checked, current_id = load_pilot(selected)
        if (
            refreshed.target != live.target
            or current_id != identifier
            or checked["settings_digest"] != report["settings_digest"]
            or checked["address"] != report["address"]
        ):
            raise ValueError(
                "Pilot settings changed unexpectedly; manual review required"
            )
        state["status"] = "verified"
        write(path, state, durable=True)
        return "Client DNS same-value PUT acknowledged and verified"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("fingerprint", nargs="?")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    signal.alarm(180)
    try:
        result = run(Path("/data"), args.hostname, args.fingerprint)
        print(
            json.dumps(result, indent=2, sort_keys=True)
            if isinstance(result, dict)
            else result
        )
        return 0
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
            "Client DNS pilot unavailable or unverified; inspect the configuration and pilot journal before retrying.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
