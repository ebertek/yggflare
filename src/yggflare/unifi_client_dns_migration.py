"""Read-only, single-host migration preflight; never authorize mutations."""

import argparse
import http.client
import json
import signal
import sys
from pathlib import Path

from cloudflare_api import CloudflareError
from cloudflare_static_dns import load_inventory_entries
from traefik_inventory import read
from unifi_api import all_rows, get_client_configurations, hostname, row_id
from unifi_apply import DIGEST, automatic_targets, load_ledger, policy_matches
from unifi_client_dns import declared_mac, review
from unifi_client_dns_pilot import ENABLE_STATE, STATE, settings_digest
from unifi_hybrid_dns import ownership
from unifi_inventory import mac
from unifi_reconcile_plan import fingerprint, load_live, policy_fingerprint


class MigrationError(ValueError):
    """Fixed diagnostic safe for operator output."""


def verified_pilots(compatibility, enablement, target):
    """Require linked, verified same-target compatibility and enablement evidence."""
    for state in (compatibility, enablement):
        if (
            state.get("target") != target
            or state.get("status") != "verified"
            or state.get("stage") != "verified"
            or state.get("acknowledgement") not in {"full", "partial", "empty"}
            or not DIGEST.fullmatch(str(state.get("fingerprint", "")))
        ):
            raise MigrationError("Verified client DNS pilot evidence is required")
    if (
        not isinstance(compatibility.get("hostname"), str)
        or hostname(compatibility["hostname"]) != compatibility["hostname"]
        or compatibility["hostname"] != enablement.get("hostname")
        or compatibility["fingerprint"] != enablement.get("compatibility_fingerprint")
        or not DIGEST.fullmatch(str(enablement.get("expected_settings_digest", "")))
        or not DIGEST.fullmatch(str(enablement.get("before_settings_digest", "")))
        or enablement["before_settings_digest"]
        == enablement["expected_settings_digest"]
    ):
        raise MigrationError("Client DNS pilot evidence is inconsistent")
    return enablement["fingerprint"]


def migration_report(
    live, entries, clients, configurations, policies, ledger, targets, selected, pilot
):
    """Bind the exact reviewed client, policy and expected settings without writes."""
    if not selected or hostname(selected) != selected:
        raise MigrationError("Select one exact hostname")
    if ledger["pending"] is not None or not ledger["pilot_verified"]:
        raise MigrationError(
            "Policy journal is pending or lacks verified pilot evidence"
        )
    if policy_fingerprint(policies) != live.policies_id:
        raise MigrationError("Live policy evidence changed during review")
    rows = review(
        live.comparison,
        entries,
        clients,
        live.config[0],
        selected,
        configurations=configurations,
    )["rows"]
    if len(rows) != 1:
        raise MigrationError("Client declaration is not unique")
    row = rows[0]
    address = row["address"]
    if (
        row["decision"] != "client_dns_candidate"
        or row["reservation"] != "matched"
        or row["client_dns"] != "disabled"
        or row["policy_status"] != "matched"
        or row["forward"] != "matched"
        or row["reverse"] != "matched"
        or not row["connected_identity"]
        or (selected, address) not in targets
        or ownership(selected, address, policies, ledger) != "automatic"
    ):
        raise MigrationError(
            "Client or owned policy migration prerequisites are incomplete"
        )
    declarations = [entry for entry in entries if entry["hostname"] == selected]
    if len(declarations) != 1:
        raise MigrationError("Client declaration is not unique")
    entry = declarations[0]
    matching = [
        item for item in configurations if mac(item.get("mac")) == declared_mac(entry)
    ]
    if len(matching) != 1:
        raise MigrationError("Client configuration is not unique")
    client = matching[0]
    identifier = row_id(client.get("_id"))
    if (
        sum(item.get("_id") == identifier for item in configurations) != 1
        or client.get("local_dns_record_enabled") is not False
        or client.get("local_dns_record") not in (None, "", selected)
        or client.get("use_fixedip") is not True
        or client.get("fixed_ip") != address
    ):
        raise MigrationError("Client DNS or reservation settings require manual review")
    owned = next(
        item for item in ledger["owned"] if item["operation"]["domain"] == selected
    )
    operation = owned["operation"]
    matched = [item for item in policies if item.get("id") == owned["policy_id"]]
    if (
        len(matched) != 1
        or not policy_matches(matched[0], operation)
        or matched[0].get("metadata") not in (None, {})
        or set(matched[0]) - (set(operation) - {"operation"} | {"id", "metadata"})
    ):
        raise MigrationError("Owned policy has unsupported or modified fields")
    expected = {
        **client,
        "local_dns_record": selected,
        "local_dns_record_enabled": True,
    }
    report = {
        "mode": "read_only_client_dns_migration_preflight",
        "hostname": selected,
        "address": address,
        "reservation": "matched",
        "forward": "matched",
        "reverse": "matched",
        "policy_ownership": "automatic",
        "policy_digest": fingerprint(matched[0]),
        "policy_ttl_seconds": operation["ttlSeconds"],
        "before_settings_digest": settings_digest(client),
        "expected_settings_digest": settings_digest(expected),
        "client_dns": "disabled",
        "pilot_fingerprint": pilot,
        "caveat": (
            "Evidence fingerprint only, not an apply approval. No writes or "
            "deletions authorized; post-removal verification and recovery required."
        ),
    }
    report["fingerprint"] = fingerprint(
        {
            "report": report,
            "target": live.target,
            "inputs": live.inputs,
            "client": identifier,
            "declaration": entry,
            "ownership": owned,
        }
    )
    encoded = json.dumps(report)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise MigrationError("Migration report contains a credential echo")
    return report


def run(selected):
    live = load_live()
    data = Path("/data")
    path = data / "unifi-ownership.json"
    ledger = load_ledger(path, live.target)
    compatibility = read(data / STATE)
    enablement = read(data / ENABLE_STATE)
    pilot = verified_pilots(compatibility, enablement, live.target)
    entries = load_inventory_entries(Path("/config/static-hosts.json"))
    clients = all_rows(live.config, live.key, "clients", live.site)
    configurations = get_client_configurations(live.config, live.key, live.site)
    policies = all_rows(live.config, live.key, "dns", live.site)
    targets = automatic_targets(live.comparison["source_zone"])
    report = migration_report(
        live,
        entries,
        clients,
        configurations,
        policies,
        ledger,
        targets,
        selected,
        pilot,
    )
    if (
        load_ledger(path, live.target) != ledger
        or read(data / STATE) != compatibility
        or read(data / ENABLE_STATE) != enablement
        or policy_fingerprint(all_rows(live.config, live.key, "dns", live.site))
        != live.policies_id
    ):
        raise MigrationError("Policy or pilot evidence changed during review")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    signal.alarm(120)
    try:
        report = run(args.hostname)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"Client DNS migration preflight: {report['hostname']}")
            print(f"Evidence fingerprint: {report['fingerprint']}")
            print(report["caveat"])
        return 0
    except MigrationError as error:
        print(f"Client DNS migration preflight blocked: {error}.", file=sys.stderr)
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
        print("Client DNS migration preflight unavailable.", file=sys.stderr)
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
