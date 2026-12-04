"""Read-only hybrid UniFi DNS backend and migration assessment."""

import argparse
import http.client
import json
import signal
import sys
import time
from collections import Counter
from pathlib import Path

from cloudflare_api import CloudflareError
from cloudflare_static_dns import load_inventory_entries
from unifi_api import all_rows, get_client_configurations
from unifi_apply import (
    automatic_targets,
    load_ledger,
    migration_policy_matches,
    policy_matches,
)
from unifi_client_dns import configuration_index, review
from unifi_hybrid_status import save_assessment
from unifi_reconcile_plan import load_live, policy_fingerprint, preview

MATCHED = {"matched"}
SAFE_REPLIES = {"matched", "nxdomain", "nodata"}
CLIENT_DECISIONS = {"client_dns_configured", "client_dns_candidate"}
FALLBACK_DECISIONS = {
    "missing_declared_mac",
    "client_configuration_not_observed",
    "reservation_disabled",
    "dns_or_alias_review",
}


def ownership(name, address, policies, ledger):
    related = [
        entry
        for entry in ledger["owned"]
        if entry["operation"]["domain"] == name
        or entry["operation"]["ipv4Address"] == address
    ]
    if not related:
        return "unowned"
    if len(related) != 1:
        return "conflict"
    entry = related[0]
    operation = entry["operation"]
    if operation["domain"] != name or operation["ipv4Address"] != address:
        return "conflict"
    matching = [policy for policy in policies if policy.get("id") == entry["policy_id"]]
    if len(matching) != 1 or not policy_matches(matching[0], operation):
        return "drift"
    if entry["manual"]:
        return "manual"
    if "legacy" in entry:
        return "legacy"
    return "automatic"


def migration_policy_supported(name, policies, ledger):
    owned = next(
        entry for entry in ledger["owned"] if entry["operation"]["domain"] == name
    )
    matched = [policy for policy in policies if policy.get("id") == owned["policy_id"]]
    return len(matched) == 1 and migration_policy_matches(
        matched[0], owned["operation"]
    )


def client_choice(row, owner, policy, pending, pilot_verified):
    """Classify opportunities, never generate executable operations."""
    if row["decision"] not in CLIENT_DECISIONS:
        return "review", "client_evidence_conflict", False
    if row["reservation"] != "matched":
        return "review", "reservation_not_matched", False
    configured = row["decision"] == "client_dns_configured"
    expected = "matched" if configured else "disabled"
    if row["client_dns"] != expected:
        return "review", "client_dns_state_conflict", False
    replies = {row["forward"], row["reverse"]}
    if configured and replies != MATCHED:
        return "review", "configured_dns_not_verified", False
    if not replies <= SAFE_REPLIES:
        return "review", "gateway_dns_not_verified", False
    if owner in {"conflict", "drift"}:
        return "review", "ownership_conflict", False
    if policy == "absent":
        if owner != "unowned":
            return "review", "policy_ownership_without_policy", False
        if configured:
            return "client_dns", "client_dns_verified", False
        if pending or replies != MATCHED:
            return "review", "enablement_prerequisites_incomplete", False
        if row["connected_identity"] is not True:
            return "review", "enablement_waiting_for_connected_identity", False
        return "client_dns", "enablement_candidate", False
    if policy != "matched":
        return "review", "policy_conflict", False
    if owner != "automatic":
        return "policy_engine", "protected_existing_policy", False
    if pending or not pilot_verified or replies != MATCHED:
        return "review", "migration_prerequisites_incomplete", False
    if row["connected_identity"] is not True:
        return "review", "migration_waiting_for_connected_identity", False
    reason = "duplicate_backend_review" if configured else "migration_candidate"
    return "client_dns", reason, True


def assess(
    comparison, client_report, policy_report, policies, ledger, targets, indexed
):
    """Combine exact declarations, configuration, policy and observed DNS evidence."""
    clients = {row["hostname"]: row for row in client_report["rows"]}
    planned = {row["hostname"]: row for row in policy_report["rows"]}
    desired = {row["hostname"]: row for row in comparison["rows"]}
    pending = ledger["pending"] is not None
    rows = []
    for name in sorted(desired.keys() | clients.keys()):
        item = desired.get(name, {})
        client = clients.get(name)
        address = item.get("address") or (client["address"] if client else None)
        declared = (name, address) in targets
        policy = item.get("local_policy_status")
        owner = ownership(name, address, policies, ledger)
        policy_preview = planned.get(name, {})
        potential = False
        backend, reason = "review", "declaration_or_dns_conflict"
        if client and client["decision"] == "retired":
            reason = "retired_declaration"
        elif not declared:
            reason = "not_uniquely_declared"
        elif (
            item.get("status") not in {"candidate", "matched"}
            or item.get("in_configured_lan") is not True
            or (client and client["address"] != address)
        ):
            reason = "declaration_or_dns_conflict"
        elif client and client["decision"] in CLIENT_DECISIONS:
            backend, reason, potential = client_choice(
                client, owner, policy, pending, ledger["pilot_verified"]
            )
            if (
                potential or reason == "migration_waiting_for_connected_identity"
            ) and not migration_policy_supported(name, policies, ledger):
                backend, reason, potential = "review", "policy_metadata_review", False
        elif owner in {"conflict", "drift"}:
            reason = "ownership_conflict"
        elif client and client["decision"] not in FALLBACK_DECISIONS:
            reason = "client_evidence_conflict"
        elif any(
            enabled and (fixed == address or configured_name == name)
            for _, fixed, enabled, configured_name in indexed
        ):
            reason = "existing_client_dns_requires_review"
        elif policy == "matched":
            backend, reason = "policy_engine", "existing_policy"
        elif policy == "absent" and owner == "unowned":
            status = policy_preview.get("status")
            if status == "already_resolves":
                reason = "already_resolves_source_unknown"
            elif status == "proposed_create" and not pending:
                backend, reason = "policy_engine", "policy_create_candidate"
            else:
                reason = "policy_create_prerequisites_incomplete"
        rows.append(
            {
                "hostname": name,
                "address": address,
                "backend": backend,
                "reason": reason,
                "declared": declared,
                "policy_status": policy,
                "policy_ownership": owner,
                "policy_preview": policy_preview.get("status"),
                "client_decision": client["decision"] if client else None,
                "client_review_reason": client.get("reason") if client else None,
                "reservation": client["reservation"] if client else None,
                "client_dns": client["client_dns"] if client else None,
                "connected_identity": client["connected_identity"] if client else None,
                "forward": (
                    client["forward"]
                    if client and client["forward"] != "not_checked"
                    else policy_preview.get("forward")
                ),
                "reverse": (
                    client["reverse"]
                    if client and client["reverse"] != "not_checked"
                    else policy_preview.get("reverse")
                ),
                "potential_policy_saving": potential,
            }
        )
    return {
        "schema_version": 1,
        "mode": "read_only_hybrid_dns_plan",
        "source_zone": comparison["source_zone"],
        "configured_lan": comparison["configured_lan"],
        "counts": dict(sorted(Counter(row["backend"] for row in rows).items())),
        "reason_counts": dict(sorted(Counter(row["reason"] for row in rows).items())),
        "capacity": {
            "live_policies": len(policies),
            "owned_policies": len(ledger["owned"]),
            "potential_policy_savings": sum(
                row["potential_policy_saving"] for row in rows
            ),
        },
        "client_configuration_counts": client_report["client_configuration_counts"],
        "pending_policy_operation": pending,
        "policy_pilot_verified": ledger["pilot_verified"],
        "rows": rows,
        "caveat": (
            "Read-only preference and opportunity assessment, not an apply plan. "
            "Savings are potential only; matching DNS does not prove its source "
            "or shared quota behavior. No ownership, writes or deletion authorized."
        ),
    }


def run():
    live = load_live()
    entries = load_inventory_entries(Path("/config/static-hosts.json"))
    clients = all_rows(live.config, live.key, "clients", live.site)
    configurations = get_client_configurations(live.config, live.key, live.site)
    indexed = configuration_index(configurations)
    targets = automatic_targets(live.comparison["source_zone"])
    path = Path("/data/unifi-ownership.json")
    ledger = load_ledger(path, live.target)
    client_report = review(
        live.comparison,
        entries,
        clients,
        live.config[0],
        configurations=configurations,
    )
    # Reuse the existing policy preview only for non-client candidates.
    client_names = {
        row["hostname"]
        for row in client_report["rows"]
        if row["decision"] in CLIENT_DECISIONS
    }
    policy_report = preview(
        {
            **live.comparison,
            "rows": [
                row
                for row in live.comparison["rows"]
                if row["hostname"] not in client_names
                and (row["hostname"], row["address"]) in targets
            ],
        },
        live.config[0],
        live.inputs,
    )
    policies = all_rows(live.config, live.key, "dns", live.site)
    if (
        policy_fingerprint(policies) != live.policies_id
        or load_ledger(path, live.target) != ledger
    ):
        raise ValueError("Policy or ownership evidence changed during assessment")
    report = assess(
        live.comparison,
        client_report,
        policy_report,
        policies,
        ledger,
        targets,
        indexed,
    )
    encoded = json.dumps(report)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise ValueError("Hybrid DNS plan contains a credential echo")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    signal.alarm(120)
    try:
        started_at = int(time.time())
        report = run()
        save_assessment(Path("/data"), report, started_at)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("UniFi hybrid DNS plan — READ ONLY")
            print(json.dumps(report["counts"], sort_keys=True))
            print(json.dumps(report["capacity"], sort_keys=True))
            for row in report["rows"]:
                detail = row["client_review_reason"]
                print(
                    f"{row['hostname']} {row['address'] or '-'}: "
                    f"{row['backend']}; {row['reason']}"
                    + (f"; {detail}" if detail else "")
                )
            print(report["caveat"])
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
            "Hybrid DNS plan unavailable; check live evidence and ownership.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
