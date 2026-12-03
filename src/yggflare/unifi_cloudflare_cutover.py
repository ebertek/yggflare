"""Review how removing one Cloudflare A record would change UniFi planning."""

import argparse
import http.client
import ipaddress
import json
import signal
import sys
from pathlib import Path

from cloudflare_api import CloudflareError
from cloudflare_internal_retirement import checked_records, mentions, normalized
from cloudflare_retained_dns import load_retained_dns
from cloudflare_static_dns import load_inventory_entries
from unifi_api import all_rows, hostname
from unifi_apply import automatic_targets
from unifi_dns import plan
from unifi_dns_verify import query
from unifi_reconcile_plan import load_live, policy_fingerprint


def reverse_evidence(comparison, address):
    return next(
        (
            {
                "names": len(row["hostnames"]),
                "canonical_hostname": row["canonical_hostname"],
                "selection": row["selection"],
            }
            for row in comparison["reverse_expectations"]
            if row["address"] == address
        ),
        {"names": 0, "canonical_hostname": None, "selection": "absent"},
    )


def reply_status(gateway, name, kind, expected, observe):
    status, answers = observe(gateway, name, kind)
    if status != "answered":
        return status
    if expected is None:
        return "ambiguous_expectation"
    return "matched" if answers == [expected] else "mismatch"


def review(live, selected, policies, entries, retained, targets, observe=query):
    zone = live.comparison["source_zone"]
    lan = ipaddress.IPv4Network(live.comparison["configured_lan"])
    if (
        not selected
        or hostname(selected) != selected
        or not selected.endswith("." + zone)
    ):
        raise ValueError("Select one exact internal hostname")
    if not isinstance(live.records, tuple) or not live.records:
        raise ValueError("Complete internal Cloudflare DNS is required")
    if policy_fingerprint(policies) != live.policies_id:
        raise ValueError("UniFi policy evidence changed during cutover review")
    records = checked_records(list(live.records))
    matches = [
        row
        for row in records
        if normalized(row["name"]) == selected and row["type"] == "A"
    ]
    if len(matches) != 1 or matches[0].get("proxied") is not False:
        raise ValueError("Cutover review requires one unproxied Cloudflare A record")
    removed = matches[0]
    address = removed["content"]
    ip = ipaddress.IPv4Address(address)
    if (
        str(ip) != address
        or ip not in lan
        or ip in (lan.network_address, lan.broadcast_address)
    ):
        raise ValueError("Selected record lies outside usable LAN scope")
    remaining = [row for row in records if row is not removed]
    hypothetical = plan(remaining, policies, zone, lan)
    before = reverse_evidence(live.comparison, address)
    after = reverse_evidence(hypothetical, address)
    current = next(
        (row for row in live.comparison["rows"] if row["hostname"] == selected), None
    )
    if current is None or current["address"] != address:
        raise ValueError("Selected record is missing from the current planning inputs")
    static = next((entry for entry in entries if entry["hostname"] == selected), None)
    if (selected, address) not in targets:
        declaration = "no_unique_exact_declaration"
    elif static is None:
        declaration = "compose"
    elif static.get("retired") is True:
        declaration = "retired_static_inventory"
    else:
        declaration = "static_inventory"
    retained_references = sum(
        mentions([row["hostname"], row.get("content")], selected, address)
        or row["hostname"] == ip.reverse_pointer
        for row in retained
    )
    related_names = {selected, ip.reverse_pointer}
    record_references = 0
    for row in remaining:
        name = normalized(row["name"])
        if (
            name in related_names
            or name.endswith("." + selected)
            or (name.startswith("*.") and selected.endswith(name[1:]))
            or mentions([row.get("content"), row.get("data")], selected, address)
        ):
            record_references += 1
    canonical = before["canonical_hostname"]
    result = {
        "mode": "read_only_cloudflare_a_cutover_review",
        "hostname": selected,
        "declaration": declaration,
        "declared_companion_count": (
            len(static.get("additional_ipv4", [])) if static else 0
        ),
        "declared_alias_count": len(static.get("aliases", [])) if static else 0,
        "retained_dns_references": retained_references,
        "other_internal_record_references": record_references,
        "current_planner_status": current["status"],
        "current_policy_status": current.get("local_policy_status"),
        "current_reverse_expectation": before,
        "simulated_reverse_expectation": after,
        "simulated_planner_has_hostname": any(
            row["hostname"] == selected for row in hypothetical["rows"]
        ),
        "gateway_forward": reply_status(
            live.config[0], selected + ".", "A", address, observe
        ),
        "gateway_reverse": reply_status(
            live.config[0],
            ip.reverse_pointer + ".",
            "PTR",
            canonical + "." if canonical else None,
            observe,
        ),
        "resolver_independence_verified": False,
        "caveat": (
            "Simulation omits the selected A record from planning only. "
            "Gateway replies were observed before any change. "
            "Independent resolver coverage and a replacement desired source require review."
        ),
    }
    encoded = json.dumps(result)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise ValueError("Cutover review contains a credential echo")
    return result


def run(selected):
    live = load_live()
    policies = all_rows(live.config, live.key, "dns", live.site)
    inventory = Path("/config/static-hosts.json")
    retained_dns = Path("/config/retained-dns.json")
    zone = live.comparison["source_zone"]
    entries = load_inventory_entries(inventory)
    retained = load_retained_dns(retained_dns)
    targets = automatic_targets(zone)
    result = review(live, selected, policies, entries, retained, targets)
    if (
        load_live().inputs != live.inputs
        or load_inventory_entries(inventory) != entries
        or load_retained_dns(retained_dns) != retained
        or automatic_targets(zone) != targets
    ):
        raise ValueError("DNS or declaration evidence changed during cutover review")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    signal.alarm(120)
    try:
        result = run(args.hostname)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(f"Cloudflare A cutover review for {result['hostname']}")
            print(f"Current planning evidence: {result['current_planner_status']}")
            print(f"Exact declaration: {result['declaration']}")
            print(result["caveat"])
        return 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        RecursionError,
        CloudflareError,
        http.client.HTTPException,
    ):
        print(
            "Cloudflare A cutover review unavailable; check scoped DNS and declarations.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
