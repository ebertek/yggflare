"""Read-only review of canonical PTR names for shared internal IPv4 addresses."""

import argparse
import http.client
import ipaddress
import json
import signal
import sys
from collections import Counter
from pathlib import Path

from cloudflare_api import CloudflareError
from cloudflare_static_dns import MAX_ADDITIONAL, MAX_ALIASES, load_inventory_entries
from unifi_api import hostname
from unifi_apply import automatic_targets
from unifi_dns import CANONICAL_TAG, is_rfc1918
from unifi_dns_verify import query, verify
from unifi_reconcile_plan import load_live


def review(comparison, gateway, declared, observe=verify):
    """Suggest tags from exact declarations; never authorize policy changes."""
    lan = ipaddress.IPv4Network(comparison["configured_lan"])
    shared = [
        row for row in comparison["reverse_expectations"] if len(row["hostnames"]) > 1
    ]
    addresses = {
        row["address"] for row in shared if ipaddress.IPv4Address(row["address"]) in lan
    }
    by_name = {row["hostname"]: row for row in comparison["rows"]}
    eligible = [
        row
        for row in comparison["rows"]
        if row["address"] in addresses and row["status"] == "ambiguous_reverse"
    ]
    observed = {}
    if eligible:
        result = observe({**comparison, "rows": eligible}, gateway)
        observed = {(row["type"], row["name"]): row for row in result["rows"]}

    rows = []
    for group in shared:
        address = group["address"]
        names = group["hostnames"]
        exact = sorted(name for name in names if (name, address) in declared)
        selected = group["canonical_hostname"]
        selection = group["selection"]
        suggestion = None
        if address not in addresses:
            decision = "outside_configured_lan"
        elif selection == "cloudflare_tag":
            decision = "explicit_canonical"
        elif selection != "ambiguous":
            decision = selection
        elif len(exact) == 1:
            decision = "suggest_tag"
            suggestion = exact[0]
        else:
            decision = "manual_selection"

        reverse_name = ipaddress.IPv4Address(address).reverse_pointer + "."
        ptr = observed.get(("PTR", reverse_name))
        rows.append(
            {
                "address": address,
                "hostnames": [
                    {
                        "hostname": name,
                        "declared": name in exact,
                        "cloudflare_status": by_name[name]["status"],
                        "local_policy_status": by_name[name].get("local_policy_status"),
                        "forward": observed.get(("A", name + ".")),
                    }
                    for name in names
                ],
                "selection": selection,
                "canonical_hostname": selected,
                "suggested_hostname": suggestion,
                "decision": decision,
                "reverse": ptr,
            }
        )
    return {
        "mode": "read_only_canonical_review",
        "source_zone": comparison["source_zone"],
        "configured_lan": comparison["configured_lan"],
        "canonical_tag": CANONICAL_TAG,
        "counts": dict(sorted(Counter(row["decision"] for row in rows).items())),
        "rows": rows,
        "caveat": (
            "Suggestions require review; no tags or DNS policies are changed. "
            "Missing observations are not proof of absence."
        ),
    }


def reply(gateway, name, kind, expected, observe):
    status, answers = observe(gateway, name, kind)
    if status == "answered":
        return "matched" if set(answers) == expected else "mismatch"
    return status


def declaration_review(unifi, entries, targets, selected, observe=query):
    """Observe exactly one declared alias or companion group at the gateway."""
    zone = unifi.comparison["source_zone"]
    lan = ipaddress.IPv4Network(unifi.comparison["configured_lan"])
    if (
        not selected
        or hostname(selected) != selected
        or not selected.endswith("." + zone)
    ):
        raise ValueError("Select one exact primary internal hostname")
    matched = [entry for entry in entries if entry["hostname"] == selected]
    if len(matched) != 1 or matched[0].get("retired") is True:
        raise ValueError("One active primary declaration is required")
    entry = matched[0]
    primary = entry["ipv4"]
    aliases = entry.get("aliases", [])
    companions = entry.get("additional_ipv4", [])
    if (selected, primary) not in targets or not (aliases or companions):
        raise ValueError(
            "An exact primary with a declared alias or companion is required"
        )
    if len(aliases) > MAX_ALIASES or len(companions) > MAX_ADDITIONAL:
        raise ValueError("Declared alias group exceeds the query limit")
    addresses = {primary, *companions}
    for address in addresses:
        ip = ipaddress.IPv4Address(address)
        if (
            str(ip) != address
            or ip not in lan
            or not is_rfc1918(ip)
            or ip in (lan.network_address, lan.broadcast_address)
        ):
            raise ValueError("Declared group has an address outside usable LAN scope")
    canonical = selected + "."
    forward = reply(unifi.config[0], canonical, "A", addresses, observe)
    alias_replies = [
        {
            "hostname": alias,
            "cname": reply(unifi.config[0], alias + ".", "CNAME", {canonical}, observe),
        }
        for alias in aliases
    ]
    reverse = {row["address"]: row for row in unifi.comparison["reverse_expectations"]}
    address_replies = []
    for address in sorted(addresses, key=ipaddress.IPv4Address):
        ip = ipaddress.IPv4Address(address)
        shared = any(
            (other["ipv4"] == address or address in other.get("additional_ipv4", []))
            for other in entries
            if other is not entry
        ) or any(
            name != selected for name in reverse.get(address, {}).get("hostnames", [])
        )
        address_replies.append(
            {
                "address": address,
                "role": "primary" if address == primary else "companion",
                "shared_address_evidence": shared,
                "current_cloudflare_canonical": reverse.get(address, {}).get(
                    "canonical_hostname"
                ),
                "ptr": reply(
                    unifi.config[0],
                    ip.reverse_pointer + ".",
                    "PTR",
                    {canonical},
                    observe,
                ),
            }
        )
    return {
        "mode": "read_only_declared_alias_companion_review",
        "hostname": selected,
        "forward": forward,
        "aliases": alias_replies,
        "addresses": address_replies,
        "caveat": (
            "Replies describe the configured gateway. Shared addresses and "
            "matching aliases require independent backend and canonical ownership evidence "
            "before any policy change."
        ),
    }


def declared_run(selected):
    live = load_live()
    path = Path("/config/static-hosts.json")
    entries = load_inventory_entries(path)
    zone = live.comparison["source_zone"]
    targets = automatic_targets(zone)
    result = declaration_review(live, entries, targets, selected)
    if (
        load_live().inputs != live.inputs
        or load_inventory_entries(path) != entries
        or automatic_targets(zone) != targets
    ):
        raise ValueError("DNS or declaration evidence changed during alias review")
    encoded = json.dumps(result)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise ValueError("Alias review contains a credential echo")
    return result


def run():
    live = load_live()
    declared = automatic_targets(live.comparison["source_zone"])
    result = review(live.comparison, live.config[0], declared)
    encoded = json.dumps(result)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise ValueError("Canonical review contains a credential echo")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--declared-host")
    args = parser.parse_args()
    signal.alarm(120)
    try:
        result = declared_run(args.declared_host) if args.declared_host else run()
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif args.declared_host:
            print(f"Declared alias and companion review for {result['hostname']}")
            print(f"Gateway A RRset: {result['forward']}")
            for item in result["aliases"]:
                print(f"{item['hostname']}: CNAME={item['cname']}")
            for item in result["addresses"]:
                print(f"{item['address']}: PTR={item['ptr']}")
            print(result["caveat"])
        else:
            print("UniFi canonical PTR review — READ ONLY")
            print(json.dumps(result["counts"], sort_keys=True))
            for row in result["rows"]:
                name = row["canonical_hostname"] or row["suggested_hostname"] or "-"
                print(f"{row['address']}: {row['decision']} {name}")
                for item in row["hostnames"]:
                    forward = item["forward"]
                    status = forward["status"] if forward else "not_checked"
                    print(
                        f"  {item['hostname']}: "
                        f"A={status}; policy={item['local_policy_status'] or '-'}"
                    )
                reverse = row["reverse"]
                print(f"  PTR={reverse['status'] if reverse else 'not_checked'}")
            print(result["caveat"])
        return 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        CloudflareError,
        http.client.HTTPException,
    ):
        print(
            "Canonical PTR review unavailable; check DNS, API and inventory access.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
