"""Read-only assessment of client-associated DNS migration candidates."""

import argparse
import http.client
import ipaddress
import json
import signal
import sys
from collections import Counter
from pathlib import Path

from cloudflare_api import CloudflareError
from cloudflare_static_dns import load_inventory_entries
from unifi_api import all_rows, hostname
from unifi_dns_verify import verify
from unifi_inventory import a_address, mac
from unifi_reconcile_plan import load_live

CAVEAT = (
    "Connected client identity is not proof of a DHCP reservation or client DNS "
    "configuration. Matching A/PTR replies do not identify their source. "
    "Offline clients may be absent. No migration or writes are authorized."
)


def declared_mac(entry):
    value = entry.get("mac")
    return mac(value.replace("-", ":")) if isinstance(value, str) else None


def review(comparison, entries, clients, gateway, selected="", observe=verify):
    """Match exact primary declarations; never infer identity from display names."""
    if selected and hostname(selected) != selected:
        raise ValueError("Invalid hostname filter")
    by_name = {row["hostname"]: row for row in comparison["rows"]}
    choices = {row["address"]: row for row in comparison["reverse_expectations"]}
    declared_ips = Counter(entry["ipv4"] for entry in entries)
    declared_macs = Counter(declared_mac(entry) for entry in entries)
    client_ips = Counter(a_address(client.get("ipAddress")) for client in clients)
    client_macs = Counter(mac(client.get("macAddress")) for client in clients)
    pairs = {
        (a_address(client.get("ipAddress")), mac(client.get("macAddress")))
        for client in clients
    }
    rows, eligible = [], []
    for entry in sorted(entries, key=lambda item: item["hostname"]):
        name, address = entry["hostname"], entry["ipv4"]
        if selected and name != selected:
            continue
        identity = declared_mac(entry)
        desired = by_name.get(name, {})
        choice = choices.get(address, {})
        policy = desired.get("local_policy_status")
        if entry.get("retired"):
            decision = "retired"
        elif not identity:
            decision = "missing_declared_mac"
        elif declared_ips[address] != 1 or declared_macs[identity] != 1:
            decision = "ambiguous_declaration"
        elif (
            desired.get("address") != address
            or desired.get("in_configured_lan") is not True
            or desired.get("status") not in {"candidate", "matched"}
            or choice.get("selection") != "unique"
            or choice.get("canonical_hostname") != name
            or entry.get("aliases")
            or entry.get("additional_ipv4")
        ):
            decision = "dns_or_alias_review"
        elif client_ips[address] > 1 or client_macs[identity] > 1:
            decision = "ambiguous_client"
        elif (address, identity) not in pairs:
            decision = (
                "client_identity_conflict"
                if client_ips[address] or client_macs[identity]
                else "client_not_observed"
            )
        else:
            decision = "reservation_and_client_dns_review"
            eligible.append({**desired, "status": "candidate"})
        rows.append(
            {
                "hostname": name,
                "address": address,
                "decision": decision,
                "policy_status": policy,
                "reservation": "unknown",
                "client_dns": "unknown",
                "forward": "not_checked",
                "reverse": "not_checked",
            }
        )
    if selected and not rows:
        raise ValueError("Unknown static inventory hostname")
    if eligible:
        result = observe({**comparison, "rows": eligible}, gateway)
        replies = {(row["type"], row["name"]): row["status"] for row in result["rows"]}
        for row in rows:
            if row["decision"] != "reservation_and_client_dns_review":
                continue
            reverse = ipaddress.IPv4Address(row["address"]).reverse_pointer + "."
            row["forward"] = replies[("A", row["hostname"] + ".")]
            row["reverse"] = replies[("PTR", reverse)]
    return {
        "mode": "read_only_client_dns_review",
        "source_zone": comparison["source_zone"],
        "configured_lan": comparison["configured_lan"],
        "counts": dict(sorted(Counter(row["decision"] for row in rows).items())),
        "rows": rows,
        "caveat": CAVEAT,
    }


def run(selected=""):
    live = load_live()
    entries = load_inventory_entries(Path("/config/static-hosts.json"))
    clients = all_rows(live.config, live.key, "clients", live.site)
    report = review(live.comparison, entries, clients, live.config[0], selected)
    encoded = json.dumps(report)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise ValueError("Client DNS review contains a credential echo")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname", nargs="?", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    signal.alarm(120)
    try:
        report = run(args.hostname)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("UniFi client DNS review — READ ONLY")
            print(json.dumps(report["counts"], sort_keys=True))
            for row in report["rows"]:
                print(
                    f"{row['hostname']} {row['address']}: {row['decision']}; "
                    f"policy={row['policy_status'] or '-'}; "
                    f"A={row['forward']}; PTR={row['reverse']}"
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
            "Client DNS review unavailable; check UniFi, Cloudflare and inventory.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
