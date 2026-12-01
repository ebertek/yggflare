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
from unifi_api import MAX_ROWS, all_rows, get_client_configurations, hostname
from unifi_dns_verify import verify
from unifi_inventory import a_address, mac
from unifi_reconcile_plan import load_live

CAVEAT = (
    "Client settings are reported separately from observed A/PTR responses. "
    "Matching DNS replies do not establish their source. A missing client "
    "configuration is not proof of absence. No migration or writes are authorized."
)


def declared_mac(entry):
    value = entry.get("mac")
    return mac(value.replace("-", ":")) if isinstance(value, str) else None


def configuration_index(rows):
    """Project only the fields needed for local reservation and DNS comparison."""
    if len(rows) > MAX_ROWS:
        raise ValueError("Too many client configurations")
    indexed = []
    for row in rows:
        identity = mac(row.get("mac"))
        fixed = row.get("use_fixedip")
        enabled = row.get("local_dns_record_enabled")
        address = a_address(row.get("fixed_ip"))
        name = hostname(row.get("local_dns_record"))
        if (
            not identity
            or type(fixed) is not bool
            or type(enabled) is not bool
            or (fixed and not address)
            or (enabled and not name)
        ):
            raise ValueError("Invalid UniFi client configuration fields")
        indexed.append((identity, address if fixed else None, enabled, name))
    return indexed


def configuration_status(indexed, identity, address, name):
    """Never infer reservations or ownership from a dynamic address."""
    matches = [row for row in indexed if row[0] == identity]
    if len(matches) > 1:
        return "ambiguous", "unknown", "ambiguous_client_configuration"
    if not matches:
        return "not_observed", "unknown", "client_configuration_not_observed"
    _, fixed, enabled, configured_name = matches[0]
    if any(row[0] != identity and row[1] == address for row in indexed):
        return "conflict", "unknown", "reservation_address_conflict"
    if fixed != address:
        reservation = "disabled" if fixed is None else "mismatch"
        return reservation, "unknown", "reservation_" + reservation
    if any(row[0] != identity and row[2] and row[3] == name for row in indexed):
        return "matched", "conflict", "client_dns_name_conflict"
    if enabled and configured_name != name:
        return "matched", "mismatch", "client_dns_name_conflict"
    if enabled:
        return "matched", "matched", "client_dns_configured"
    return "matched", "disabled", "client_dns_candidate"


def review(
    comparison,
    entries,
    clients,
    gateway,
    selected="",
    observe=verify,
    *,
    configurations=None,
):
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
    indexed = (
        configuration_index(configurations) if configurations is not None else None
    )
    rows, eligible = [], []
    for entry in sorted(entries, key=lambda item: item["hostname"]):
        name, address = entry["hostname"], entry["ipv4"]
        if selected and name != selected:
            continue
        identity = declared_mac(entry)
        desired = by_name.get(name, {})
        choice = choices.get(address, {})
        policy = desired.get("local_policy_status")
        reservation, client_dns = "unknown", "unknown"
        configuration_decision = None
        reason = None
        # Configuration evidence is useful even when DNS eligibility is blocked.
        # It never overrides declaration, alias or gateway safety checks.
        if (
            indexed is not None
            and not entry.get("retired")
            and identity
            and declared_ips[address] == 1
            and declared_macs[identity] == 1
        ):
            reservation, client_dns, configuration_decision = configuration_status(
                indexed, identity, address, name
            )
        if entry.get("retired"):
            decision = "retired"
        elif not identity:
            decision = "missing_declared_mac"
        elif declared_ips[address] != 1 or declared_macs[identity] != 1:
            decision = "ambiguous_declaration"
        elif entry.get("aliases") or entry.get("additional_ipv4"):
            decision = "dns_or_alias_review"
            reason = "declared_alias_or_companion"
        elif not desired:
            decision = "dns_or_alias_review"
            reason = "cloudflare_record_not_observed"
        elif desired.get("address") != address:
            decision = "dns_or_alias_review"
            reason = "cloudflare_address_mismatch"
        elif desired.get("in_configured_lan") is not True:
            decision = "dns_or_alias_review"
            reason = "outside_configured_lan"
        elif desired.get("status") not in {"candidate", "matched"}:
            decision = "dns_or_alias_review"
            reason = desired["status"]
        elif (
            choice.get("selection") != "unique"
            or choice.get("canonical_hostname") != name
        ):
            decision = "dns_or_alias_review"
            reason = "unresolved_canonical_name"
        elif client_ips[address] > 1 or client_macs[identity] > 1:
            decision = "ambiguous_client"
        elif indexed is not None:
            decision = configuration_decision
            if (client_ips[address] or client_macs[identity]) and (
                address,
                identity,
            ) not in pairs:
                decision = "client_identity_conflict"
            if decision in {"client_dns_configured", "client_dns_candidate"}:
                eligible.append({**desired, "status": "candidate"})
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
                "reservation": reservation,
                "client_dns": client_dns,
                "configuration_decision": configuration_decision,
                "declared_alias_count": len(entry.get("aliases", [])),
                "declared_companion_count": len(entry.get("additional_ipv4", [])),
                "reason": reason,
                "connected_identity": (
                    (address, identity) in pairs if identity else False
                ),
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
            if row["decision"] not in {
                "reservation_and_client_dns_review",
                "client_dns_configured",
                "client_dns_candidate",
            }:
                continue
            reverse = ipaddress.IPv4Address(row["address"]).reverse_pointer + "."
            row["forward"] = replies[("A", row["hostname"] + ".")]
            row["reverse"] = replies[("PTR", reverse)]
            if indexed is not None and (
                row["forward"] not in {"matched", "nxdomain", "nodata"}
                or row["reverse"] not in {"matched", "nxdomain", "nodata"}
            ):
                row["decision"] = "gateway_dns_review"
    return {
        "mode": "read_only_client_dns_review",
        "source_zone": comparison["source_zone"],
        "configured_lan": comparison["configured_lan"],
        "counts": dict(sorted(Counter(row["decision"] for row in rows).items())),
        "excluded_configuration_counts": dict(
            sorted(
                Counter(
                    row["configuration_decision"] or "not_assessed"
                    for row in rows
                    if row["decision"] == "dns_or_alias_review"
                ).items()
            )
        ),
        "client_configuration_counts": (
            {
                "records": len(indexed),
                "fixed_ip": sum(row[1] is not None for row in indexed),
                "local_dns_enabled": sum(row[2] for row in indexed),
            }
            if indexed is not None
            else None
        ),
        "rows": rows,
        "caveat": CAVEAT,
    }


def run(selected=""):
    live = load_live()
    entries = load_inventory_entries(Path("/config/static-hosts.json"))
    clients = all_rows(live.config, live.key, "clients", live.site)
    configurations = get_client_configurations(live.config, live.key, live.site)
    report = review(
        live.comparison,
        entries,
        clients,
        live.config[0],
        selected,
        configurations=configurations,
    )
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
                    f"reservation={row['reservation']}; client_dns={row['client_dns']}; "
                    f"reason={row['reason'] or '-'}; "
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
