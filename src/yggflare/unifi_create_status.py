"""Private, bounded observations of the automatic DNS create planner.

This evidence never authorizes a write. Only fixed aggregate values leave
the private state directory through metrics.
"""

import re
import time
from collections import Counter

from traefik_inventory import read, write
from unifi_api import hostname, row_id
from unifi_dns import ipv4
from yggflare_env import getenv

FILE = "unifi-create-observations.json"
LIFECYCLE_FILE = "unifi-create-lifecycle.json"
MAX_ROWS = 4000
MAX_TRANSITIONS = 8
STATUSES = (
    "already_resolves",
    "ambiguous_forward",
    "ambiguous_reverse",
    "additional_address_or_alias",
    "configured_lan_boundary",
    "declaration_duplicate_name",
    "declaration_excluded",
    "declaration_invalid_address",
    "declaration_shared_address",
    "forward_review",
    "forwarding_or_wildcard_conflict",
    "local_conflict",
    "matched",
    "out_of_scope",
    "outside_configured_lan",
    "owned_address_conflict",
    "owned_matching_policy",
    "owned_review",
    "proposed_create",
    "proxied_or_unknown",
    "reverse_review",
    "source_address_mismatch",
    "source_missing",
    "unresolved_reverse",
    "unsupported_name",
    "unknown",
)
SATISFIED = {"matched", "owned_matching_policy", "already_resolves"}
EXCLUDED = {
    "declaration_duplicate_name",
    "declaration_excluded",
    "declaration_invalid_address",
    "declaration_shared_address",
}


def project(
    comparison, targets, ledger, report, exclusions=None, *, matching_owned_ids
):
    """Explain exclusions from the exact automatic planner, not a second plan."""
    scoped = {row["hostname"]: row for row in report.get("rows", [])}
    proposed = {(op["domain"], op["ipv4Address"]) for op in report["operations"]}
    owned = {
        (entry["operation"]["domain"], entry["operation"]["ipv4Address"]): entry[
            "policy_id"
        ]
        for entry in ledger["owned"]
    }
    names = {name for name, _ in owned}
    addresses = {address for _, address in owned}
    rows = dict(exclusions or {})
    seen = set()
    seen_names = set()
    for row in comparison["rows"]:
        pair = (row["hostname"], row["address"])
        seen.add(pair)
        seen_names.add(pair[0])
        if pair not in targets:
            status = rows.get(pair, "declaration_excluded")
        elif pair in owned:
            status = (
                "owned_matching_policy"
                if row.get("status") == "matched" and owned[pair] in matching_owned_ids
                else "owned_review"
            )
        elif pair[0] in names or pair[1] in addresses:
            status = "owned_address_conflict"
        elif pair in proposed:
            status = "proposed_create"
        else:
            status = scoped.get(pair[0], {}).get("status", "unknown")
        rows[pair] = status if status in STATUSES else "unknown"
    for pair in targets - seen:
        rows[pair] = (
            "source_address_mismatch" if pair[0] in seen_names else "source_missing"
        )
    return rows


def valid_time(value, now):
    return type(value) in (int, float) and 0 < value <= now


def saved(data, now=None):
    """Validate private state before using timestamps or exposing aggregates."""
    now = time.time() if now is None else now
    document = read(data / FILE)
    rows = document.get("rows")
    observed = document.get("observed_at")
    gap = document.get("max_gap")
    sampled = document.get("sampled_at")
    if (
        not isinstance(rows, list)
        or len(rows) > MAX_ROWS
        or not valid_time(observed, now)
        or not valid_time(sampled, observed)
        or type(gap) is not int
        or not 120 <= gap <= 7260
        or type(document.get("complete")) is not bool
        or document.get("reason")
        not in ("observed", "mutation", "pending", "retirement", "failed")
        or not isinstance(document.get("target"), str)
        or document["complete"] != (document["reason"] == "observed")
    ):
        return {}
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "hostname",
            "address",
            "status",
            "first_seen",
            "status_since",
            "eligible_since",
            "unfulfilled_since",
            "transitions",
        }:
            return {}
        name, address = row.get("hostname"), row.get("address")
        if (
            not isinstance(name, str)
            or hostname(name) != name
            or (
                address is not None
                and (not isinstance(address, str) or ipv4(address) is None)
            )
            or (name, address) in seen
            or row.get("status") not in STATUSES
            or not valid_time(row.get("first_seen"), observed)
            or not valid_time(row.get("status_since"), observed)
            or row["first_seen"] > row["status_since"]
            or not isinstance(row.get("transitions"), list)
            or len(row["transitions"]) > MAX_TRANSITIONS
        ):
            return {}
        seen.add((name, address))
        for transition in row["transitions"]:
            if (
                not isinstance(transition, dict)
                or set(transition) != {"at", "status"}
                or transition.get("status") not in STATUSES
                or not valid_time(transition.get("at"), observed)
            ):
                return {}
        for field in ("eligible_since", "unfulfilled_since"):
            value = row.get(field)
            if value is not None and (
                not valid_time(value, observed) or value < row["first_seen"]
            ):
                return {}
        if (row.get("eligible_since") is not None) != (
            row["status"] == "proposed_create"
        ):
            return {}
        if (row.get("unfulfilled_since") is not None) != (
            row["status"] not in SATISFIED | EXCLUDED
        ):
            return {}
    return document


def observe(data, target, statuses, *, now=None, interval=60):
    """Observe current identities only; never backdate across an evidence gap."""
    now = time.time() if now is None else now
    gap = 2 * interval + 60
    if len(statuses) > MAX_ROWS or not 120 <= gap <= 7260:
        raise ValueError("Invalid create observation scope")
    previous = saved(data, now)
    if previous.get("target") != target:
        previous = {}
    old_rows = {
        (row["hostname"], row["address"]): row for row in previous.get("rows", [])
    }
    continuous = previous.get("reason") in {
        "observed",
        "mutation",
    } and now - previous.get("sampled_at", 0) <= min(gap, previous.get("max_gap", gap))
    rows = []
    for (name, address), status in sorted(
        statuses.items(), key=lambda item: (item[0][0], item[0][1] or "")
    ):
        old = old_rows.get((name, address), {})
        same = continuous and old.get("status") == status
        transitions = old.get("transitions", [])
        if not same:
            transitions = transitions + [{"at": now, "status": status}]
        unfulfilled = status not in SATISFIED | EXCLUDED
        rows.append(
            {
                "hostname": name,
                "address": address,
                "status": status,
                "first_seen": old.get("first_seen", now),
                "status_since": old["status_since"] if same else now,
                "eligible_since": (
                    old.get("eligible_since") or now
                    if same and status == "proposed_create"
                    else now if status == "proposed_create" else None
                ),
                "unfulfilled_since": (
                    (old.get("unfulfilled_since") if continuous else None) or now
                    if unfulfilled
                    else None
                ),
                "transitions": transitions[-MAX_TRANSITIONS:],
            }
        )
    write(
        data / FILE,
        {
            "version": 1,
            "target": target,
            "observed_at": now,
            "sampled_at": now,
            "max_gap": gap,
            "complete": True,
            "reason": "observed",
            "rows": rows,
        },
        durable=True,
    )


def invalidate(data, reason="failed"):
    """Preserve historical evidence without advertising stale eligibility."""
    if reason not in {"mutation", "pending", "retirement", "failed"}:
        raise ValueError("Invalid observation interruption")
    document = saved(data)
    if document and (document["complete"] or document["reason"] != reason):
        write(
            data / FILE,
            {**document, "complete": False, "reason": reason},
            durable=True,
        )


def mark_verified(data, target, operation, *, now=None):
    """Update only a just-verified candidate; other rows retain preflight age."""
    now = time.time() if now is None else now
    document = saved(data, now)
    if (
        not document
        or document["target"] != target
        or document["reason"] != "mutation"
        or now - document["sampled_at"] > document["max_gap"]
    ):
        return
    matches = [
        row
        for row in document["rows"]
        if row["hostname"] == operation["domain"]
        and row["address"] == operation["ipv4Address"]
        and row["status"] == "proposed_create"
    ]
    if len(matches) != 1:
        return
    row = matches[0]
    row.update(
        status="owned_matching_policy",
        status_since=now,
        eligible_since=None,
        unfulfilled_since=None,
        transitions=(
            row["transitions"] + [{"at": now, "status": "owned_matching_policy"}]
        )[-MAX_TRANSITIONS:],
    )
    document.update(complete=True, reason="observed", observed_at=now)
    write(data / FILE, document, durable=True)


def aggregate(data, now=None):
    now = time.time() if now is None else now
    return summarize(saved(data, now), now)


def summarize(document, now):
    fresh = bool(
        document
        and document["complete"]
        and now - document["sampled_at"] <= document["max_gap"]
    )
    result = {"available": bool(document), "fresh": fresh}
    if not fresh:
        return result
    rows = document["rows"]
    counts = Counter(row["status"] for row in rows)
    result["counts"] = {status: counts[status] for status in STATUSES}
    result["sampled_at"] = document["sampled_at"]
    for key in ("eligible_since", "unfulfilled_since"):
        timestamps = [row[key] for row in rows if row.get(key) is not None]
        result[key] = min(timestamps) if timestamps else None
    return result


EVENTS = (
    "acknowledged_at",
    "verified_at",
    "notice_accepted_at",
    "notice_unconfirmed_at",
)


def lifecycle(data, now=None, *, target=None):
    """Read bounded private per-policy timestamps; legacy entries stay unknown."""
    now = time.time() if now is None else now
    document = read(data / LIFECYCLE_FILE)
    items = document.get("policies")
    if (
        not isinstance(document.get("target"), str)
        or (target is not None and document["target"] != target)
        or not isinstance(items, dict)
        or len(items) > MAX_ROWS
    ):
        return {}
    for identifier, item in items.items():
        if (
            row_id(identifier) != identifier
            or not isinstance(item, dict)
            or set(item) - {"hostname", "address", *EVENTS}
            or not isinstance(item.get("hostname"), str)
            or hostname(item["hostname"]) != item["hostname"]
            or ipv4(item.get("address")) is None
            or any(
                not valid_time(item[event], now) for event in EVENTS if event in item
            )
        ):
            return {}
    return items


def record_event(data, entry, event, *, target, now=None):
    """Record an observed durable milestone; never infer one from a later event."""
    if event not in EVENTS:
        raise ValueError("Unknown create lifecycle event")
    now = time.time() if now is None else now
    identifier = entry["policy_id"]
    if row_id(identifier) != identifier:
        raise ValueError("Invalid lifecycle policy ID")
    operation = entry["operation"]
    items = lifecycle(data, now, target=target)
    identity = {
        "hostname": operation["domain"],
        "address": operation["ipv4Address"],
    }
    item = items.get(identifier, identity)
    if any(item.get(key) != value for key, value in identity.items()):
        item = identity
    items[identifier] = {**item, event: item.get(event, now)}
    if len(items) > MAX_ROWS:
        oldest = sorted(
            items, key=lambda key: max(items[key].get(event, 0) for event in EVENTS)
        )
        for key in oldest[: len(items) - MAX_ROWS]:
            del items[key]
    write(
        data / LIFECYCLE_FILE,
        {"version": 1, "target": target, "policies": items},
        durable=True,
    )


def scheduler_settings():
    """Only configured scheduler intent, not evidence that the worker is alive."""
    enabled = getenv("YGGFLARE_UNIFI_AUTO_APPLY", "false")
    raw = getenv("YGGFLARE_UNIFI_APPLY_INTERVAL_SECONDS", "60")
    if enabled not in ("true", "false"):
        return None, None
    if not re.fullmatch(r"[0-9]{1,4}", raw) or not 30 <= int(raw) <= 3600:
        return enabled == "true", None
    # Covers normal retry, slow serial network scan and bounded apply runtime.
    return enabled == "true", max(600, int(raw) + 540)


def private_report(data, selected=""):
    """Local operator-only evidence. Never expose raw ledger or resource IDs."""
    if selected and hostname(selected) != selected:
        raise ValueError("Invalid selected hostname")
    now = time.time()
    document = saved(data, now)
    summary = summarize(document, now)
    rows = [
        row
        for row in document.get("rows", [])
        if not selected or row["hostname"] == selected
    ]
    events = [
        item
        for item in lifecycle(data, now, target=document.get("target")).values()
        if not selected or item["hostname"] == selected
    ]
    return {
        "available": summary["available"],
        "fresh": summary["fresh"],
        "sampled_at": document.get("sampled_at"),
        "reason": document.get("reason"),
        "rows": rows,
        "lifecycle": sorted(events, key=lambda row: (row["hostname"], row["address"])),
    }
