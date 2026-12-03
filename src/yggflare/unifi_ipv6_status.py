"""Saved aggregate evidence for the periodic UniFi IPv6 assessment."""

import time
from collections import Counter

from job_status import UNIFI_IPV6_JOB, read_jobs
from traefik_inventory import read, write

FILENAME = "unifi-ipv6-assurance.json"
INTERVAL = 3600
FRESH_SECONDS = 2 * INTERVAL
DNS_OUTCOMES = ("matched", "mismatch", "absent", "ambiguous", "unavailable")
NETWORK_OUTCOMES = ("reported", "not_reported", "unavailable")
RA_OUTCOMES = ("observed", "no_reply", "not_observed", "unavailable")
RESOLVER_SCOPES = ("configured", "link_local", "outside_scope")
COUNT_GROUPS = {
    "aaaa": DNS_OUTCOMES,
    "ptr": DNS_OUTCOMES,
    "networks": NETWORK_OUTCOMES,
    "ra_interfaces": RA_OUTCOMES,
    "rdnss_observations": RESOLVER_SCOPES,
}
DNS_STATUS = {
    "matched": "matched",
    "mismatch": "mismatch",
    "nodata": "absent",
    "nxdomain": "absent",
    "ambiguous_expectation": "ambiguous",
}


def _counts(values, allowed):
    observed = Counter(values)
    if set(observed) - set(allowed):
        raise ValueError("Unexpected IPv6 assessment classification")
    return {key: observed[key] for key in allowed}


def save_assessment(data, report, started_at):
    """Persist only counts and timestamps, including explicit partial evidence."""
    dns = report["dns"]["replies"]
    ra = report["router_advertisements"]
    interfaces = ra["interfaces"]
    ra_enabled = ra["status"] == "sampled"
    counts = {
        kind.lower(): _counts(
            (
                DNS_STATUS.get(row["status"], "unavailable")
                for row in dns
                if row["type"] == kind
            ),
            DNS_OUTCOMES,
        )
        for kind in ("AAAA", "PTR")
    }
    counts["networks"] = _counts(
        (row["status"] for row in report["networks"]), NETWORK_OUTCOMES
    )
    if ra_enabled:
        counts["ra_interfaces"] = _counts(
            (row["status"] for row in interfaces), RA_OUTCOMES
        )
        if counts["ra_interfaces"]["observed"]:
            counts["rdnss_observations"] = _counts(
                (
                    resolver["scope"]
                    for row in interfaces
                    for router in row["routers"]
                    for resolver in router["rdnss"]
                ),
                RESOLVER_SCOPES,
            )
    document = {
        "version": 1,
        "started_at": started_at,
        "scope_count": len(report["scopes"]),
        "ra_sampled": ra_enabled,
        "counts": counts,
    }
    if not _valid(document, time.time()):
        raise ValueError("Invalid IPv6 assurance summary")
    write(data / FILENAME, document)


def _valid(document, now):
    started = document.get("started_at")
    scopes = document.get("scope_count")
    ra = document.get("ra_sampled")
    counts = document.get("counts")
    if (
        type(started) is not int
        or not 0 < started <= now
        or type(scopes) is not int
        or not 1 <= scopes <= 32
        or type(ra) is not bool
        or not isinstance(counts, dict)
        or not {"aaaa", "ptr", "networks"} <= counts.keys() <= COUNT_GROUPS.keys()
        or ("ra_interfaces" in counts) != ra
    ):
        return False
    for group, values in counts.items():
        if (
            not isinstance(values, dict)
            or values.keys() != set(COUNT_GROUPS[group])
            or any(
                type(value) is not int or not 0 <= value <= 512
                for value in values.values()
            )
        ):
            return False
    interfaces = counts.get("ra_interfaces", {})
    return (
        sum(counts["aaaa"].values()) + sum(counts["ptr"].values()) <= 512
        and sum(counts["networks"].values()) <= 32
        and (not ra or 1 <= sum(interfaces.values()) <= 4)
        and ("rdnss_observations" in counts) == bool(interfaces.get("observed"))
        and sum(counts.get("rdnss_observations", {}).values()) <= 256
    )


def saved(data, *, now=None):
    """Read only allowlisted counts and the independent scheduler outcome."""
    now = time.time() if now is None else now
    document = read(data / FILENAME)
    jobs = read_jobs(data) or {}
    status = jobs.get("jobs", {}).get(UNIFI_IPV6_JOB, {}).get("status")
    result = {
        "available": False,
        "fresh": False,
        "complete": None,
        "last_collection": (
            status
            if status in ("succeeded", "failed", "interrupted", "completion_unknown")
            else "unknown"
        ),
        "dhcpv6_dns_delivery": "not_observed",
    }
    if not _valid(document, now):
        return result
    counts = document["counts"]
    return {
        **result,
        "available": True,
        "fresh": now - document["started_at"] <= FRESH_SECONDS,
        "complete": not any(group.get("unavailable") for group in counts.values()),
        "started_at": document["started_at"],
        "scope_count": document["scope_count"],
        "ra_sampled": document["ra_sampled"],
        "counts": counts,
    }
