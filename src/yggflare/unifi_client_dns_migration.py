"""Single-host migration evidence and separately approved client enablement."""

import argparse
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import secrets
import signal
import sys
from pathlib import Path

from cloudflare_internal_retirement import mentions
from cloudflare_retained_dns import load_retained_dns
from cloudflare_static_dns import load_inventory_entries
from traefik_inventory import read, write
from unifi_api import all_rows, get_client_configurations, hostname, row_id
from unifi_apply import (
    DIGEST,
    UNIFI_KEY_FILE,
    ApplyError,
    automatic_targets,
    load_ledger,
    owned_policy_matches,
)
from unifi_client_dns import declared_mac, review
from unifi_client_dns_pilot import (
    ENABLE_STATE,
    STATE,
    ClientPutRejected,
    prepare_client_put,
    put_same_value,
    settings_digest,
)
from unifi_dns_verify import query_with_ttl
from unifi_hybrid_dns import ownership
from unifi_hybrid_status import ACKNOWLEDGEMENTS, MIGRATION_ENABLE_STATE
from unifi_inventory import mac
from unifi_legacy_claim import check_policy_dependencies
from unifi_migration_intent import (
    NOT_DISPATCHED,
    archive_and_release,
    proven_not_dispatched,
    read_intent,
    release_generation,
)
from unifi_reconcile_plan import fingerprint, load_live, policy_fingerprint
from yggflare_env import getenv


class MigrationError(ValueError):
    """Fixed diagnostic safe for operator output."""


def verified_pilots(compatibility, enablement, target):
    """Require linked, verified same-target compatibility and enablement evidence."""
    for state in (compatibility, enablement):
        if (
            state.get("target") != target
            or state.get("status") != "verified"
            or state.get("stage") != "verified"
            or state.get("acknowledgement") not in ACKNOWLEDGEMENTS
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


def migration_inputs(
    live,
    entries,
    clients,
    configurations,
    policies,
    ledger,
    targets,
    selected,
    pilot,
    *,
    enabled=False,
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
    related = [
        item for item in ledger["owned"] if item["operation"]["domain"] == selected
    ]
    if len(related) != 1:
        raise MigrationError(
            "Exact owned policy is required; unmanaged policy protected"
        )
    if related[0]["manual"] or "legacy" in related[0]:
        raise MigrationError("Manual or legacy policy is protected")
    declarations = [entry for entry in entries if entry["hostname"] == selected]
    if len(declarations) != 1:
        raise MigrationError("Client declaration is not unique")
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
    if enabled is None:
        enabled = row["client_dns"] == "matched"
    address = row["address"]
    if (
        row["decision"]
        != ("client_dns_configured" if enabled else "client_dns_candidate")
        or row["reservation"] != "matched"
        or row["client_dns"] != ("matched" if enabled else "disabled")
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
        or client.get("local_dns_record_enabled") is not enabled
        or client.get("local_dns_record")
        not in ((selected,) if enabled else (None, "", selected))
        or client.get("use_fixedip") is not True
        or client.get("fixed_ip") != address
    ):
        raise MigrationError("Client DNS or reservation settings require manual review")
    owned = related[0]
    operation = owned["operation"]
    matched = [item for item in policies if item.get("id") == owned["policy_id"]]
    if len(matched) != 1 or not owned_policy_matches(matched[0], operation):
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
        "client_dns": "matched" if enabled else "disabled",
        "pilot_fingerprint": pilot,
        "caveat": (
            "Evidence fingerprint only, not an apply approval. No writes or "
            "deletions authorized; post-removal verification and recovery required."
        ),
    }
    if not enabled:
        report["original_dns_name_mode"] = original_dns_name_mode(
            client, selected, report["before_settings_digest"]
        )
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
    return report, identifier, fingerprint(entry)


def migration_report(
    live, entries, clients, configurations, policies, ledger, targets, selected, pilot
):
    return migration_inputs(
        live,
        entries,
        clients,
        configurations,
        policies,
        ledger,
        targets,
        selected,
        pilot,
    )[0]


def load_context(data, selected, *, enabled=False):
    live = load_live()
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
    report, identifier, declaration_digest = migration_inputs(
        live,
        entries,
        clients,
        configurations,
        policies,
        ledger,
        targets,
        selected,
        pilot,
        enabled=enabled,
    )
    if (
        load_ledger(path, live.target) != ledger
        or read(data / STATE) != compatibility
        or read(data / ENABLE_STATE) != enablement
        or policy_fingerprint(all_rows(live.config, live.key, "dns", live.site))
        != live.policies_id
    ):
        raise MigrationError("Policy or pilot evidence changed during review")
    return live, report, identifier, declaration_digest, ledger


def run(selected):
    return load_context(Path("/data"), selected)[1]


def enable_preview(data, selected):
    """Prepare a separate approval that permits only enabling client DNS."""
    try:
        (data / MIGRATION_ENABLE_STATE).lstat()
    except FileNotFoundError:
        pass
    else:
        raise MigrationError("Migration enablement already attempted; inspect journal")
    live, evidence, identifier, declaration, ledger = load_context(data, selected)
    report = {
        **evidence,
        "mode": "client_dns_migration_enable_plan",
        "preflight_fingerprint": evidence["fingerprint"],
        "payload": {
            "local_dns_record": selected,
            "local_dns_record_enabled": True,
        },
        "caveat": (
            "Approval enables client DNS only; the owned policy is retained. "
            "No policy deletion or independent client DNS proof."
        ),
    }
    generation = release_generation(data)
    if generation is not None:
        report["previous_released_intent"] = generation
    report["fingerprint"] = fingerprint(report)
    encoded = json.dumps(report)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise MigrationError("Migration approval contains a credential echo")
    return live, report, identifier, declaration, ledger


def verification_binding(live, identifier, declaration, ledger):
    return fingerprint(
        {
            "target": live.target,
            "inputs": live.inputs,
            "client": identifier,
            "declaration": declaration,
            "ownership": ledger,
        }
    )


def check_migration_context(data, state, *, enabled):
    """Recheck the client and retained policy against the bound enablement."""
    live, report, identifier, declaration, ledger = load_context(
        data, state["hostname"], enabled=enabled
    )
    if enabled is None:
        enabled = report["client_dns"] == "matched"
    expected_current = (
        state["expected_settings_digest"]
        if enabled
        else state["before_settings_digest"]
    )
    if (
        state["target"] != live.target
        or state["verification_binding"]
        != verification_binding(live, identifier, declaration, ledger)
        or state["address"] != report["address"]
        or state["declaration_digest"] != declaration
        or state["policy_digest"] != report["policy_digest"]
        or state["pilot_fingerprint"] != report["pilot_fingerprint"]
        or expected_current != report["before_settings_digest"]
        or state["expected_settings_digest"] != report["expected_settings_digest"]
    ):
        raise MigrationError("Migration verification failed; preserve existing policy")
    return live, report, identifier, declaration, ledger


def verify_enablement(data, path, state):
    """Verify an acknowledged enablement and advance only its local journal."""
    check_migration_context(data, state, enabled=True)
    write(
        path,
        {**state, "status": "verified", "stage": "enabled_policy_retained"},
        durable=True,
    )
    return (
        "Client DNS enabled and verified; owned policy retained (migration incomplete)"
    )


def verified_enablement_state(path, selected):
    state = read(path)
    if (
        not selected
        or hostname(selected) != selected
        or state.get("hostname") != selected
        or state.get("status") != "verified"
        or state.get("stage") != "enabled_policy_retained"
        or state.get("acknowledgement") not in ACKNOWLEDGEMENTS
        or not DIGEST.fullmatch(str(state.get("verification_binding", "")))
    ):
        raise MigrationError("Migration review requires bound, verified enablement")
    return state


def original_dns_name_mode(current, selected, digest):
    """Reconstruct only the four DNS name shapes permitted before enablement."""
    without_name = {
        **current,
        "local_dns_record_enabled": False,
    }
    without_name.pop("local_dns_record", None)
    candidates = {
        "omitted": without_name,
        "null": {**without_name, "local_dns_record": None},
        "empty": {**without_name, "local_dns_record": ""},
        "retained_hostname": {**without_name, "local_dns_record": selected},
    }
    matches = [
        mode
        for mode, settings in candidates.items()
        if settings_digest(settings) == digest
    ]
    if len(matches) != 1:
        raise MigrationError(
            "Original client DNS settings cannot be uniquely reconstructed"
        )
    return matches[0]


def rollback_context(data, selected, *, enabled):
    """Re-read the exact client and journal before reporting rollback evidence."""
    path = data / MIGRATION_ENABLE_STATE
    state = verified_enablement_state(path, selected)
    if not DIGEST.fullmatch(str(state.get("before_settings_digest", ""))):
        raise MigrationError("Enablement journal lacks an original settings digest")
    live, evidence, identifier, _, ledger = check_migration_context(
        data, state, enabled=enabled
    )
    configurations = get_client_configurations(live.config, live.key, live.site)
    matches = [row for row in configurations if row.get("_id") == identifier]
    if (
        len(matches) != 1
        or matches[0].get("local_dns_record_enabled") is not enabled
        or settings_digest(matches[0]) != evidence["before_settings_digest"]
    ):
        raise MigrationError("Client settings changed during rollback review")
    if (
        read(path) != state
        or load_ledger(data / "unifi-ownership.json", live.target) != ledger
        or policy_fingerprint(all_rows(live.config, live.key, "dns", live.site))
        != live.policies_id
    ):
        raise MigrationError("Migration evidence changed during rollback review")
    return live, evidence, matches[0], state


def rollback_review(data, selected):
    """Review exact pre-enablement settings while the verified policy is present."""
    live, evidence, client, state = rollback_context(data, selected, enabled=True)
    mode = original_dns_name_mode(client, selected, state["before_settings_digest"])
    result = {
        "mode": "read_only_client_dns_migration_rollback_review",
        "hostname": selected,
        "original_dns_name_mode": mode,
        "original_dns_enabled": False,
        "original_settings_digest": state["before_settings_digest"],
        "enabled_settings_digest": evidence["before_settings_digest"],
        "policy_digest": evidence["policy_digest"],
        "policy_retained": True,
        "forward": "matched",
        "reverse": "matched",
        "rollback_authorized": False,
        "caveat": (
            "The original settings match the journal digest. Restoring this "
            "exact shape requires a separately verified gateway write workflow."
        ),
    }
    encoded = json.dumps(result)
    if any(secret in encoded for secret in (live.key, live.token) if len(secret) >= 8):
        raise MigrationError("Rollback review contains a credential echo")
    return result


def verify_rollback(data, selected):
    """Verify an externally restored client without issuing or replaying writes."""
    live, evidence, client, state = rollback_context(data, selected, enabled=False)
    result = {
        "mode": "read_only_client_dns_migration_rollback_verification",
        "hostname": selected,
        "original_dns_name_mode": original_dns_name_mode(
            client, selected, state["before_settings_digest"]
        ),
        "original_settings_digest": state["before_settings_digest"],
        "policy_digest": evidence["policy_digest"],
        "policy_retained": True,
        "forward": "matched",
        "reverse": "matched",
        "restored_settings_match": True,
        "caveat": (
            "The original settings and retained policy are observable. "
            "This readback does not establish how they were restored."
        ),
    }
    if any(
        secret in json.dumps(result)
        for secret in (live.key, live.token)
        if len(secret) >= 8
    ):
        raise MigrationError("Rollback verification contains a credential echo")
    return result


def removal_review(data, selected):
    """Prepare a dependency and recovery review while both backends remain present."""
    path = data / MIGRATION_ENABLE_STATE
    state = verified_enablement_state(path, selected)
    live, report, _, declaration, ledger = check_migration_context(
        data, state, enabled=True
    )
    address = report["address"]
    inventory = Path("/config/static-hosts.json")
    retained_dns = Path("/config/retained-dns.json")
    entries = load_inventory_entries(inventory)
    retained = load_retained_dns(retained_dns)
    primary = [entry for entry in entries if entry["hostname"] == selected]
    if len(primary) != 1 or fingerprint(primary[0]) != declaration:
        raise MigrationError("Client declaration changed during removal review")
    if any(
        mentions(
            [
                entry["hostname"],
                entry["ipv4"],
                entry.get("aliases"),
                entry.get("additional_ipv4"),
            ],
            selected,
            address,
        )
        for entry in entries
        if entry is not primary[0]
    ) or any(
        mentions([record["hostname"], record.get("content")], selected, address)
        or (
            record["type"] == "PTR"
            and record["hostname"] == ipaddress.IPv4Address(address).reverse_pointer
        )
        for record in retained
    ):
        raise MigrationError("Private DNS declaration protects the policy target")
    owned = next(
        item for item in ledger["owned"] if item["operation"]["domain"] == selected
    )
    policies = all_rows(live.config, live.key, "dns", live.site)
    if policy_fingerprint(policies) != live.policies_id:
        raise MigrationError("Live policy evidence changed during removal review")
    try:
        check_policy_dependencies(
            live,
            owned["operation"],
            policies,
            owned["policy_id"],
            preserve_primary=True,
        )
    except ApplyError as error:
        raise MigrationError(str(error)) from error
    gateway = live.config[0]
    reverse_name = ipaddress.IPv4Address(address).reverse_pointer + "."
    forward, addresses, forward_ttl = query_with_ttl(gateway, selected + ".", "A")
    reverse, names, reverse_ttl = query_with_ttl(gateway, reverse_name, "PTR")
    if (
        (forward, addresses) != ("answered", [address])
        or (reverse, names) != ("answered", [selected + "."])
        or forward_ttl is None
        or reverse_ttl is None
    ):
        raise MigrationError(
            "Exact gateway A and PTR replies are required for removal review"
        )
    if (
        read(path) != state
        or load_inventory_entries(inventory) != entries
        or load_retained_dns(retained_dns) != retained
        or load_ledger(data / "unifi-ownership.json", live.target) != ledger
        or policy_fingerprint(all_rows(live.config, live.key, "dns", live.site))
        != live.policies_id
    ):
        raise MigrationError("Migration evidence changed during removal review")
    result = {
        "mode": "read_only_client_dns_migration_removal_review",
        "hostname": selected,
        "address": address,
        "policy_digest": report["policy_digest"],
        "policy_ttl_seconds": report["policy_ttl_seconds"],
        "observed_a_ttl_seconds": forward_ttl,
        "observed_ptr_ttl_seconds": reverse_ttl,
        "enabled_settings_digest": report["before_settings_digest"],
        "dependency_check": "no_conflicts_observed",
        "forward": "matched",
        "reverse": "matched",
        "policy_retained": True,
        "policy_removal_authorized": False,
        "independent_dns_verified": False,
    }
    if any(
        secret in json.dumps(result)
        for secret in (live.key, live.token)
        if len(secret) >= 8
    ):
        raise MigrationError("Removal review contains a credential echo")
    return result


def recover_enablement(data, selected):
    """Resume verification of a recorded acknowledgement without replaying the PUT."""
    path = data / MIGRATION_ENABLE_STATE
    with (data / "unifi-apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = read(path)
        if (
            hostname(selected) != selected
            or state.get("hostname") != selected
            or state.get("status") != "pending"
            or state.get("stage") != "acknowledged"
            or state.get("acknowledgement") not in ACKNOWLEDGEMENTS
            or not DIGEST.fullmatch(str(state.get("verification_binding", "")))
        ):
            raise MigrationError(
                "Recovery requires a matching acknowledged journal with bound evidence"
            )
        return verify_enablement(data, path, state)


def reconcile_intent(data, selected, approval=None):
    """Review current state and release only a proven pre-dispatch failure."""
    path = data / MIGRATION_ENABLE_STATE
    with (data / "unifi-apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            raw, state = read_intent(path, selected)
        except (ValueError, UnicodeError) as error:
            raise MigrationError(
                "Exact unacknowledged migration intent required"
            ) from error
        live, current, _, _, _ = check_migration_context(data, state, enabled=None)
        if read_intent(path, selected)[0] != raw:
            raise MigrationError(
                "Migration intent changed while checking live evidence"
            )
        disabled = current["client_dns"] == "disabled"
        not_dispatched = proven_not_dispatched(state)
        report = {
            "mode": "client_dns_migration_intent_review",
            "hostname": selected,
            "journal_sha256": hashlib.sha256(raw).hexdigest(),
            "live_fingerprint": current["fingerprint"],
            "current_client_dns": "original" if disabled else "expected_enabled",
            "prior_outcome": "proved_not_dispatched" if not_dispatched else "uncertain",
            "release_eligible": disabled and not_dispatched,
            "policy": "exact_automatic_policy_retained",
            "forward": current["forward"],
            "reverse": current["reverse"],
        }
        report["fingerprint"] = fingerprint(report)
        encoded = json.dumps(report)
        if any(
            secret in encoded for secret in (live.key, live.token) if len(secret) >= 8
        ):
            raise MigrationError("Migration intent report contains a credential echo")
        if approval is None:
            return report
        if not hmac.compare_digest(report["fingerprint"], approval):
            raise MigrationError(
                "Migration intent evidence changed; review a fresh fingerprint"
            )
        if not report["release_eligible"]:
            raise MigrationError(
                "Migration intent lacks proof of no dispatch with original settings"
            )
        archive_and_release(path, raw, report)
        return "Undispatched migration intent archived. A new enablement requires a fresh approval."


def run_enable(data, selected, approval=None):
    if approval is None:
        return enable_preview(data, selected)[1]
    if not DIGEST.fullmatch(approval):
        raise MigrationError("Migration enablement requires a SHA-256 fingerprint")
    if getenv("YGGFLARE_UNIFI_API_KEY_FILE") != UNIFI_KEY_FILE:
        raise MigrationError("Migration enablement requires the mounted UniFi secret")
    path = data / MIGRATION_ENABLE_STATE
    with (data / "unifi-apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        live, report, identifier, declaration, ledger = enable_preview(data, selected)
        if not hmac.compare_digest(report["fingerprint"], approval):
            raise MigrationError("Migration inputs changed; review a fresh enable plan")
        # Confirm the client settings again before recording intent.
        rows = get_client_configurations(live.config, live.key, live.site)
        matching = [row for row in rows if row.get("_id") == identifier]
        if (
            len(matching) != 1
            or settings_digest(matching[0]) != report["before_settings_digest"]
        ):
            raise MigrationError("Client settings changed before enablement")
        state = {
            "version": 1,
            "operation_id": secrets.token_hex(16),
            "target": live.target,
            "hostname": selected,
            "address": report["address"],
            "fingerprint": approval,
            "preflight_fingerprint": report["preflight_fingerprint"],
            "pilot_fingerprint": report["pilot_fingerprint"],
            "policy_digest": report["policy_digest"],
            "before_settings_digest": report["before_settings_digest"],
            "expected_settings_digest": report["expected_settings_digest"],
            "declaration_digest": declaration,
            "verification_binding": verification_binding(
                live, identifier, declaration, ledger
            ),
            "status": "pending",
            "stage": "intent",
        }
        write(path, state, durable=True)
        try:
            prepared_path = prepare_client_put(live, identifier)
        except (OSError, ValueError, http.client.HTTPException) as error:
            state["failure_stage"] = NOT_DISPATCHED
            write(path, state, durable=True)
            raise MigrationError(
                "Migration preparation failed before PUT dispatch"
            ) from error
        try:
            state["acknowledgement"] = put_same_value(
                live, report, identifier, prepared_path=prepared_path
            )
        except (OSError, ValueError, http.client.HTTPException) as error:
            if isinstance(error, ClientPutRejected):
                failure_stage = "gateway_http_status"
                state["gateway_http_status"] = error.status
            elif isinstance(error, (OSError, http.client.HTTPException)):
                failure_stage = "client_put_transport"
            else:
                failure_stage = "client_put_acknowledgement"
            state["failure_stage"] = failure_stage
            write(path, state, durable=True)
            raise MigrationError(
                f"Client PUT not verified at {failure_stage}; inspect migration journal"
            ) from error
        state["stage"] = "acknowledged"
        write(path, state, durable=True)
        return verify_enablement(data, path, state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("fingerprint", nargs="?")
    parser.add_argument("--json", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--enable", action="store_true")
    mode.add_argument("--verify-enable", action="store_true")
    mode.add_argument("--reconcile-intent", action="store_true")
    mode.add_argument("--review-removal", action="store_true")
    mode.add_argument("--review-rollback", action="store_true")
    mode.add_argument("--verify-rollback", action="store_true")
    args = parser.parse_args()
    signal.alarm(120)
    try:
        if (
            args.fingerprint
            and (not (args.enable or args.reconcile_intent) or args.json)
        ) or (args.verify_enable and args.json):
            raise MigrationError("Invalid migration invocation")
        if args.review_removal:
            report = removal_review(Path("/data"), args.hostname)
        elif args.review_rollback:
            report = rollback_review(Path("/data"), args.hostname)
        elif args.verify_rollback:
            report = verify_rollback(Path("/data"), args.hostname)
        elif args.verify_enable:
            report = recover_enablement(Path("/data"), args.hostname)
        elif args.reconcile_intent:
            if args.fingerprint and not DIGEST.fullmatch(args.fingerprint):
                raise MigrationError("Intent release requires a SHA-256 fingerprint")
            report = reconcile_intent(Path("/data"), args.hostname, args.fingerprint)
        elif args.enable:
            report = run_enable(Path("/data"), args.hostname, args.fingerprint)
        else:
            report = run(args.hostname)
        if isinstance(report, str):
            print(report)
        elif args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        elif args.reconcile_intent:
            print(f"Client DNS migration intent: {report['prior_outcome']}")
            print(f"Release eligible: {report['release_eligible']}")
            print(f"Fingerprint: {report['fingerprint']}")
        elif args.review_removal:
            print(f"Client DNS policy removal review: {report['hostname']}")
            print("Dependencies checked. Policy remains present; review only.")
        elif args.review_rollback or args.verify_rollback:
            action = "verification" if args.verify_rollback else "review"
            print(f"Client DNS rollback {action}: {report['hostname']}")
            print(f"Original DNS name state: {report['original_dns_name_mode']}")
            print(report["caveat"])
        else:
            print(f"Client DNS migration plan: {report['hostname']}")
            print(f"Original DNS name state: {report['original_dns_name_mode']}")
            print(f"Fingerprint: {report['fingerprint']}")
            print(report["caveat"])
        return 0
    except MigrationError as error:
        print(f"Client DNS migration blocked: {error}.", file=sys.stderr)
        return 2
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RuntimeError,
        StopIteration,
        http.client.HTTPException,
    ):
        print(
            "Client DNS migration unavailable; inspect private evidence and any "
            "migration enablement journal before retrying.",
            file=sys.stderr,
        )
        return 2
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
