"""Restricted local snapshots of Yggflare unversioned config and state."""

import gzip
import os
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

RETENTION = 14


def create_snapshot(
    config: Path, data: Path, destination: Path, secrets: Path | None = None
) -> Path:
    """Atomically create a plaintext archive. Never follow symlinks."""
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not config.is_dir() or not data.is_dir():
        raise FileNotFoundError("Config and data directories must exist for backup")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = destination / f"yggflare-{stamp}.tar.gz"
    handle, temporary = tempfile.mkstemp(prefix=".yggflare-", dir=destination)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, "wb") as fileobj:
            with tarfile.open(
                mode="w:gz", fileobj=fileobj, dereference=False
            ) as archive:
                archive.add(config, arcname="config", recursive=True)
                archive.add(data, arcname="data", recursive=True)
                if secrets is not None:
                    if not secrets.is_dir():
                        raise FileNotFoundError(
                            "Secrets directory unavailable for backup"
                        )
                    archive.add(secrets, arcname="secrets", recursive=True)
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return target


def prune_snapshots(destination: Path, keep: int = RETENTION) -> None:
    """Remove only older, explicitly named Yggflare backup files."""
    archives = sorted(destination.glob("yggflare-????????T??????Z.tar.gz"))
    for archive in archives[:-keep]:
        if archive.is_file() and not archive.is_symlink():
            archive.unlink()


MAX_RESTORE_BYTES = 256 * 1024 * 1024
MAX_RESTORE_MEMBERS = 10000
# Also bound tar headers, padding, extended metadata and trailing data.
MAX_TAR_BYTES = MAX_RESTORE_BYTES + 32 * 1024 * 1024


def verify_archive(archive_path: Path) -> dict:
    """Bound decompression and validate the complete gzip stream and tar tree."""
    expanded = 0
    with gzip.open(archive_path, "rb") as stream:
        while block := stream.read(65536):
            expanded += len(block)
            if expanded > MAX_TAR_BYTES:
                raise ValueError("Backup exceeds decompression limit")

    present = {}
    total = 0
    with tarfile.open(archive_path, "r:gz") as source:
        for member in source:
            path = Path(member.name)
            canonical = path.as_posix()
            if (
                path.is_absolute()
                or ".." in path.parts
                or not path.parts
                or path.parts[0] not in {"config", "data", "secrets"}
                or canonical != member.name
                or not (member.isfile() or member.isdir())
                or member.issparse()
                or canonical in present
                or (len(path.parts) == 1 and not member.isdir())
            ):
                raise ValueError("Unsafe or duplicate backup archive member")
            present[canonical] = member.isdir()
            total += member.size if member.isfile() else 0
            if len(present) > MAX_RESTORE_MEMBERS or total > MAX_RESTORE_BYTES:
                raise ValueError("Backup exceeds safe size limit")
            if member.isfile():
                stream = source.extractfile(member)
                if stream is None:
                    raise ValueError("Cannot read backup member")
                while stream.read(65536):
                    pass
    if not all(present.get(name) is True for name in ("config", "data")):
        raise ValueError("Backup must include config and data directories")
    for name in present:
        if any(
            present.get(parent.as_posix()) is False for parent in Path(name).parents
        ):
            raise ValueError("Backup contains conflicting file and directory paths")
    return {"members": len(present), "has_secrets": present.get("secrets") is True}


def restore_test(archive_path: Path, scratch: Path) -> dict:
    """Rehearse extraction into a private temporary directory, never live mounts.

    Validate the whole archive before writing, then write regular files only
    with restrictive permissions. Temporary content is removed automatically.
    """
    import json  # pylint: disable=import-outside-toplevel

    verify_archive(archive_path)
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="yggflare-restore-", dir=scratch) as temp:
        target = Path(temp)
        members = 0
        total = 0
        with tarfile.open(archive_path, "r:gz") as source:
            for member in source:
                parts = Path(member.name).parts
                if (
                    not parts
                    or parts[0] not in {"config", "data", "secrets"}
                    or Path(member.name).is_absolute()
                    or ".." in parts
                    or not (member.isdir() or member.isfile())
                    or member.issparse()
                    or Path(member.name).as_posix() != member.name
                    or (len(parts) == 1 and not member.isdir())
                ):
                    raise ValueError("Unsafe restoration archive member")
                members += 1
                total += member.size if member.isfile() else 0
                if members > MAX_RESTORE_MEMBERS or total > MAX_RESTORE_BYTES:
                    raise ValueError("Restoration exceeds safe size limit")
                dest = target.joinpath(*parts)
                if member.isdir():
                    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                stream = source.extractfile(member)
                if stream is None:
                    raise ValueError("Archive file member cannot be opened")
                with dest.open("xb") as output:
                    os.chmod(dest, 0o600)
                    remaining = member.size
                    while remaining:
                        block = stream.read(min(65536, remaining))
                        if not block:
                            raise ValueError("Archive file member truncated")
                        output.write(block)
                        remaining -= len(block)
        for name in ("config", "data"):
            if not (target / name).is_dir():
                raise ValueError(f"Restored {name} directory missing")
        inventory = target / "config" / "static-hosts.json"
        if not inventory.is_file():
            raise ValueError("Restored static-hosts.json missing")
        data = json.loads(inventory.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Restored static-hosts.json schema invalid")
        for relative in (
            "data/managed-hosts.json",
            "data/network-inventory/state.json",
        ):
            candidate = target / relative
            if candidate.is_file():
                json.loads(candidate.read_text(encoding="utf-8"))
        return {
            "members": members,
            "bytes": total,
            "has_secrets": (target / "secrets").is_dir(),
            "inventory_hosts": len(data.get("hosts", [])),
            **check_unifi_restore(target / "data"),
            **check_internal_dns_restore(target / "data"),
        }


def check_internal_dns_restore(data):
    """Validate restored Cloudflare ownership without contacting the account."""
    from cloudflare_internal_ownership import (
        REGISTRY_FILE,
        STATIC_REGISTRY_FILE,
        load_registry,
    )

    result = {}
    for filename, key in (
        (REGISTRY_FILE, "internal_dns_owned_count"),
        (STATIC_REGISTRY_FILE, "static_dns_owned_count"),
    ):
        if (data / filename).exists():
            result[key] = len(load_registry(data, filename=filename)["records"])
    from cloudflare_internal_cleanup import JOURNAL, load_state

    if (data / JOURNAL).exists():
        state = load_state(data)
        if "internal_dns_owned_count" not in result:
            raise ValueError(
                "Restored internal DNS retirement lacks ownership registry"
            )
        ledger = load_registry(data, filename=REGISTRY_FILE)
        if state["scope"]["internal"] != ledger["scope"]:
            raise ValueError("Restored internal DNS retirement scope differs")
        for identifier, observation in state["observations"].items():
            if ledger["records"].get(identifier) != observation["entry"]:
                raise ValueError("Restored internal DNS retirement observation differs")
        pending = state["pending"]
        if pending:
            entry = pending["entry"]
            current = ledger["records"].get(entry["id"])
            if current != entry and not (
                pending["phase"] == "verified" and current is None
            ):
                raise ValueError("Restored internal DNS retirement ownership differs")
        result["internal_dns_retirement_pending"] = pending is not None
        result["internal_dns_retirement_observations"] = len(state["observations"])
    return result


def check_unifi_restore(data):
    """Validate restored journal structure without contacting a live target."""
    from traefik_inventory import read
    from unifi_apply import DIGEST, load_ledger, retirement_state
    from unifi_hybrid_status import MIGRATION_ENABLE_STATE, migration_enablement

    path = data / "unifi-ownership.json"
    retirement = data / "unifi-retirement.json"
    migration_path = data / MIGRATION_ENABLE_STATE
    migration = migration_enablement(migration_path)
    if migration == "unavailable":
        raise ValueError("Restored UniFi migration journal is invalid")
    if not path.exists():
        if retirement.exists() or migration != "not_started":
            raise ValueError("Restored UniFi state has no ownership journal")
        return {"unifi_ownership_present": False}
    document = read(path)
    target = document.get("target")
    if not isinstance(target, str) or not DIGEST.fullmatch(target):
        raise ValueError("Restored UniFi ownership target is invalid")
    if migration != "not_started" and read(migration_path).get("target") != target:
        raise ValueError("Restored UniFi migration journal targets a different gateway")
    try:
        ledger = load_ledger(path, target)
        observations = retirement_state(retirement, target)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError(
            "Restored UniFi journal or retirement state is invalid"
        ) from None
    return {
        "unifi_ownership_present": True,
        "unifi_owned_count": len(ledger["owned"]),
        "unifi_pending_write": ledger["pending"] is not None,
        "unifi_migration_enablement": migration,
        "unifi_retirement_observations": len(observations),
    }
