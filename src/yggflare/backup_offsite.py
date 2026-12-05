"""Read validated, aggregate-only results of the optional host off-site job."""

import time
from pathlib import Path

from traefik_inventory import read

STATUS_PATH = Path("/offsite-backup-status")
FRESH_SECONDS = 36 * 3600
STAGES = {
    "prerequisites",
    "archive",
    "repository",
    "backup",
    "retrieval",
    "restore",
    "retention",
    "complete",
}
FIELDS = {"version", "started_at", "finished_at", "archive_at", "status", "stage"}


def result(path, now, *, verified=False):
    row = read(path)
    if not isinstance(row, dict) or set(row) != FIELDS:
        return None
    start, finish, archive = (
        row[part] for part in ("started_at", "finished_at", "archive_at")
    )
    status, stage = row["status"], row["stage"]
    if (
        type(row["version"]) is not int
        or row["version"] != 1
        or type(start) is not int
        or type(finish) is not int
        or not 0 < start <= finish <= now
        or finish - start > 900
        or (
            archive is not None
            and (type(archive) is not int or not 0 < archive <= start)
        )
        or not isinstance(status, str)
        or not isinstance(stage, str)
        or status not in {"succeeded", "failed"}
        or stage not in STAGES
    ):
        return None
    if verified and (status != "succeeded" or stage != "restore" or archive is None):
        return None
    if not verified and ((status == "succeeded") != (stage == "complete")):
        return None
    return {field: value for field, value in row.items() if field != "version"}


def saved(now=None):
    now = time.time() if now is None else now
    attempt = result(STATUS_PATH / "attempt.json", now)
    verified = result(STATUS_PATH / "verified.json", now, verified=True)
    return {
        "configured": STATUS_PATH.is_dir(),
        "attempt": attempt,
        "verified": verified,
        "fresh": now - verified["archive_at"] <= FRESH_SECONDS if verified else None,
    }
