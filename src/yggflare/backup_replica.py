"""Publish an archive to a private second filesystem and rehearse its retrieval."""

import hashlib
import os
import re
import signal
import stat
import sys
import tarfile
import tempfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from backup import MAX_TAR_BYTES, restore_test, verify_archive
from yggflare_env import getenv

ENABLED = "YGGFLARE_BACKUP_REPLICA_ENABLED"
JOB = "backup_replica"
RETRY_SECONDS = 900
MAX_ARCHIVE_BYTES = 2 * MAX_TAR_BYTES
ARCHIVE = re.compile(r"yggflare-[0-9]{8}T[0-9]{6}Z\.tar\.gz")


def enabled():
    value = getenv(ENABLED, "false")
    if value not in ("true", "false"):
        raise ValueError(f"{ENABLED} must be true or false")
    return value == "true"


def private(info, file_type):
    return (
        file_type(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_mode & 0o077 == 0
    )


@contextmanager
def open_private_archive(directory, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not private(info, stat.S_ISREG):
            raise ValueError("Replica requires a private regular archive")
        if not 0 < info.st_size <= MAX_ARCHIVE_BYTES:
            raise ValueError("Archive exceeds the replica size limit")
        yield handle


def copy_digest(source, target):
    digest = hashlib.sha256()
    copied = 0
    while block := source.read(65536):
        copied += len(block)
        if copied > MAX_ARCHIVE_BYTES:
            raise ValueError("Archive exceeds the replica size limit")
        digest.update(block)
        target.write(block)
    return digest.digest()


def publish(directory, local_copy, name):
    """Expose the complete file without replacing an existing replica."""
    temporary = f".replica-{uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(temporary, flags, 0o600, dir_fd=directory), "wb") as target:
        try:
            with local_copy.open("rb") as source:
                copy_digest(source, target)
            target.flush()
            os.fsync(target.fileno())
            try:
                os.link(
                    temporary,
                    name,
                    src_dir_fd=directory,
                    dst_dir_fd=directory,
                    follow_symlinks=False,
                )
            except FileExistsError:
                # A retry checks the existing replica against the source below.
                pass
        finally:
            os.unlink(temporary, dir_fd=directory)


def replicate(backup, scratch, name):
    if not ARCHIVE.fullmatch(name):
        raise ValueError("Specify a canonical backup basename")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    local = os.open(backup, flags)
    try:
        remote = os.open("offsite", flags, dir_fd=local)
        try:
            info = os.fstat(remote)
            if info.st_dev == os.fstat(local).st_dev or not private(info, stat.S_ISDIR):
                raise ValueError("Replica requires a private second filesystem")
            with tempfile.TemporaryDirectory(
                prefix="yggflare-replica-", dir=scratch
            ) as root:
                original = Path(root) / "original.tar.gz"
                retrieved = Path(root) / "retrieved.tar.gz"
                with (
                    open_private_archive(local, name) as source,
                    original.open("xb") as target,
                ):
                    expected = copy_digest(source, target)
                verify_archive(original)
                try:
                    os.stat(name, dir_fd=remote, follow_symlinks=False)
                except FileNotFoundError:
                    publish(remote, original, name)
                with (
                    open_private_archive(remote, name) as source,
                    retrieved.open("xb") as target,
                ):
                    actual = copy_digest(source, target)
                if actual != expected:
                    raise ValueError("Retrieved replica checksum differs")
                restore_test(retrieved, Path(root))
                os.fsync(remote)
        finally:
            os.close(remote)
    finally:
        os.close(local)


def interrupt(_signal, _frame):
    raise InterruptedError


def main():
    try:
        if len(sys.argv) != 2 or not enabled():
            raise ValueError("Backup replication is disabled or archive is missing")
        signal.signal(signal.SIGTERM, interrupt)
        signal.signal(signal.SIGALRM, interrupt)
        signal.alarm(300)
        replicate(Path("/backup"), Path("/tmp"), sys.argv[1])
    except (OSError, ValueError, TypeError, EOFError, tarfile.TarError, zlib.error):
        print(
            "Backup replica failed: check the private mount, archive and existing copy."
        )
        return 2
    finally:
        signal.alarm(0)
    print("Backup replica retrieved, checksum matched and isolated restore passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
