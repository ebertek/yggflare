"""Off-host backup publication and retrieved-copy verification fixtures."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backup_replica
import cli
import controller
from backup import create_snapshot
from job_status import read_jobs


class BackupReplicaTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.backup = root / "backup"
        self.backup.mkdir(mode=0o700)
        self.offsite = self.backup / "offsite"
        self.offsite.mkdir(mode=0o700)
        self.scratch = root / "scratch"
        self.scratch.mkdir()
        config = root / "config"
        config.mkdir()
        (config / "static-hosts.json").write_text('{"version":1,"hosts":[]}')
        self.data = root / "data"
        self.data.mkdir()
        self.archive = create_snapshot(config, self.data, self.backup)

    def simulate_second_filesystem(self):
        original = os.fstat
        directory = self.offsite.stat()

        def view(fd):
            info = original(fd)
            if info.st_ino == directory.st_ino and info.st_dev == directory.st_dev:
                fields = list(info)
                fields[2] += 1
                return os.stat_result(fields)
            return info

        return patch.object(backup_replica.os, "fstat", side_effect=view)

    def test_replica_retrieval_restore_and_idempotent_retry(self):
        with self.simulate_second_filesystem():
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)
            replica = self.offsite / self.archive.name
            self.assertEqual(replica.read_bytes(), self.archive.read_bytes())
            self.assertEqual(replica.stat().st_mode & 0o777, 0o600)
            inode = replica.stat().st_ino
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)
        self.assertEqual(replica.stat().st_ino, inode)
        self.assertEqual(list(self.offsite.iterdir()), [replica])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_refuses_missing_same_filesystem_and_public_destination(self):
        with self.assertRaisesRegex(ValueError, "private second filesystem"):
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)
        self.offsite.chmod(0o755)
        with (
            self.simulate_second_filesystem(),
            self.assertRaisesRegex(ValueError, "private second filesystem"),
        ):
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)
        self.offsite.rmdir()
        with self.assertRaises(FileNotFoundError):
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)

    def test_conflicting_copy_or_symlink_is_preserved(self):
        replica = self.offsite / self.archive.name
        replica.write_bytes(b"other")
        replica.chmod(0o600)
        with self.simulate_second_filesystem():
            with self.assertRaisesRegex(ValueError, "checksum differs"):
                backup_replica.replicate(self.backup, self.scratch, self.archive.name)
            self.assertEqual(replica.read_bytes(), b"other")
            replica.unlink()
            replica.symlink_to(self.archive)
            with self.assertRaises(OSError):
                backup_replica.replicate(self.backup, self.scratch, self.archive.name)
        self.assertTrue(replica.is_symlink())
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_invalid_archive_is_never_published(self):
        self.archive.write_bytes(b"not gzip")
        with self.simulate_second_filesystem(), self.assertRaises(OSError):
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)
        self.assertEqual(list(self.offsite.iterdir()), [])

    def test_failed_restore_does_not_count_as_success(self):
        with (
            self.simulate_second_filesystem(),
            patch.object(
                backup_replica, "restore_test", side_effect=ValueError("schema")
            ),
            self.assertRaisesRegex(ValueError, "schema"),
        ):
            backup_replica.replicate(self.backup, self.scratch, self.archive.name)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_scheduler_preserves_failed_day_until_verified(self):
        date = self.archive.name[9:17]
        day = f"{date[:4]}-{date[4:6]}-{date[6:]}"
        marker = self.data / "backup-replica-last-run.txt"
        with (
            patch.object(controller, "DATA", self.data),
            patch.object(controller, "BACKUP", self.backup),
            patch.object(controller, "run") as child,
        ):
            child.side_effect = RuntimeError("replica unavailable")
            with self.assertRaises(RuntimeError):
                controller.run_backup_replica(day)
            self.assertFalse(marker.exists())
            row = read_jobs(self.data)["jobs"]["backup_replica"]
            self.assertEqual(row["status"], "failed")
            self.assertIsNone(row["last_success_at"])
            child.side_effect = None
            controller.run_backup_replica(day)
            self.assertEqual(
                child.call_args.args[0][-2:],
                ["/app/backup_replica.py", self.archive.name],
            )
            self.assertEqual(marker.read_text(), day + "\n")
            self.assertEqual(
                read_jobs(self.data)["jobs"]["backup_replica"]["status"], "succeeded"
            )

    def test_manual_cli_uses_same_replica_child(self):
        with patch.object(cli.subprocess, "run") as child:
            child.return_value.returncode = 0
            self.assertEqual(cli.main(["backup", "replicate", self.archive.name]), 0)
        self.assertEqual(
            child.call_args.args[0][-2:], ["/app/backup_replica.py", self.archive.name]
        )

    def test_default_off_and_invalid_values(self):
        with patch.dict(os.environ, {backup_replica.ENABLED: ""}):
            self.assertFalse(backup_replica.enabled())
        with patch.dict(os.environ, {backup_replica.ENABLED: "yes"}):
            with self.assertRaisesRegex(ValueError, backup_replica.ENABLED):
                backup_replica.enabled()
