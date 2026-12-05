import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backup_offsite
import metrics

NOW = 1_800_000_000


class OffsiteBackupStatusTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.status = self.root / "host-status"
        context = patch.object(backup_offsite, "STATUS_PATH", self.status)
        context.start()
        self.addCleanup(context.stop)

    def publish(self, file, **details):
        self.status.mkdir(exist_ok=True)
        record = {
            "version": 1,
            "started_at": NOW - 60,
            "finished_at": NOW - 30,
            "archive_at": NOW - 3600,
            "status": "succeeded",
            "stage": "restore",
            **details,
        }
        (self.status / file).write_text(json.dumps(record))

    def test_missing_and_invalid_records_omit_unknown_values(self):
        self.assertFalse(backup_offsite.saved(NOW)["configured"])
        self.publish("attempt.json", status="failed", stage="hostname-redacted")
        self.publish("verified.json", archive_at=True)
        status = backup_offsite.saved(NOW)
        self.assertTrue(status["configured"])
        self.assertIsNone(status["attempt"])
        self.assertIsNone(status["verified"])
        self.assertIsNone(status["fresh"])
        output = metrics.render(self.root, self.root, now=NOW).decode()
        self.assertIn("yggflare_backup_offsite_configured 1", output)
        self.assertNotIn("yggflare_backup_offsite_fresh", output)
        self.assertNotIn("hostname-redacted", output)

    def test_new_failure_retains_the_fresh_independently_restored_archive(self):
        self.publish("attempt.json", status="failed", stage="retention")
        self.publish("verified.json")
        status = backup_offsite.saved(NOW)
        self.assertEqual(status["attempt"]["status"], "failed")
        self.assertEqual(status["verified"]["archive_at"], NOW - 3600)
        self.assertTrue(status["fresh"])
        output = metrics.render(self.root, self.root, now=NOW).decode()
        self.assertIn("yggflare_backup_offsite_last_attempt_success 0", output)
        self.assertIn("yggflare_backup_offsite_fresh 1", output)
        output = metrics.render(
            self.root, self.root, now=NOW + backup_offsite.FRESH_SECONDS
        ).decode()
        self.assertIn("yggflare_backup_offsite_fresh 0", output)

    def test_rejects_future_data_unverified_report_and_nonatomic_link(self):
        self.publish("attempt.json", stage="complete", finished_at=NOW + 1)
        self.publish("verified.json", stage="backup")
        status = backup_offsite.saved(NOW)
        self.assertIsNone(status["attempt"])
        self.assertIsNone(status["verified"])
        (self.status / "verified.json").rename(self.root / "original.json")
        (self.status / "verified.json").symlink_to(self.root / "original.json")
        self.assertIsNone(backup_offsite.saved(NOW)["verified"])
