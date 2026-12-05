"""Regression tests for Yggflare scheduling/configuration."""

import contextlib
import io
import json
import signal
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import controller


class ControllerTests(unittest.TestCase):
    def test_json_log_has_utc_fields(self):
        with patch.object(controller, "LOG_FORMAT", "json"):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                controller.log("info", "network", "Audit complete", hosts=101)
            record = json.loads(output.getvalue())
            self.assertEqual(record["level"], "info")
            self.assertEqual(record["component"], "network")
            self.assertEqual(record["hosts"], 101)
            self.assertTrue(record["timestamp"].endswith("Z"))

    def test_text_log_has_level_component_and_utc_timestamp(self):
        with patch.object(controller, "LOG_FORMAT", "text"):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                controller.log("warning", "cloudflare", "Drift detected")
            line = output.getvalue()
            self.assertIn("WARNING [cloudflare] Drift detected", line)
            self.assertRegex(line, r"^\d{4}-\d{2}-\d{2}T.*Z ")

    def test_startup_banner_identifies_version_and_full_revision(self):
        revision = "ab" * 20
        with (
            patch.dict(
                "os.environ",
                {
                    "YGGFLARE_BUILD_VERSION": "v1.2.3",
                    "YGGFLARE_BUILD_REVISION": revision,
                },
            ),
            patch.object(controller, "LOG_FORMAT", "text"),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            controller.log_startup()
        self.assertIn(
            "INFO  [startup] Yggflare v1.2.3 (revision abababababab)",
            output.getvalue(),
        )

        with (
            patch.dict(
                "os.environ",
                {
                    "YGGFLARE_BUILD_VERSION": "main",
                    "YGGFLARE_BUILD_REVISION": revision,
                },
            ),
            patch.object(controller, "LOG_FORMAT", "json"),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            controller.log_startup()
        record = json.loads(output.getvalue())
        self.assertEqual(record["component"], "startup")
        self.assertEqual(record["version"], "main")
        self.assertEqual(record["revision"], revision)
        self.assertEqual(record["message"], "Yggflare main (revision abababababab)")

    def test_startup_identity_handles_local_build_and_untrusted_metadata(self):
        with patch.dict(
            "os.environ",
            {
                "YGGFLARE_BUILD_VERSION": "main\nsecret",
                "YGGFLARE_BUILD_REVISION": "not-a-git-revision",
            },
        ):
            self.assertEqual(
                controller.version_string(),
                "Yggflare unknown (revision unknown)",
            )
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(
                controller.version_string(), "Yggflare dev (revision unknown)"
            )

    def test_scheduled_jobs_have_distinct_log_labels_and_durations(self):
        cases = {
            "/app/cloudflare/cloudflare-manage.py": (
                "cloudflare",
                "Cloudflare reconciliation",
            ),
            "/app/cloudflare/cloudflare-auto-cleanup.py": (
                "cloudflare",
                "Managed orphan cleanup",
            ),
            "/app/cloudflare/cloudflare-live.py": (
                "cloudflare",
                "Cloudflare presentation refresh",
            ),
            "/app/network-inventory/audit.py": (
                "network",
                "Network inventory scan",
            ),
        }
        for script, (component, label) in cases.items():
            self.assertEqual(controller.job_label(script), label)
            with (
                self.subTest(script=script),
                patch.object(controller, "log") as log,
                patch.object(controller.subprocess, "Popen") as process,
            ):
                child = process.return_value.__enter__.return_value
                child.stdout = ["output\n"]
                child.wait.return_value = 0
                self.assertEqual(controller.run([sys.executable, script]), 0)
                started_log = log.call_args_list[0].args
                self.assertEqual(
                    started_log[:3], ("info", component, label + " started")
                )
                self.assertIn(label + " finished in ", log.call_args_list[-1].args[2])
                self.assertEqual(log.call_args_list[-1].kwargs["exit_code"], 0)

    def test_unifi_pending_exit_is_an_informational_outcome(self):
        with (
            patch.object(controller, "log") as log,
            patch.object(controller.subprocess, "Popen") as process,
        ):
            child = process.return_value.__enter__.return_value
            child.stdout = []
            child.wait.return_value = controller.DNS_VERIFICATION_PENDING_EXIT
            with self.assertRaises(controller.JobPending):
                controller.run([sys.executable, "/app/unifi_apply.py", "--automatic"])
            self.assertEqual(log.call_args.args[0], "info")
            self.assertIn("pending DNS verification", log.call_args.args[2])
            with self.assertRaises(RuntimeError):
                controller.run([sys.executable, "/app/other.py"])

    def test_scheduled_unifi_limits_only_clean_no_op_logs(self):
        state = controller.UniFiNoopLog()
        command = [sys.executable, "/app/unifi_apply.py", "--automatic"]
        message = controller.UNIFI_NO_ELIGIBLE_CREATES
        with (
            patch.object(controller, "log") as log,
            patch.object(controller.time, "monotonic", return_value=1000) as clock,
            patch.object(controller.subprocess, "Popen") as process,
        ):
            child = process.return_value.__enter__.return_value
            child.stdout = [message + "\n"]
            child.wait.return_value = 0
            self.assertEqual(controller.run(command, unifi_noop_log=state), 0)
            log.assert_called_once_with("info", "integration", message, exit_code=0)

            log.reset_mock()
            clock.return_value += 60
            self.assertEqual(controller.run(command, unifi_noop_log=state), 0)
            log.assert_not_called()
            clock.return_value = 1000 + controller.UNIFI_NOOP_LOG_INTERVAL
            self.assertEqual(controller.run(command, unifi_noop_log=state), 0)
            log.assert_called_once_with("info", "integration", message, exit_code=0)

            log.reset_mock()
            child.stdout = [message + "\n", "Notification was not confirmed.\n"]
            self.assertEqual(controller.run(command, unifi_noop_log=state), 0)
            self.assertIn(
                "Notification was not confirmed.",
                [call.args[2] for call in log.call_args_list],
            )
            self.assertIsNone(state.last)

            child.stdout = [message + "\n"]
            child.wait.return_value = 2
            with self.assertRaises(RuntimeError):
                controller.run(command, unifi_noop_log=state)
            self.assertEqual(log.call_args.args[0], "error")

            child.wait.return_value = controller.DNS_VERIFICATION_PENDING_EXIT
            with self.assertRaises(controller.JobPending):
                controller.run(command, unifi_noop_log=state)
            self.assertIn("pending DNS verification", log.call_args.args[2])

    def test_unifi_apply_interval_validates_bounds(self):
        name = "YGGFLARE_UNIFI_APPLY_INTERVAL_SECONDS"
        self.assertEqual(controller.unifi_apply_interval({}), 60)
        self.assertEqual(controller.unifi_apply_interval({name: ""}), 60)
        for value in ("30", "60", "300", "3600"):
            with self.subTest(value=value):
                self.assertEqual(
                    controller.unifi_apply_interval({name: value}), int(value)
                )
        for value in ("0", "29", "3601", "abc", "-1", "1.5", " ", "9" * 100):
            with self.subTest(value=value), self.assertRaises(ValueError):
                controller.unifi_apply_interval({name: value})

    def test_unifi_pending_uses_short_retry_and_keeps_job_status(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(controller, "DATA", Path(folder)),
            patch.object(controller, "run", side_effect=controller.JobPending) as run,
            patch.object(controller, "log") as log,
        ):
            self.assertEqual(controller.run_unifi_apply(60), 30)
            run.assert_called_once_with(
                [sys.executable, "/app/unifi_apply.py", "--automatic"],
                unifi_noop_log=None,
            )
            log.assert_not_called()
            jobs = json.loads((Path(folder) / "job-status.json").read_text())
            self.assertEqual(
                jobs["jobs"]["unifi_apply"]["status"], "pending_dns_verification"
            )

    def test_unifi_success_and_real_failure_use_distinct_delays(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(controller, "DATA", Path(folder)),
            patch.object(controller, "run", return_value=0) as run,
            patch.object(controller, "log"),
        ):
            self.assertEqual(controller.run_unifi_apply(60), 60)
            run.side_effect = RuntimeError("fixture failure")
            self.assertEqual(controller.run_unifi_apply(60), 300)
            self.assertEqual(controller.run_unifi_apply(600), 600)
            jobs = json.loads((Path(folder) / "job-status.json").read_text())
            job = jobs["jobs"]["unifi_apply"]
            self.assertEqual(job["status"], "failed")
            self.assertIsNotNone(job["last_success_at"])

    def test_concurrent_job_evidence_is_not_overwritten(self):
        from job_status import read_jobs, track

        with tempfile.TemporaryDirectory() as folder:
            data = Path(folder)
            with track(data, "network_scan", self.fail):
                with track(data, "unifi_apply", self.fail):
                    pass
                self.assertEqual(
                    read_jobs(data)["jobs"]["unifi_apply"]["status"], "succeeded"
                )
            jobs = read_jobs(data)["jobs"]
            self.assertEqual(jobs["network_scan"]["status"], "succeeded")
            self.assertEqual(jobs["unifi_apply"]["status"], "succeeded")

    def test_independent_worker_is_serialized_with_scheduled_mutations(self):
        worker = controller.UniFiWorker(60)
        called = threading.Event()

        def run(*_args, **_kwargs):
            called.set()
            return 60

        with patch.object(controller, "run_unifi_apply", side_effect=run):
            try:
                with worker.gate:
                    worker.start()
                    self.assertFalse(called.wait(0.1))
                self.assertTrue(called.wait(2))
            finally:
                worker.stop()
        self.assertFalse(worker.thread.is_alive())

    def test_worker_stops_active_child_group(self):
        worker = controller.UniFiWorker(60)
        completed = threading.Event()
        stopped = threading.Event()

        def run():
            try:
                controller.run(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    worker=worker,
                )
            except controller.ShutdownRequested:
                stopped.set()
            finally:
                completed.set()

        worker.thread = threading.Thread(target=run, daemon=True)
        started = time.monotonic()
        with patch.object(controller, "log"):
            worker.start()
            try:
                deadline = time.monotonic() + 2
                while worker.process is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIsNotNone(worker.process)
            finally:
                worker.stop()
        self.assertTrue(completed.is_set())
        self.assertTrue(stopped.is_set())
        self.assertLess(time.monotonic() - started, 5)

    def test_independent_worker_opt_in_and_default_serial(self):
        with (
            patch.dict("os.environ", {}, clear=True),
            patch.object(controller, "scheduler_loop") as loop,
            patch.object(controller, "UniFiWorker") as worker,
        ):
            controller.run_scheduler(None)
            loop.assert_called_once_with(None, None)
            worker.assert_not_called()
        with (
            patch.dict(
                "os.environ",
                {
                    "YGGFLARE_UNIFI_AUTO_APPLY": "true",
                    "YGGFLARE_UNIFI_INDEPENDENT_WORKER": "true",
                },
                clear=True,
            ),
            patch.object(controller, "scheduler_loop") as loop,
            patch.object(controller, "UniFiWorker") as worker,
        ):
            controller.run_scheduler(None)
            worker.assert_called_once_with(60)
            loop.assert_called_once_with(None, worker.return_value)
            worker.return_value.stop.assert_called_once()

    def test_sigterm_and_sigint_request_shutdown(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            with (
                self.subTest(sig=sig),
                self.assertRaises(controller.ShutdownRequested) as result,
            ):
                controller.on_shutdown(sig, None)
            self.assertEqual(result.exception.signum, sig)

    def test_sigterm_ends_running_job_without_waiting_for_compose_timeout(self):
        """Exercise the real signal handler, subprocess group and TERM cleanup."""
        script = (
            "import os,signal,time; "
            "print('ready', flush=True); "
            "os.kill(os.getppid(), signal.SIGTERM); "
            "time.sleep(30)"
        )
        previous = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, controller.on_shutdown)
        start = time.monotonic()
        try:
            with (
                patch.object(controller, "log"),
                self.assertRaises(controller.ShutdownRequested),
            ):
                controller.run([sys.executable, "-c", script])
        finally:
            signal.signal(signal.SIGTERM, previous)
        self.assertLess(time.monotonic() - start, 5)

    def test_shutdown_escalates_if_active_child_ignores_term(self):
        """An uncooperative job must never exhaust the 120-second stop grace."""
        script = (
            "import os,signal,time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "print('ready', flush=True); "
            "os.kill(os.getppid(), signal.SIGTERM); "
            "time.sleep(30)"
        )
        previous = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, controller.on_shutdown)
        start = time.monotonic()
        try:
            with (
                patch.object(controller, "log"),
                patch.object(controller, "SHUTDOWN_GRACE_SECONDS", 0.2),
                self.assertRaises(controller.ShutdownRequested),
            ):
                controller.run([sys.executable, "-c", script])
        finally:
            signal.signal(signal.SIGTERM, previous)
        self.assertLess(time.monotonic() - start, 5)

    def test_subprocess_failure_is_reported(self):
        with patch.object(controller, "log") as log:
            with self.assertRaises(RuntimeError):
                controller.run([sys.executable, "-c", "import sys; sys.exit(7)"])
            self.assertTrue(
                any(call.kwargs.get("exit_code") == 7 for call in log.call_args_list)
            )

    def test_cloudflare_requires_secret_file(self):
        """Cloudflare cycle must fail closed without the token secret."""
        with patch.dict(
            "os.environ",
            {
                "YGGFLARE_CLOUDFLARE_AUTO_APPLY": "false",
                "CLOUDFLARE_API_TOKEN_FILE": "/nonexistent/yggflare-token",
            },
        ):
            with self.assertRaises(FileNotFoundError):
                controller.cloudflare_run()

    def test_internal_retirement_requires_separate_opt_in_and_runs_first(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            token = root / "token"
            token.write_text("fixture")
            with (
                patch.object(controller, "DATA", root),
                patch.object(controller, "snapshot", return_value=root),
                patch.object(controller, "run") as run,
                patch.dict(
                    "os.environ",
                    {
                        "CLOUDFLARE_API_TOKEN_FILE": str(token),
                        "YGGFLARE_CLOUDFLARE_AUTO_APPLY": "true",
                        "YGGFLARE_CLOUDFLARE_AUTO_CLAIM": "false",
                        "YGGFLARE_CLOUDFLARE_AUTO_CLEANUP": "false",
                        "YGGFLARE_CLOUDFLARE_INTERNAL_AUTO_CLEANUP": "false",
                    },
                ),
            ):
                controller.cloudflare_run()
                self.assertEqual(run.call_count, 1)
                run.reset_mock()
                with patch.dict(
                    "os.environ", {"YGGFLARE_CLOUDFLARE_INTERNAL_AUTO_CLEANUP": "true"}
                ):
                    controller.cloudflare_run()
                self.assertEqual(run.call_count, 2)
                self.assertTrue(
                    run.call_args_list[0]
                    .args[0][1]
                    .endswith("/cloudflare_internal_cleanup.py")
                )
                run.reset_mock()
                with patch.dict(
                    "os.environ",
                    {
                        "YGGFLARE_CLOUDFLARE_AUTO_APPLY": "false",
                        "YGGFLARE_CLOUDFLARE_INTERNAL_AUTO_CLEANUP": "true",
                    },
                ):
                    with self.assertRaises(ValueError):
                        controller.cloudflare_run()
                run.assert_not_called()

    def test_invalid_auto_apply_fails_closed(self):
        """Only exact true or false values are accepted."""
        with patch.dict("os.environ", {"YGGFLARE_CLOUDFLARE_AUTO_APPLY": "yes"}):
            with self.assertRaises(ValueError):
                controller.cloudflare_run()

    def test_mcp_disabled_does_not_construct_listener(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(controller, "DATA", Path(folder)),
            patch.object(controller, "mcp_enabled", return_value=False),
            patch.object(controller, "HTTPListener") as listener,
            patch.object(controller, "run_scheduler") as scheduler,
            patch.object(controller.signal, "signal"),
        ):
            controller.main()
            listener.assert_not_called()
            scheduler.assert_called_once_with(None)

    def test_mcp_listener_stops_on_scheduler_shutdown(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(controller, "DATA", Path(folder)),
            patch.object(controller, "mcp_enabled", return_value=True),
            patch.object(controller, "mcp_settings"),
            patch.object(controller, "HTTPListener") as listener,
            patch.object(controller, "run_scheduler", side_effect=RuntimeError),
            patch.object(controller.signal, "signal"),
        ):
            with self.assertRaises(RuntimeError):
                controller.main()
            listener.assert_called_once_with(
                controller.mcp_settings.return_value, audit_log=controller.log
            )
            listener.return_value.start.assert_called_once()
            listener.return_value.stop.assert_called_once()

    def test_view_refresh_uses_only_read_only_audit(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(controller, "DATA", Path(tmp)),
            patch.object(controller, "snapshot", side_effect=lambda root: root),
            patch.object(controller, "run") as run,
        ):
            controller.refresh_cloudflare_view()
            args = run.call_args.args[0]
            self.assertEqual(args[1], "/app/cloudflare/cloudflare-live.py")
            self.assertIn("--save-view", args)
            self.assertNotIn("--auto", args)

    def test_view_snapshot_failure_marks_attempt_unsuccessful(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(controller, "DATA", Path(tmp)),
            patch.object(
                controller, "snapshot", side_effect=ValueError("private details")
            ),
        ):
            with self.assertRaises(ValueError):
                controller.refresh_cloudflare_view()
            status = json.loads((Path(tmp) / "cloudflare-view-status.json").read_text())
            self.assertFalse(status["ok"])
            self.assertNotIn("private details", str(status))

    def test_snapshot_does_not_write_source(self):
        with (
            tempfile.TemporaryDirectory() as source,
            tempfile.TemporaryDirectory() as config,
        ):
            with tempfile.TemporaryDirectory() as destination:
                original = Path(source) / "stack" / "compose.yaml"
                original.parent.mkdir(parents=True)
                original.write_text("services: {}\n", encoding="utf-8")
                (Path(config) / "static-hosts.json").write_text(
                    '{"version": 1, "hosts": []}', encoding="utf-8"
                )
                with patch.object(controller, "SOURCE", Path(source)):
                    with patch.object(controller, "CONFIG", Path(config)):
                        controller.snapshot(Path(destination))
                self.assertEqual(original.read_text(encoding="utf-8"), "services: {}\n")
                self.assertTrue(
                    (
                        Path(destination) / "Scripts/cloudflare/static-hosts.json"
                    ).is_file()
                )


if __name__ == "__main__":
    unittest.main()
