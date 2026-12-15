from datetime import datetime, timezone
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo

import app
from core import core_operations, core_scheduler, core_storage


class CoreSchedulerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "state.db"
        self.db = lambda: core_storage.database(self.db_path)
        self.log = mock.Mock()

    def tearDown(self):
        self.temp.cleanup()

    def document(self, cron="0 * * * *", path="/api/v1/node-checks", body=None):
        return {"projects": [], "scheduler": {"timezone": "UTC", "jobs": [{
            "id": "runtime", "cron": cron,
            "request": {"method": "POST", "path": path, "body": body or {}},
        }]}}

    def test_cron_supports_lists_ranges_steps_and_sunday_alias(self):
        cron = core_scheduler.parse_cron("*/15 6-18/3 1,15 * 0,7")
        self.assertEqual(cron["minute"], frozenset({0, 15, 30, 45}))
        self.assertEqual(cron["hour"], frozenset({6, 9, 12, 15, 18}))
        self.assertEqual(cron["day"], frozenset({1, 15}))
        self.assertEqual(cron["weekday"], frozenset({0}))

    def test_next_occurrence_uses_timezone_and_skips_nonexistent_dst_time(self):
        after = datetime(2027, 3, 28, 0, 0, tzinfo=timezone.utc).timestamp()
        result = core_scheduler.next_occurrence("30 2 * * *", "Europe/Rome", after)
        local = datetime.fromtimestamp(result, timezone.utc).astimezone(ZoneInfo("Europe/Rome"))
        self.assertEqual((local.year, local.month, local.day, local.hour, local.minute), (2027, 3, 29, 2, 30))

    def test_config_allows_only_safe_global_check_requests(self):
        core_scheduler.validate_config(self.document()["scheduler"])
        with self.assertRaisesRegex(ValueError, "only POST node-checks and node-scans"):
            core_scheduler.validate_config(self.document(path="/api/v1/publications")["scheduler"])
        with self.assertRaisesRegex(ValueError, "empty body"):
            core_scheduler.validate_config(self.document(body={"stack": "private"})["scheduler"])
        with self.assertRaisesRegex(ValueError, "missing_only"):
            core_scheduler.validate_config(self.document(path="/api/v1/node-scans", body={"stack": "private"})["scheduler"])
        with self.assertRaisesRegex(core_scheduler.CronExpressionError, "five fields"):
            core_scheduler.validate_config(self.document(cron="@daily")["scheduler"])
        with self.assertRaisesRegex(ValueError, "no valid occurrence"):
            core_scheduler.validate_config(self.document(cron="0 0 31 2 *")["scheduler"])

    def test_new_jobs_wait_for_next_cron_slot_and_start_once_when_due(self):
        start = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        document = self.document()
        dispatch = mock.Mock(return_value="operation-1")
        core_scheduler.tick(self.db, document, dispatch, self.log, now=start)
        dispatch.assert_not_called()
        first = core_scheduler.status(self.db, document, now=start)["jobs"][0]
        self.assertEqual(first["next_run_at"], start + 3600)
        core_scheduler.tick(self.db, document, dispatch, self.log, now=start + 3600)
        dispatch.assert_called_once_with(document["scheduler"]["jobs"][0])
        result = core_scheduler.status(self.db, document, now=start + 3600)
        self.assertEqual(result["jobs"][0]["last_operation_id"], "operation-1")
        self.assertEqual(result["jobs"][0]["last_state"], "started")
        self.assertEqual(result["jobs"][0]["next_run_at"], start + 2 * 3600)

    def test_busy_operations_keep_due_job_for_later_retry(self):
        start = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        document = self.document()
        core_scheduler.tick(self.db, document, mock.Mock(), self.log, now=start)
        due = start + 3600
        busy = mock.Mock(side_effect=core_operations.OperationError("operation_in_progress"))
        core_scheduler.tick(self.db, document, busy, self.log, now=due)
        waiting = core_scheduler.status(self.db, document, now=due)["jobs"][0]
        self.assertEqual(waiting["next_run_at"], due)
        self.assertEqual(waiting["last_state"], "waiting_for_active_operation")
        dispatch = mock.Mock(return_value="operation-2")
        core_scheduler.tick(self.db, document, dispatch, self.log, now=due + 300)
        dispatch.assert_called_once()
        self.assertEqual(core_scheduler.status(self.db, document, now=due + 300)["jobs"][0]["next_run_at"], start + 2 * 3600)

    def test_configuration_changes_reset_schedule_without_immediate_run(self):
        start = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        document = self.document()
        core_scheduler.tick(self.db, document, mock.Mock(), self.log, now=start)
        changed = self.document(cron="30 * * * *")
        core_scheduler.tick(self.db, changed, mock.Mock(), self.log, now=start + 3600)
        self.assertEqual(core_scheduler.status(self.db, changed, now=start + 3600)["jobs"][0]["next_run_at"], start + 5400)

    def test_interrupted_scheduled_operation_is_retried_after_restart(self):
        start = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        document = self.document()
        core_scheduler.tick(self.db, document, mock.Mock(), self.log, now=start)
        first = mock.Mock(return_value="operation-1")
        core_scheduler.tick(self.db, document, first, self.log, now=start + 3600)
        with self.db() as con:
            con.execute("INSERT INTO operations VALUES (?, 'scheduled_node_check', 'runtime', 'interrupted', ?, ?)",
                        ("operation-1", start + 3600, start + 3601))
        retry = mock.Mock(return_value="operation-2")
        core_scheduler.tick(self.db, document, retry, self.log, now=start + 3602)
        retry.assert_called_once()
        self.assertEqual(core_scheduler.status(self.db, document, now=start + 3602)["jobs"][0]["last_operation_id"], "operation-2")

    def test_removed_jobs_are_removed_from_persisted_schedule_state(self):
        start = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        document = self.document()
        core_scheduler.tick(self.db, document, mock.Mock(), self.log, now=start)
        core_scheduler.tick(self.db, {"projects": [], "scheduler": {"jobs": []}}, mock.Mock(), self.log, now=start + 1)
        with self.db() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM scheduler_state").fetchone()[0], 0)

    def test_application_dispatches_allowlisted_requests_to_shared_operation_entrypoints(self):
        job = self.document()["scheduler"]["jobs"][0]
        with mock.patch.object(app.core_operations, "start_node_check", return_value="check-id") as start:
            self.assertEqual(app.dispatch_scheduled_job(job), "check-id")
        start.assert_called_once_with(app.db, app.CHECK_LOCK, app.run_node_check, scheduled_job="runtime")

        job = self.document(path="/api/v1/node-scans", body={"missing_only": True})["scheduler"]["jobs"][0]
        with mock.patch.object(app.core_operations, "start_node_vulnerability_check", return_value="scan-id") as start:
            self.assertEqual(app.dispatch_scheduled_job(job), "scan-id")
        start.assert_called_once_with(app.db, app.CHECK_LOCK, app.run_node_vulnerability_check,
                                      missing_only=True, scheduled_job="runtime")

    def test_scheduled_runtime_checks_use_shared_lock_and_operation_history(self):
        lock = threading.Lock()
        operation_id = core_operations.start_node_check(
            self.db, lock, lambda stack, release_lock=True: True, scheduled_job="runtime")
        self.assertTrue(lock.acquire(timeout=2))
        lock.release()
        operation = core_operations.get_operation(self.db, operation_id)
        self.assertEqual((operation["kind"], operation["target"], operation["state"]),
                         ("scheduled_node_check", "runtime", "finished"))


if __name__ == "__main__":
    unittest.main()
