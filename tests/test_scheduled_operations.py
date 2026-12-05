import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

import app
from core import core_operations


class ScheduledOperationsTest(unittest.TestCase):
    def test_only_due_checks_are_recorded_and_failures_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            project = {'name': 'site', 'interval_minutes': 60}
            with mock.patch.object(app, 'validate', return_value={'projects': [project]}), \
                 mock.patch.object(app, 'read_config', return_value=''), \
                 mock.patch.object(app, 'run_check', return_value=False):
                core_operations.run_scheduled_checks(app.db, app.check_all)
            records = core_operations.list_operations(app.db)
            self.assertEqual(len(records), 1)
            self.assertEqual((records[0]['kind'], records[0]['state']), ('scheduled_project_checks', 'failed'))
            with app.db() as con:
                con.execute('INSERT INTO checks VALUES (?, ?, ?, ?, ?)', ('site', 'abc', None, time.time(), None))
            with mock.patch.object(app, 'validate', return_value={'projects': [project]}), \
                 mock.patch.object(app, 'read_config', return_value=''):
                core_operations.run_scheduled_checks(app.db, app.check_all)
            self.assertEqual(len(core_operations.list_operations(app.db)), 1)
            handler = object.__new__(app.Handler)
            handler.path, handler.wfile = '/api/v1/operations', io.BytesIO()
            handler.authenticate = mock.Mock(return_value=True)
            handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
            handler.do_GET()
            self.assertEqual(json.loads(handler.wfile.getvalue())['operations'][0]['id'], records[0]['id'])

    def test_busy_scheduler_does_not_start_or_record_work(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with mock.patch.object(app, 'CHECK_LOCK', threading.Lock()):
                app.CHECK_LOCK.acquire()
                try:
                    core_operations.run_scheduled_checks(app.db, app.check_all)
                finally:
                    app.CHECK_LOCK.release()
            self.assertEqual(core_operations.list_operations(app.db), [])
