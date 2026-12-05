import sqlite3
import tempfile
import unittest
from pathlib import Path

from core import core_storage
from core import core_operations


class StorageUpgradeTest(unittest.TestCase):
    def test_existing_database_is_preserved_when_operation_tracking_is_added(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'state.sqlite3'
            with sqlite3.connect(path) as con:
                con.execute('CREATE TABLE checks (name TEXT PRIMARY KEY, fingerprint TEXT, previous TEXT, checked REAL, error TEXT)')
                con.execute('INSERT INTO checks VALUES (?, ?, ?, ?, ?)', ('site', 'current', 'baseline', 123, None))
                con.execute('CREATE TABLE external_state (value TEXT)')
                con.execute('INSERT INTO external_state VALUES (?)', ('keep',))
            database = lambda: core_storage.database(path)
            with database() as con:
                self.assertEqual(con.execute('SELECT * FROM checks').fetchone(), ('site', 'current', 'baseline', 123, None))
                self.assertEqual(con.execute('SELECT value FROM external_state').fetchone()[0], 'keep')
                con.execute("INSERT INTO operations VALUES (?, ?, ?, 'running', 123, NULL)", ('previous', 'build', 'site'))
            core_operations.interrupt_running(database)
            self.assertEqual(core_operations.get_operation(database, 'previous')['state'], 'interrupted')
            with database() as con:
                self.assertEqual(con.execute('SELECT fingerprint FROM checks').fetchone()[0], 'current')
