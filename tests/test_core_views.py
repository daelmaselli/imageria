"""Read models must describe one consistent database snapshot."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import tempfile
import unittest

from core import core_storage
from core import core_views


class ReadSnapshotTest(unittest.TestCase):
    def test_project_results_do_not_mix_concurrent_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'state.sqlite3'
            db = lambda: core_storage.database(path)
            with db() as con:
                con.execute('PRAGMA journal_mode=WAL')
                con.execute('INSERT INTO checks VALUES (?, ?, ?, ?, ?)', ('p', 'old', None, 1, None))
                con.execute('INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)', ('p', 'ready', 'old-image', 'old', '', 1))

            class InterleavedConnection:
                def __init__(self, connection):
                    self.connection = connection
                    self.updated = False

                def execute(self, query, *args):
                    cursor = self.connection.execute(query, *args)
                    if query.startswith('SELECT name, fingerprint') and not self.updated:
                        # Materialize the first result before the other connection commits.
                        rows = cursor.fetchall()
                        with closing(sqlite3.connect(path)) as writer, writer:
                            writer.execute("UPDATE checks SET fingerprint='new' WHERE name='p'")
                            writer.execute("UPDATE builds SET image='new-image' WHERE name='p'")
                        self.updated = True
                        return iter(rows)
                    return cursor

            @contextmanager
            def interleaved_db():
                with db() as con:
                    yield InterleavedConnection(con)

            results = core_views.project_results(interleaved_db)
            self.assertEqual(results['source_check']['p']['fingerprint'], 'old')
            self.assertEqual(results['build']['p']['image'], 'old-image')
            self.assertEqual(core_views.project_results(db)['build']['p']['image'], 'new-image')
