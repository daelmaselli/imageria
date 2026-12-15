import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core import core_storage
from core import core_operations
from core import core_configuration
from api import api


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
                con.execute("INSERT INTO node_run VALUES (1, 'running', 'inventory', 123)")
            core_operations.interrupt_running(database)
            self.assertEqual(core_operations.get_operation(database, 'previous')['state'], 'interrupted')
            with database() as con:
                self.assertEqual(con.execute('SELECT fingerprint FROM checks').fetchone()[0], 'current')
                self.assertEqual(con.execute('SELECT state FROM node_run WHERE id=1').fetchone()[0], 'interrupted')

    def test_existing_configuration_and_snapshots_survive_api_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects_root = root / 'projects'
            projects_root.mkdir()
            config = root / 'config.yaml'
            original = '# Hand-edited configuration\nprojects:\n  - name: site\n    source: {type: directory, path: site}\n'
            config.write_text(original, encoding='utf-8')
            snapshot = {'build': ['ready', 'image:old', 'rev', 'saved', 10],
                        'scan': ['image:old', 10, '{"HIGH": 1}', '[]', None],
                        'trial': None, 'repair': None, 'lifecycle': ['image:old', 0]}
            node = {'id': 'id', 'project': 'site', 'service': 'web', 'name': 'web',
                    'reference': 'image:tag', 'image_id': 'sha256:abc',
                    'registry': {'state': 'changed', 'version': 1},
                    'scan': {'state': 'complete', 'counts': {'HIGH': 1}, 'eosl': False}}
            path = root / 'state.sqlite3'
            with sqlite3.connect(path) as con:
                con.execute('CREATE TABLE last_success (name TEXT PRIMARY KEY, snapshot TEXT NOT NULL)')
                con.execute('INSERT INTO last_success VALUES (?, ?)', ('site', json.dumps(snapshot)))
                con.execute('CREATE TABLE node_containers (id TEXT PRIMARY KEY, data TEXT NOT NULL)')
                con.execute('INSERT INTO node_containers VALUES (?, ?)', ('id', json.dumps(node)))
            db = lambda: core_storage.database(path)
            projects = core_configuration.validate(config.read_text(encoding='utf-8'), projects_root)['projects']
            result = api.list_projects(projects, db)['projects'][0]['last_success']
            self.assertEqual(result['snapshot'], snapshot)
            self.assertEqual(result['details']['scan']['counts'], {'HIGH': 1})
            service = api.list_stacks(db, include_details=True)['stacks'][0]['services'][0]
            self.assertEqual(service['registry_state'], 'unknown')
            self.assertEqual(service['status'], 'incomplete')
            self.assertEqual(config.read_text(encoding='utf-8'), original)
            with db() as con:
                self.assertEqual(json.loads(con.execute('SELECT snapshot FROM last_success').fetchone()[0]), snapshot)
                self.assertEqual(json.loads(con.execute('SELECT data FROM node_containers').fetchone()[0]), node)
