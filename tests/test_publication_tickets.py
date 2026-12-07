"""Publication confirmation must stay explicit, fresh and one-use."""
import copy
import threading
import tempfile
from pathlib import Path
import unittest
from unittest import mock

from core import core_publication
from core import core_storage


class PublicationTicketTest(unittest.TestCase):
    def setUp(self):
        self.project = {'name': 'site', 'source': {'type': 'directory', 'path': 'site'},
                        'publish': {'image': 'ghcr.io/a/site:latest', 'credential': 'registry'}}
        self.candidate = {'image': 'candidate', 'image_id': 'sha256:abc', 'revision': 'rev',
                          'counts': {'HIGH': 1}, 'eosl': False}
        self.tickets = {'ticket': {'project': copy.deepcopy(self.project),
                                   'candidate': copy.deepcopy(self.candidate), 'expires': 200}}
        self.lock = threading.Lock()
        self.ticket_lock = threading.Lock()
        self.kwargs = dict(config_lock=threading.Lock(), validate=lambda _: {'projects': [self.project]},
                           read_config=lambda: '', candidate_for_publish=lambda _: self.candidate,
                           already_published=lambda *_: False, ticket_lock=self.ticket_lock,
                           tickets=self.tickets, check_lock=self.lock, active=lambda *_: None,
                           db=mock.Mock(), publish_candidate=mock.Mock())

    def confirm(self, visible=True):
        return core_publication.confirm_publication('ticket', visible, **self.kwargs)

    def test_expired_ticket_never_starts_publication(self):
        for now in (200, 201):
            with self.subTest(now=now):
                self.setUp()
                with mock.patch.object(core_publication.time, 'time', return_value=now), \
                     mock.patch.object(core_publication.core_operations, 'start_locked_publication') as start:
                    with self.assertRaisesRegex(ValueError, 'expired'):
                        self.confirm()
                start.assert_not_called()
                self.assertNotIn('ticket', self.tickets)
                self.assertFalse(self.lock.locked())

    def test_visibility_is_required_without_consuming_ticket(self):
        with self.assertRaisesRegex(ValueError, 'visibility'):
            self.confirm(False)
        self.assertIn('ticket', self.tickets)
        self.assertFalse(self.lock.locked())

    def test_changed_candidate_or_destination_is_rejected(self):
        for change in ('candidate', 'destination'):
            with self.subTest(change=change):
                self.setUp()
                if change == 'candidate':
                    self.candidate['image_id'] = 'sha256:different'
                else:
                    self.project['publish']['image'] = 'ghcr.io/a/site:other'
                with mock.patch.object(core_publication.time, 'time', return_value=100), \
                     mock.patch.object(core_publication.core_operations, 'start_locked_publication') as start:
                    with self.assertRaisesRegex(ValueError, 'changed'):
                        self.confirm()
                start.assert_not_called()
                self.assertFalse(self.lock.locked())

    def test_concurrent_confirmation_starts_only_once(self):
        barrier = threading.Barrier(2)
        outcomes = []
        def attempt():
            barrier.wait()
            try:
                outcomes.append(self.confirm())
            except ValueError:
                outcomes.append('rejected')
        def start(db, lock, *args):
            lock.release()
            return 'operation'
        with mock.patch.object(core_publication.time, 'time', return_value=100), \
             mock.patch.object(core_publication.core_operations, 'start_locked_publication', side_effect=start) as launched:
            threads = [threading.Thread(target=attempt) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive())
        self.assertCountEqual(outcomes, ['operation', 'rejected'])
        launched.assert_called_once()
        self.assertFalse(self.lock.locked())

    def test_preview_does_not_invent_support_for_invalid_saved_flag(self):
        image_id = 'sha256:' + 'a' * 64
        with tempfile.TemporaryDirectory() as tmp:
            db = lambda: core_storage.database(Path(tmp) / 'state.sqlite3')
            with db() as con:
                con.execute('INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)', ('site', 'ready', 'candidate', 'rev', '', 1))
                con.execute('INSERT INTO candidate_ids VALUES (?, ?, ?, ?)', ('site', 'candidate', image_id, 'rev'))
                con.execute('INSERT INTO candidate_specs VALUES (?, ?, ?)', ('site', image_id, core_publication.build_spec_hash(self.project)))
                con.execute('INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, ?)', ('site', 'candidate', 1, '{}', '[]', None))
                con.execute('INSERT INTO scan_lifecycle VALUES (?, ?, ?)', ('site', 'candidate', 'false'))
            self.assertIsNone(core_publication.candidate_for_publish(self.project, db)['eosl'])
            with db() as con:
                con.execute('UPDATE scan_lifecycle SET eosl=1 WHERE name=?', ('site',))
            self.assertIs(core_publication.candidate_for_publish(self.project, db)['eosl'], True)
