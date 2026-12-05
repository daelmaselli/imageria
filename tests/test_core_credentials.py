import json
import stat
import tempfile
import unittest
from pathlib import Path

from core import core_credentials


class CredentialsTest(unittest.TestCase):
    def test_saves_private_credential_and_replaces_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'secrets'
            core_credentials.save_credential(directory, 'registry', 'alice', 'secret')
            core_credentials.save_credential(directory, 'registry', 'alice', 'new-secret')
            file = directory / 'registry.json'
            self.assertEqual(json.loads(file.read_text())['token'], 'new-secret')
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.assertEqual(list(directory.iterdir()), [file])

    def test_rejects_path_traversal_and_newlines(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'secrets'
            for name, token in [('../outside', 'secret'), ('valid', 'secret\nother')]:
                with self.assertRaises(ValueError):
                    core_credentials.save_credential(directory, name, 'alice', token)
            self.assertFalse(directory.exists())
