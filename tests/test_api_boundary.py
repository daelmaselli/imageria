"""The versioned API transport does not require the dashboard package."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class ApiBoundaryTest(unittest.TestCase):
    def test_api_status_is_available_without_dashboard_files(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix='imageria-api-') as tmp:
            destination = Path(tmp)
            for name in ('api', 'core', 'schema'):
                shutil.copytree(root / name, destination / name,
                                ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
            code = '''
import io, json, sys, threading
from types import SimpleNamespace
from unittest import mock
sys.path.insert(0, '.')
from api import http_transport
assert not any(name == 'dashboard' or name.startswith('dashboard.') for name in sys.modules)
handler = object.__new__(http_transport.Handler)
handler.context = SimpleNamespace(ACTIVE_LOCK=threading.Lock(), ACTIVE=set(), CHECK_LOCK=threading.Lock())
handler.path, handler.wfile = '/api/v1/status', io.BytesIO()
handler.authenticate = mock.Mock(return_value=True)
handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
handler.do_GET()
handler.send_response.assert_called_once_with(200)
assert json.loads(handler.wfile.getvalue()) == {'checking': False, 'active': []}
'''
            result = subprocess.run([sys.executable, '-I', '-B', '-c', code], cwd=destination,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
