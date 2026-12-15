"""Check that files copied into the runtime image form a usable application."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class PackagingTest(unittest.TestCase):
    def test_dockerfile_local_copies_include_imports_and_served_assets(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix='imageria-package-') as tmp:
            destination = Path(tmp)
            for line in (root / 'Dockerfile').read_text(encoding='utf-8').splitlines():
                parts = line.split()
                if len(parts) != 3 or parts[0] != 'COPY' or parts[1].startswith('--'):
                    continue
                source = root / parts[1]
                target = destination / parts[2]
                if source.is_dir():
                    shutil.copytree(source, target, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
                else:
                    target.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target / source.name)
            code = '''
import io, json, sys
from unittest import mock
sys.path.insert(0, '.')
import app
from dashboard import dashboard_i18n
for path in ('/', '/api/v1/openapi.json', '/dashboard-node.js', '/dashboard-projects.js', '/dashboard-actions.js', '/dashboard-scheduler.js', '/dashboard-notifications.js', '/dashboard-boot.js'):
    handler = object.__new__(app.Handler)
    handler.path, handler.wfile = path, io.BytesIO()
    handler.authenticate = mock.Mock(return_value=True)
    handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
    handler.do_GET()
    handler.send_response.assert_called_once_with(200)
    assert handler.wfile.getvalue(), path
    if path.endswith('openapi.json'):
        assert json.loads(handler.wfile.getvalue())['servers'][0]['url'] == '/api/v1'
assert dashboard_i18n.load_catalog('en').gettext('Projects') == 'Projects'
'''
            env = os.environ.copy()
            env['PYTHONDONTWRITEBYTECODE'] = '1'
            result = subprocess.run([sys.executable, '-I', '-c', code], cwd=destination, env=env,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
