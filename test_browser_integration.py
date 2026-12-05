"""Optional real-browser smoke test against an isolated Imageria server.

Run with IMAGERIA_BROWSER_TEST=1 when Firefox and geckodriver are available.
No external container tools or active installation are used.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock
from urllib.request import Request, urlopen

import app


@unittest.skipUnless(os.environ.get('IMAGERIA_BROWSER_TEST') == '1', 'real browser test is opt-in')
class BrowserIntegrationTest(unittest.TestCase):
    def test_dashboard_saves_configuration_through_api(self):
        with tempfile.TemporaryDirectory(prefix='imageria-browser-') as tmp:
            root = Path(tmp)
            (root / 'projects').mkdir()
            (root / 'config.yaml').write_text('projects: []\n')
            (root / 'password').write_text('test-password\n')
            with mock.patch.multiple(app, DATA=root, CONFIG=root / 'config.yaml',
                                     PROJECTS=root / 'projects', DB=root / 'state.sqlite3',
                                     PASSWORD_FILE=root / 'password'):
                server = ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', 0))
                    port = sock.getsockname()[1]
                driver = subprocess.Popen(['geckodriver', '--port', str(port)],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                base = f'http://127.0.0.1:{port}'
                session = None
                def request(method, path, body=None):
                    data = None if body is None else json.dumps(body).encode()
                    req = Request(base + path, data=data, method=method,
                                  headers={'Content-Type': 'application/json'})
                    with urlopen(req, timeout=30) as response:
                        return json.load(response)['value']
                try:
                    deadline = time.monotonic() + 15
                    while True:
                        try:
                            request('GET', '/status')
                            break
                        except OSError:
                            if time.monotonic() > deadline:
                                raise
                            time.sleep(.1)
                    session = request('POST', '/session', {'capabilities': {'alwaysMatch': {
                        'browserName': 'firefox', 'moz:firefoxOptions': {'args': ['-headless']}}}})['sessionId']
                    prefix = '/session/' + session
                    request('POST', prefix + '/url', {'url': f'http://imageria:test-password@127.0.0.1:{server.server_port}/'})
                    request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                    result = request('POST', prefix + '/execute/sync', {'script': "return {title:document.title, form:!!document.querySelector('form[action=\\\"/config\\\"]'), fetch:typeof fetch};", 'args': []})
                    self.assertIn('Imageria', result['title'])
                    self.assertTrue(result['form'])
                    self.assertEqual(result['fetch'], 'function')
                    request('POST', prefix + '/execute/sync', {'script': "window.alert=(x)=>window.__alert=x; const f=document.querySelector('form[action=\\\"/config\\\"]'); f.elements.config.value='projects: []\\n# browser test\\n'; f.requestSubmit();", 'args': []})
                    deadline = time.monotonic() + 10
                    while 'browser test' not in (root / 'config.yaml').read_text():
                        if time.monotonic() > deadline:
                            self.fail('browser did not save configuration: ' + str(request('POST', prefix + '/execute/sync', {'script': 'return {alert:window.__alert, ready:document.readyState, value:document.querySelector(\"textarea\").value};', 'args': []})))
                        time.sleep(.1)
                finally:
                    if session:
                        try:
                            request('DELETE', '/session/' + session)
                        except OSError:
                            pass
                    driver.terminate()
                    driver.wait(timeout=10)
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5)
