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
            (root / 'projects' / 'site').mkdir()
            (root / 'config.yaml').write_text('projects:\n  - name: site\n    source: {type: directory, path: site}\n    build: {}\n    image: nginx:stable\n')
            (root / 'password').write_text('test-password\n')
            with mock.patch.multiple(app, DATA=root, CONFIG=root / 'config.yaml',
                                     PROJECTS=root / 'projects', DB=root / 'state.sqlite3',
                                     PASSWORD_FILE=root / 'password'):
                item = {'id': 'container-1', 'project': 'stack', 'service': 'web', 'name': 'stack-web',
                        'reference': 'nginx:stable', 'image_id': 'sha256:abc', 'actual_origin': 'remote',
                        'source': {'kind': 'remote'}, 'os': 'linux', 'arch': 'amd64',
                        'registry': {'state': 'changed', 'version': 2, 'detail': 'New digest'},
                        'scan': {'state': 'complete', 'counts': {'CRITICAL': 1, 'HIGH': 2}, 'eosl': False,
                                 'findings': [{'id': 'CVE-1', 'severity': 'CRITICAL', 'package': 'pkg'}]},
                        'compose_tag': {'state': 'updates', 'updates': [{'old': 'nginx:1', 'new': 'nginx:2'}]}}
                with app.db() as con:
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-1', json.dumps(item)))
                    con.execute("INSERT INTO node_run VALUES (1, 'complete', 'done', 1)")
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
                    node = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/api/v1/stacks?details=true', '/api/v1/status'].map(url => fetch(url).then(r => r.json())))
                        .then(([inventory, status]) => {
                          const grid = document.getElementById('node-grid');
                          grid.innerHTML = renderNode(inventory, status, 'token');
                          grid.querySelector('[data-detail="stack-stack"]').open = true;
                          grid.querySelector('[data-detail="service-container-1"]').open = true;
                          Object.defineProperty(document, 'hidden', {value: false, configurable: true});
                          const realFetch = window.fetch; window.__paths = [];
                          window.fetch = (...args) => { window.__paths.push(args[0]); return realFetch(...args); };
                          refreshNodeInventory().then(() => done({text: document.getElementById('node-grid').textContent,
                            open: document.querySelector('[data-detail="service-container-1"]').open,
                            dot: document.querySelector('.service-row .status-dot').className, paths: window.__paths}));
                        }).catch(error => done({error: String(error)}));
                    """, 'args': []})
                    self.assertIn('CVE-1', node['text'])
                    self.assertIn('nginx:2', node['text'])
                    self.assertIn('1 critical', node['text'])
                    self.assertIn('Pull available', node['text'])
                    self.assertIn('error', node['dot'])
                    self.assertTrue(node['open'])
                    self.assertTrue(any('/api/v1/stacks?' in path for path in node['paths']))
                    self.assertNotIn('/?poll=1', node['paths'])
                    failure = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1], original = window.fetch;
                      window.fetch = () => Promise.reject(new Error('offline'));
                      refreshNodeInventory().then(() => {
                        window.fetch = original;
                        done({visible: !document.getElementById('refresh-error').hidden,
                              text: document.getElementById('node-grid').textContent});
                      });
                    """, 'args': []})
                    self.assertTrue(failure['visible'])
                    self.assertIn('CVE-1', failure['text'])
                    rendered = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/api/v1/projects', '/api/v1/status'].map(url => fetch(url).then(r => r.json())))
                        .then(([projects, status]) => {
                          const grid = document.getElementById('project-grid');
                          grid.innerHTML = renderProjects(projects, status, document.querySelector('form[action="/check"] input[name="csrf"]').value);
                          done({text: grid.textContent, source: !!grid.querySelector('form[action="/source-check"]'),
                                build: !!grid.querySelector('form[action="/build"]'), scan: !!grid.querySelector('form[action="/trivy-check"]')});
                        }).catch(error => done({error: String(error)}));
                    """, 'args': []})
                    self.assertIn('site', rendered['text'])
                    self.assertIn('Pending', rendered['text'])
                    self.assertTrue(rendered['source'] and rendered['build'] and rendered['scan'])
                    retained = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/api/v1/projects', '/api/v1/status'].map(url => fetch(url).then(r => r.json())))
                        .then(([projects, status]) => {
                          const p = projects.projects[0];
                          p.source_check = {fingerprint: 'new-revision', previous: null, error: null};
                          p.build = {state: 'error', details: '<img src=x onerror=alert(1)>', image: 'failed'};
                          p.last_success = {details: {build: {state: 'ready', image: 'saved', source_revision: 'old-revision', details: 'built'},
                            scan: {image: 'saved', counts: {CRITICAL: 0, HIGH: 1}, findings: [], error: null},
                            lifecycle: {image: 'saved', end_of_support: false}, trial: null, repair: null}};
                          const grid = document.getElementById('project-grid');
                          grid.innerHTML = renderProjects(projects, status, 'token');
                          done({text: grid.textContent, images: grid.querySelectorAll('img').length});
                        }).catch(error => done({error: String(error)}));
                    """, 'args': []})
                    self.assertIn('Results from the last successful candidate are retained', retained['text'])
                    self.assertIn('Previous candidate result', retained['text'])
                    self.assertEqual(retained['images'], 0)
                    request('POST', prefix + '/execute/sync', {'script': "window.alert=(x)=>window.__alert=x; const f=document.querySelector('form[action=\\\"/config\\\"]'); f.elements.config.value='projects: []\\n# browser test\\n'; f.requestSubmit();", 'args': []})
                    deadline = time.monotonic() + 10
                    while 'browser test' not in (root / 'config.yaml').read_text():
                        if time.monotonic() > deadline:
                            self.fail('browser did not save configuration: ' + str(request('POST', prefix + '/execute/sync', {'script': 'return {alert:window.__alert, ready:document.readyState, value:document.querySelector(\"textarea\").value};', 'args': []})))
                        time.sleep(.1)
                    request('DELETE', prefix)
                    session = request('POST', '/session', {'capabilities': {'alwaysMatch': {
                        'browserName': 'firefox', 'moz:firefoxOptions': {'args': ['-headless'],
                                                                          'prefs': {'javascript.enabled': False}}}}})['sessionId']
                    prefix = '/session/' + session
                    request('POST', prefix + '/url', {'url': f'http://imageria:test-password@127.0.0.1:{server.server_port}/'})
                    deadline = time.monotonic() + 10
                    while '/legacy' not in request('GET', prefix + '/url'):
                        if time.monotonic() > deadline:
                            self.fail('no-script fallback did not load')
                        time.sleep(.1)
                    fallback = request('GET', prefix + '/source')
                    self.assertIn('name="csrf"', fallback)
                    self.assertIn('Configuration', fallback)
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
