"""Optional real-browser smoke test against an isolated Imageria server.

Run with IMAGERIA_BROWSER_TEST=1 when Firefox and geckodriver are available.
No external container tools or active installation are used.
"""
import base64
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
from core import core_operations


@unittest.skipUnless(os.environ.get('IMAGERIA_BROWSER_TEST') == '1', 'real browser test is opt-in')
class BrowserIntegrationTest(unittest.TestCase):
    def test_dashboard_saves_configuration_through_api(self):
        with tempfile.TemporaryDirectory(prefix='imageria-browser-') as tmp:
            root = Path(tmp)
            (root / 'projects').mkdir()
            (root / 'projects' / 'site').mkdir()
            (root / 'config.yaml').write_text('projects:\n  - name: site\n    source: {type: directory, path: site}\n    build: {}\n    image: nginx:stable\n    publish: {image: ghcr.io/test/site:latest, credential: test}\n')
            (root / 'password').write_text('test-password\n')
            with mock.patch.multiple(app, DATA=root, CONFIG=root / 'config.yaml',
                                     PROJECTS=root / 'projects', DB=root / 'state.sqlite3',
                                     PASSWORD_FILE=root / 'password'):
                item = {'id': 'container-1', 'project': 'stack', 'service': 'web', 'name': 'stack-web',
                        'reference': 'nginx:stable', 'image_id': 'sha256:abc', 'actual_origin': 'remote',
                        'source': {'kind': 'remote'}, 'os': 'linux', 'arch': 'amd64',
                        'lifecycle': {'state': 'supported', 'product': 'nginx', 'cycle': 'stable'},
                        'registry': {'state': 'changed', 'version': 2, 'detail': 'New digest'},
                        'scan': {'state': 'complete', 'counts': {'CRITICAL': 1, 'HIGH': 2}, 'eosl': False,
                                 'findings': [{'id': 'CVE-1', 'severity': 'CRITICAL', 'package': 'pkg'}]},
                        'compose_tag': {'state': 'updates', 'updates': [{'old': 'nginx:1', 'new': 'nginx:2'}]}}
                with app.db() as con:
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-1', json.dumps(item)))
                    local = {'id': 'container-2', 'project': 'stack', 'service': 'worker', 'name': 'stack-worker',
                             'reference': 'imageria-build:latest', 'image_id': 'sha256:def', 'actual_origin': 'local',
                             'source': {'kind': 'local'}, 'os': 'linux', 'arch': 'amd64',
                             'registry': {'state': 'not_applicable', 'version': 2},
                             'scan': {'state': 'complete', 'counts': {'CRITICAL': 0, 'HIGH': 0}, 'eosl': False},
                             'base_digest': {'state': 'changed', 'materials': [{'reference': 'alpine:3', 'state': 'changed', 'recorded_digest': 'sha256:1'}]},
                             'renovate': {'state': 'partial', 'updates': [{'dependency': 'alpine', 'current': '3', 'new': '4', 'diff': '+FROM alpine:4'}], 'warnings': ['partial']},
                             'compose_tag': {'state': 'not_applicable'}}
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-2', json.dumps(local)))
                    interrupted = {'id': 'container-3', 'project': 'other', 'service': 'db', 'name': 'other-db',
                                   'reference': 'db:old', 'image_id': 'sha256:ghi', 'actual_origin': 'unknown',
                                   'source': {'kind': 'checking'}, 'lifecycle': {'state': 'running'},
                                   'registry': {'state': 'running', 'version': 1},
                                   'scan': {'state': 'running'}, 'compose_tag': {'state': 'running'},
                                   'previous': {'scan': {'state': 'complete', 'counts': {'HIGH': 2}},
                                                'compose_tag': {'state': 'updates', 'updates': [{'old': 'db:1', 'new': 'db:2'}]}}}
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-3', json.dumps(interrupted)))
                    unsupported = {'id': 'container-4', 'project': 'other', 'service': 'legacy', 'name': 'other-legacy',
                                   'reference': 'old:tag', 'image_id': 'sha256:jkl', 'actual_origin': 'remote',
                                   'source': {'kind': 'remote', 'detail': 'Compose unavailable'},
                                   'registry': {'state': 'ok', 'version': 2},
                                   'lifecycle': {'state': 'unsupported', 'product': 'Debian', 'cycle': '10', 'support_end': '2024-06-30'},
                                   'scan': {'state': 'complete', 'counts': {'CRITICAL': 0, 'HIGH': 0},
                                            'family': 'debian', 'release': '10', 'eosl': True},
                                   'compose_tag': {'state': 'partial', 'scope': 'running', 'updates': [{'old': 'old:tag', 'new': 'old:new'}], 'warnings': ['partial']},
                                   'compose_files': '/allowed/compose.yml'}
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-4', json.dumps(unsupported)))
                    pinned = {'id': 'container-5', 'project': 'stack', 'service': 'pinned', 'name': 'stack-pinned',
                              'reference': 'imageria-build:pinned', 'image_id': 'sha256:mno', 'actual_origin': 'local',
                              'source': {'kind': 'local'}, 'registry': {'state': 'not_applicable', 'version': 2},
                              'scan': {'state': 'complete', 'counts': {'CRITICAL': 0}, 'eosl': None},
                              'base_digest': {'state': 'probable', 'materials': [{'reference': 'alpine@sha256:a', 'state': 'unknown', 'pinned': True}]},
                              'renovate': {'state': 'unknown'}, 'compose_tag': {'state': 'not_applicable'}}
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-5', json.dumps(pinned)))
                    verified = {'id': 'container-6', 'project': 'other', 'service': 'candidate', 'name': 'other-candidate',
                                'reference': 'image:old', 'image_id': 'sha256:pqr', 'actual_origin': 'remote',
                                'source': {'kind': 'remote'}, 'os': 'linux', 'arch': 'amd64',
                                'registry': {'state': 'ok', 'version': 2, 'remote_manifest': 'sha256:manifest', 'remote_config': 'sha256:config'},
                                'scan': {'state': 'complete', 'counts': {'CRITICAL': 0, 'HIGH': 0}, 'family': 'debian', 'release': '10', 'eosl': True},
                                'compose_tag': {'state': 'updates', 'file': '/allowed/compose.yml', 'configured': 'image:old', 'updates': [{'old': 'image:old', 'new': 'image:new'}]},
                                'candidate_check': {'state': 'complete', 'reference': 'image:new', 'digest': 'sha256:new', 'platform': 'linux/amd64', 'family': 'debian', 'release': '12', 'eosl': False}}
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-6', json.dumps(verified)))
                    probable = {'id': 'container-7', 'project': 'other', 'service': 'probable', 'name': 'other-probable',
                                'reference': 'imageria-build:probable', 'image_id': 'sha256:stu', 'actual_origin': 'local',
                                'source': {'kind': 'local'}, 'registry': {'state': 'not_applicable', 'version': 2},
                                'scan': {'state': 'complete', 'counts': {'CRITICAL': 0}, 'eosl': False},
                                'base_digest': {'state': 'probable', 'candidates': [{'tags': ['alpine:3'], 'layers': 2}]},
                                'renovate': {'state': 'ok', 'updates': []}, 'compose_tag': {'state': 'not_applicable'}}
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-7', json.dumps(probable)))
                    missing_counts = dict(item, id='container-8', service='missing', name='stack-missing',
                                          registry={'state': 'ok', 'version': 2},
                                          scan={'state': 'complete', 'eosl': False},
                                          compose_tag={'state': 'complete'})
                    con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container-8', json.dumps(missing_counts)))
                    con.execute("INSERT INTO node_run VALUES (1, 'complete', 'done', ?)", (time.time(),))
                    counts = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0}
                    findings = [{'id': 'CVE-2', 'severity': 'HIGH', 'package': 'pkg', 'installed': '1', 'fixed': '2'}]
                    con.execute('INSERT INTO checks VALUES (?, ?, ?, ?, ?)', ('site', 'new-revision', 'baseline', 1, None))
                    con.execute('INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)', ('site', 'error', 'failed', 'bad', 'build failed', 1))
                    snapshot = {'build': ['ready', 'saved', 'old-revision', 'built', 1],
                                'scan': ['saved', 1, json.dumps(counts), json.dumps(findings), None],
                                'trial': ['old', json.dumps([]), 'saved', json.dumps(findings), 'diff', 'reason'],
                                'repair': ['saved', 'id', 'Alpine', json.dumps(['pkg']), 'upgrade', 'repair', 'ready', json.dumps([]), 'done'],
                                'lifecycle': ['saved', 0]}
                    con.execute('INSERT INTO last_success VALUES (?, ?)', ('site', json.dumps(snapshot)))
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
                    request('POST', prefix + '/window/rect', {'width': 1600, 'height': 1200})
                    request('POST', prefix + '/url', {'url': f'http://imageria:test-password@127.0.0.1:{server.server_port}/'})
                    request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                    result = request('POST', prefix + '/execute/sync', {'script': "return {title:document.title, form:!!document.querySelector('form[action=\\\"/config\\\"]'), fetch:typeof fetch};", 'args': []})
                    self.assertIn('Imageria', result['title'])
                    self.assertTrue(result['form'])
                    self.assertEqual(result['fetch'], 'function')
                    screenshot_dir = os.environ.get('IMAGERIA_BROWSER_SCREENSHOT_DIR')
                    if screenshot_dir:
                        request('POST', prefix + '/execute/async', {'script': """
                          const done = arguments[arguments.length - 1];
                          const deadline = Date.now() + 10000;
                          const wait = () => {
                            const ready = document.querySelector('#node-grid .stack') && document.querySelector('#project-grid article');
                            if (ready || Date.now() >= deadline) done(Boolean(ready));
                            else setTimeout(wait, 100);
                          };
                          wait();
                        """, 'args': []})
                        screenshot_path = Path(screenshot_dir)
                        screenshot_path.mkdir(parents=True, exist_ok=True)
                        (screenshot_path / 'dashboard-runtime.png').write_bytes(
                            base64.b64decode(request('GET', prefix + '/screenshot')))
                        request('POST', prefix + '/execute/sync', {'script': """
                          const stack = document.querySelectorAll('#node-grid .stack')[1];
                          if (stack) {
                            stack.open = true;
                            window.scrollTo(0, Math.max(0, stack.getBoundingClientRect().top + window.scrollY - 450));
                          }
                          return true;
                        """, 'args': []})
                        (screenshot_path / 'dashboard-runtime-states.png').write_bytes(
                            base64.b64decode(request('GET', prefix + '/screenshot')))
                        request('POST', prefix + '/execute/async', {'script': """
                          const done = arguments[arguments.length - 1];
                          Promise.all([fetch('/api/v1/stacks?details=true').then(r => r.json()), fetch('/api/v1/status').then(r => r.json())])
                            .then(([model, status]) => {
                              const service = model.stacks.flatMap(stack => stack.services).find(item => item.name === 'candidate');
                              if (service) service.status = 'running';
                              document.querySelector('#node-grid').innerHTML = renderNode(model, status, 'synthetic');
                              window.scrollTo(0, 0);
                              done(Boolean(service));
                            });
                        """, 'args': []})
                        (screenshot_path / 'dashboard-runtime-progress.png').write_bytes(
                            base64.b64decode(request('GET', prefix + '/screenshot')))
                        request('POST', prefix + '/execute/sync', {'script': 'window.scrollTo(0, 0); return true;', 'args': []})
                        request('POST', prefix + '/execute/sync', {'script': "showTab('remote'); return true;", 'args': []})
                        time.sleep(.5)
                        (screenshot_path / 'dashboard-projects.png').write_bytes(
                            base64.b64decode(request('GET', prefix + '/screenshot')))
                        request('POST', prefix + '/execute/sync', {'script': 'window.scrollTo(0, 780); return true;', 'args': []})
                        (screenshot_path / 'dashboard-project-details.png').write_bytes(
                            base64.b64decode(request('GET', prefix + '/screenshot')))
                    with mock.patch('dashboard.dashboard_i18n.shell_messages', return_value={'_language': 'it', 'Projects': 'Progetti'}):
                        translated = request('POST', prefix + '/execute/async', {'script': """
                          const done = arguments[arguments.length - 1];
                          loadShellTranslations().then(() => done({text: document.querySelector('[data-i18n="Projects"]').textContent, lang: document.documentElement.lang}));
                        """, 'args': []})
                    self.assertEqual(translated, {'text': 'Progetti', 'lang': 'it'})
                    request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1]; loadShellTranslations().then(() => done(true));
                    """, 'args': []})
                    parity = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/legacy', '/api/v1/stacks?details=true', '/api/v1/status'].map(url => fetch(url)))
                        .then(async ([page, inventory, status]) => {
                          const legacy = new DOMParser().parseFromString(await page.text(), 'text/html').getElementById('node-grid');
                          const modern = document.createElement('div'); modern.innerHTML = renderNode(await inventory.json(), await status.json(), 'token');
                          const norm = node => node.textContent.replace(/,/g, '').replace(/\\s+/g, ' ').trim();
                          done({legacy: norm(legacy), modern: norm(modern)});
                        }).catch(error => done({error: String(error)}));
                    """, 'args': []})
                    self.assertEqual(parity['legacy'], parity['modern'])
                    localized_node = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/api/v1/stacks?details=true', '/api/v1/status'].map(url => fetch(url).then(r => r.json())))
                        .then(([inventory, status]) => {
                          const original = window.dashboardMessages;
                          window.dashboardMessages = {'A new image is available for this tag: pull it and recreate the service, then repeat the check. It is not yet known whether this will fix the CVEs.': 'Azione tradotta', '{count} critical': '{count} critiche', 'Provenance available · update': 'Base aggiornata', 'Unidentified': '<img src=x onerror=alert(1)>'};
                          const node = document.createElement('div'); node.innerHTML = renderNode(inventory, status, 'token');
                          window.dashboardMessages = original; done({text: node.textContent, images: node.querySelectorAll('img').length});
                        }).catch(error => done('ERROR: ' + error));
                    """, 'args': []})
                    self.assertIn('Azione tradotta', localized_node['text'])
                    self.assertIn('1 critiche', localized_node['text'])
                    self.assertIn('Base aggiornata', localized_node['text'])
                    self.assertEqual(localized_node['images'], 0)
                    project_parity = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/legacy', '/api/v1/projects', '/api/v1/status'].map(url => fetch(url)))
                        .then(async ([page, projects, status]) => {
                          const legacy = new DOMParser().parseFromString(await page.text(), 'text/html').getElementById('project-grid');
                          const modern = document.createElement('div'); modern.innerHTML = renderProjects(await projects.json(), await status.json(), 'token');
                          const norm = node => node.textContent.replace(/\\s+/g, ' ').trim();
                          done({legacy: norm(legacy), modern: norm(modern)});
                        }).catch(error => done({error: String(error)}));
                    """, 'args': []})
                    self.assertEqual(project_parity['legacy'], project_parity['modern'])
                    localized = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Promise.all(['/api/v1/projects', '/api/v1/status'].map(url => fetch(url).then(r => r.json())))
                        .then(([projects, status]) => {
                          const original = window.dashboardMessages;
                          window.dashboardMessages = {'Error': 'Fehler', 'Check source': 'Quelle prüfen', 'Checks project files available to Imageria without modifying them.': '<img src=x onerror=alert(1)>', 'Comparison with {image}: fixed {fixed}, new {added}, remaining {remaining} (CVE/package pairs).': '<img src=x> {image}: {fixed} {added} {remaining}'};
                          const card = document.createElement('div'); card.innerHTML = renderProjects(projects, status, 'token');
                          window.dashboardMessages = original;
                          done({text: card.textContent, images: card.querySelectorAll('img').length});
                        }).catch(error => done('ERROR: ' + error));
                    """, 'args': []})
                    self.assertIn('Fehler', localized['text'])
                    self.assertIn('Quelle prüfen', localized['text'])
                    self.assertEqual(localized['images'], 0)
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
                            dot: document.querySelector('[data-detail="service-container-1"] .status-dot').className, paths: window.__paths}));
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
                    recovered = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      refreshNodeInventory().then(() => done({hidden: document.getElementById('refresh-error').hidden,
                        open: document.querySelector('[data-detail="service-container-1"]').open,
                        text: document.getElementById('node-grid').textContent}));
                    """, 'args': []})
                    self.assertTrue(recovered['hidden'])
                    self.assertTrue(recovered['open'])
                    self.assertIn('CVE-1', recovered['text'])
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
                    candidate = {'image': 'saved', 'image_id': 'sha256:test', 'revision': 'old',
                                 'counts': {'CRITICAL': 1, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0}, 'eosl': True}
                    project = {'name': 'site', 'publish': {'image': 'ghcr.io/test/site:latest'}}
                    with mock.patch.object(app, 'prepare_publication', return_value=('ticket', project, candidate)), \
                         mock.patch.object(app, 'confirm_publication', return_value='operation') as confirm:
                        preview = request('POST', prefix + '/execute/async', {'script': """
                          const done = arguments[arguments.length - 1];
                          document.querySelector('form[action="/publish-preview"]').requestSubmit();
                          const limit = Date.now() + 5000;
                          function check() {
                            const form = document.querySelector('form[action="/publish"]');
                            if (form) done({valid: form.checkValidity(), text: document.body.textContent});
                            else if (Date.now() > limit) done({error: 'preview did not load'});
                            else setTimeout(check, 50);
                          } check();
                        """, 'args': []})
                        self.assertFalse(preview['valid'])
                        self.assertIn('Nothing has been published yet', preview['text'])
                        confirm.assert_not_called()
                        paused = request('POST', prefix + '/execute/async', {'script': """
                          const done = arguments[arguments.length - 1];
                          window.__previewFetch = 0;
                          const original = window.fetch;
                          window.fetch = (...args) => { window.__previewFetch++; return original(...args); };
                          refreshNodeInventory().then(() => { window.fetch = original; done(window.__previewFetch); });
                        """, 'args': []})
                        self.assertEqual(paused, 0)
                        request('POST', prefix + '/execute/sync', {'script': """
                          const form = document.querySelector('form[action="/publish"]');
                          form.requestSubmit();
                        """, 'args': []})
                        confirm.assert_not_called()
                        request('POST', prefix + '/execute/sync', {'script': """
                          const form = document.querySelector('form[action="/publish"]');
                          form.elements.visibility_confirmed.checked = true; form.requestSubmit();
                        """, 'args': []})
                        deadline = time.monotonic() + 5
                        while not confirm.called:
                            if time.monotonic() > deadline:
                                self.fail('publication confirmation did not reach API')
                            time.sleep(.1)
                        confirm.assert_called_once_with('ticket', True)
                    request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                    request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Object.defineProperty(document, 'hidden', {value: false, configurable: true});
                      const limit = Date.now() + 5000;
                      async function waitForForm() {
                        await refreshNodeInventory();
                        if (document.querySelector('form[action=\"/source-check\"]')) done(true);
                        else if (Date.now() > limit) done(false);
                        else setTimeout(waitForForm, 100);
                      } waitForForm();
                    """, 'args': []})
                    with mock.patch.object(app, 'start_project_operation', return_value='op') as operation:
                        request('POST', prefix + '/execute/sync', {'script': "document.querySelector('form[action=\"/source-check\"]').requestSubmit()", 'args': []})
                        deadline = time.monotonic() + 5
                        while not operation.called:
                            if time.monotonic() > deadline:
                                self.fail('source check did not reach API')
                            time.sleep(.1)
                        operation.assert_called_once_with('site', 'source')
                    request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                    request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      Object.defineProperty(document, 'hidden', {value: false, configurable: true});
                      const limit = Date.now() + 5000;
                      async function waitForForm() {
                        await refreshNodeInventory();
                        if (document.querySelector('.stack-check')) done(true);
                        else if (Date.now() > limit) done(false);
                        else setTimeout(waitForForm, 100);
                      } waitForForm();
                    """, 'args': []})
                    with mock.patch('core.core_operations.start_node_check', return_value='op') as node_check:
                        request('POST', prefix + '/execute/sync', {'script': "document.querySelector('.stack-check input[value=\"stack\"]').form.requestSubmit()", 'args': []})
                        deadline = time.monotonic() + 5
                        while not node_check.called:
                            if time.monotonic() > deadline:
                                self.fail('stack check did not reach API')
                            time.sleep(.1)
                        self.assertEqual(node_check.call_args.args[-1], 'stack')
                    def load_form(selector):
                        request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                        ready = request('POST', prefix + '/execute/async', {'script': """
                          const selector = arguments[0], done = arguments[arguments.length - 1];
                          Object.defineProperty(document, 'hidden', {value: false, configurable: true});
                          const limit = Date.now() + 5000;
                          async function waitForForm() {
                            await refreshNodeInventory();
                            if (document.querySelector(selector)) done(true);
                            else if (Date.now() > limit) done(false);
                            else setTimeout(waitForForm, 100);
                          } waitForForm();
                        """, 'args': [selector]})
                        self.assertTrue(ready, selector)

                    for path, kind in (('/build', 'build'), ('/trivy-check', 'image'), ('/renovate', 'renovate')):
                        with self.subTest(operation=kind):
                            selector = f'form[action="{path}"]'
                            load_form(selector)
                            with mock.patch.object(app, 'start_project_operation', return_value='op') as operation:
                                request('POST', prefix + '/execute/sync', {'script': 'document.querySelector(arguments[0]).requestSubmit()', 'args': [selector]})
                                deadline = time.monotonic() + 5
                                while not operation.called:
                                    if time.monotonic() > deadline:
                                        self.fail(f'{kind} did not reach API')
                                    time.sleep(.1)
                                operation.assert_called_once_with('site', kind)
                    load_form('form[action="/build"]')
                    with mock.patch.object(app, 'start_project_operation', side_effect=core_operations.OperationError('operation_in_progress')):
                        rejected = request('POST', prefix + '/execute/async', {'script': """
                          const done = arguments[arguments.length - 1];
                          const form = document.querySelector('form[action="/build"]');
                          window.alert = message => setTimeout(() => done({message, disabled: form.querySelector('button').disabled}), 0);
                          form.requestSubmit();
                        """, 'args': []})
                    self.assertIn('already in progress', rejected['message'])
                    self.assertFalse(rejected['disabled'])
                    load_form('#node-grid > .bar form[action="/node-check"]')
                    with mock.patch('core.core_operations.start_node_check', return_value='op') as node_check:
                        request('POST', prefix + '/execute/sync', {'script': 'document.querySelector(arguments[0]).requestSubmit()', 'args': ['#node-grid > .bar form[action="/node-check"]']})
                        deadline = time.monotonic() + 5
                        while not node_check.called:
                            if time.monotonic() > deadline:
                                self.fail('global node check did not reach API')
                            time.sleep(.1)
                        self.assertIsNone(node_check.call_args.args[-1])
                    load_form('form[action="/check"]')
                    with mock.patch('core.core_operations.start_all_project_checks', return_value='op') as check_all:
                        request('POST', prefix + '/execute/sync', {'script': 'document.querySelector(arguments[0]).requestSubmit()', 'args': ['form[action="/check"]']})
                        deadline = time.monotonic() + 5
                        while not check_all.called:
                            if time.monotonic() > deadline:
                                self.fail('global project check did not reach API')
                            time.sleep(.1)
                        check_all.assert_called_once()
                    load_form('form[action="/credentials"]')
                    with mock.patch.object(app, 'save_credential') as save:
                        request('POST', prefix + '/execute/sync', {'script': """
                          const form = document.querySelector('form[action="/credentials"]');
                          form.elements.credential.value = 'test'; form.elements.username.value = 'user';
                          form.elements.token.value = 'test-token'; form.requestSubmit();
                        """, 'args': []})
                        deadline = time.monotonic() + 5
                        while not save.called:
                            if time.monotonic() > deadline:
                                self.fail('credential form did not reach API')
                            time.sleep(.1)
                        save.assert_called_once_with('test', 'user', 'test-token')
                    request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                    deadline = time.monotonic() + 5
                    while not request('POST', prefix + '/execute/sync', {'script': "return !document.querySelector('textarea').disabled", 'args': []}):
                        if time.monotonic() > deadline:
                            self.fail('configuration did not load')
                        time.sleep(.1)
                    original_config = (root / 'config.yaml').read_text()
                    invalid = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      window.dashboardMessages = {...window.dashboardMessages,
                        '{project}: invalid image reference.': 'Immagine non valida per {project}.'};
                      window.alert = message => setTimeout(() => done(message), 0);
                      const form = document.querySelector('form[action="/config"]');
                      form.elements.config.value = 'projects:\\n  - name: site\\n    source: {type: directory, path: site}\\n    image: "bad space"\\n';
                      form.requestSubmit();
                    """, 'args': []})
                    self.assertIn('Immagine non valida per site.', invalid)
                    self.assertEqual((root / 'config.yaml').read_text(), original_config)
                    request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1]; loadShellTranslations().then(() => done(true));
                    """, 'args': []})
                    config_path = root / 'config.yaml'
                    config_path.write_text(config_path.read_text() + '# external edit\n')
                    conflict = request('POST', prefix + '/execute/async', {'script': """
                      const done = arguments[arguments.length - 1];
                      window.alert = message => done(message);
                      const form = document.querySelector('form[action="/config"]');
                      form.elements.config.value = 'projects: []\\n# conflicting edit\\n';
                      form.requestSubmit();
                    """, 'args': []})
                    self.assertIn('configuration changed', conflict.lower())
                    self.assertIn('external edit', config_path.read_text())
                    self.assertNotIn('conflicting edit', config_path.read_text())
                    request('POST', prefix + '/url', {'url': f'http://127.0.0.1:{server.server_port}/'})
                    deadline = time.monotonic() + 5
                    while not request('POST', prefix + '/execute/sync', {'script': "return !document.querySelector('textarea').disabled", 'args': []}):
                        if time.monotonic() > deadline:
                            self.fail('configuration did not reload')
                        time.sleep(.1)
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
                    element_key = 'element-6066-11e4-a52e-4f735466cecf'
                    field = request('POST', prefix + '/element', {'using': 'css selector', 'value': 'form[action="/config"] textarea'})[element_key]
                    request('POST', prefix + '/element/' + field + '/clear', {})
                    request('POST', prefix + '/element/' + field + '/value', {'text': 'projects: []\n# no script\n'})
                    button = request('POST', prefix + '/element', {'using': 'css selector', 'value': 'form[action="/config"] button'})[element_key]
                    request('POST', prefix + '/element/' + button + '/click', {})
                    self.assertIn('no script', (root / 'config.yaml').read_text())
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
