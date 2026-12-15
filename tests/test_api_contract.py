"""Check representative live responses against the published API schemas."""
import copy
import json
import io
import threading
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings

from api import api
from core import core_configuration, core_operations, core_notifications
import app



def to_json_schema(value):
    """Adapt OpenAPI 3.0 nullable values for JSON Schema validation."""
    if isinstance(value, dict):
        result = {key: to_json_schema(item) for key, item in value.items() if key != 'nullable'}
        if value.get('nullable') and isinstance(result.get('type'), str):
            result['type'] = [result['type'], 'null']
        return result
    if isinstance(value, list):
        return [to_json_schema(item) for item in value]
    return value


class ApiContractTest(unittest.TestCase):
    def test_api_v1_declares_compatibility_policy(self):
        document = json.loads((Path(__file__).resolve().parent.parent / 'schema' / 'openapi.json').read_text())
        self.assertEqual(document['info']['version'], '1.0.0')
        self.assertIn('Breaking changes require a new path version.', document['info']['description'])
        self.assertIn('/api/v1', document['servers'][0]['url'])

    def test_project_and_inventory_responses_match_openapi(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest('jsonschema is unavailable')
        document = json.loads((Path(__file__).resolve().parent.parent / 'schema' / 'openapi.json').read_text())
        schema_doc = to_json_schema(copy.deepcopy(document))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            item = {'id': 'id', 'project': 'site', 'service': 'web', 'name': 'web', 'reference': 'nginx:stable', 'image_id': 'sha256:abc', 'scan': {'state': 'complete', 'counts': {'HIGH': 1}, 'findings': [], 'eosl': False}, 'registry': {'state': 'ok', 'version': 2}}
            item.update({'source': {'kind': 'remote', 'detail': 'pulled'}, 'renovate': {'state': 'partial', 'updates': [], 'warnings': ['incomplete']}, 'compose_tag': {'state': 'updates', 'updates': [{'old': 'nginx:1', 'new': 'nginx:2'}]}, 'candidate_check': {'state': 'complete', 'reference': 'nginx:2', 'platform': 'linux/amd64', 'eosl': False, 'counts': {'HIGH': 1}}, 'base_digest': {'state': 'changed', 'method': 'provenance', 'materials': [{'reference': 'alpine:3', 'state': 'changed', 'recorded_digest': 'sha256:abc', 'pinned': False}], 'candidates': [{'tags': ['alpine:3'], 'layers': 2}]}, 'previous': {'scan': {'state': 'complete', 'counts': {'HIGH': 2}}, 'registry': None, 'compose_tag': {'state': 'partial', 'updates': [{'old': 'nginx:1', 'new': 'nginx:2'}]}, 'checked': 1}, 'compose_files': '/allowed/compose.yml'})
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', ('id', json.dumps(item)))
                con.execute('INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, ?)', ('site', 'nginx:stable', 1, json.dumps({'HIGH': 1}), '[]', None))
                con.execute('INSERT INTO renovate_checks VALUES (?, ?, ?, ?, ?, ?)', ('site', 'partial', json.dumps([{'dependency': 'alpine', 'current': '3', 'new': '4', 'kind': 'major'}]), 'partial', 'rev', 1))
                snapshot = {'build': ['ready', 'image', 'rev', 'built', 1], 'scan': ['image', 1, '{\"HIGH\": 1}', '[]', None], 'trial': None, 'repair': None, 'lifecycle': ['image', 0]}
                con.execute('INSERT INTO last_success VALUES (?, ?)', ('site', json.dumps(snapshot)))
            results = {'Projects': api.list_projects([{'name': 'site'}], app.db), 'Stacks': api.list_stacks(app.db, include_details=True)}
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                resolver = jsonschema.RefResolver.from_schema(schema_doc)
                for name, response in results.items():
                    jsonschema.validate(response, schema_doc['components']['schemas'][name], resolver=resolver)

    def test_all_current_success_responses_match_openapi(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest('jsonschema is unavailable')
        document = json.loads((Path(__file__).resolve().parent.parent / 'schema' / 'openapi.json').read_text())
        schema_doc = to_json_schema(copy.deepcopy(document))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'projects').mkdir()
            config = root / 'config.yaml'
            raw = 'projects: []\n'
            config.write_text(raw)
            candidate = {'image': 'candidate', 'image_id': 'sha256:abc', 'revision': 'rev',
                         'counts': {'HIGH': 1}, 'eosl': False}
            project = {'name': 'site', 'publish': {'image': 'ghcr.io/a/site:tag'}}
            disk_usage = {'state': 'complete', 'image_sizes': {'image-id': {'size_bytes': 400, 'shared_bytes': 100}}, 'categories': [{
                'name': 'Images', 'total_count': 1, 'active_count': 1, 'total_bytes': 400,
                'reclaimable_bytes': 0, 'estimate': False, 'objects_truncated': False,
                'objects': [{'id': 'image-id', 'name': 'app:1', 'size_bytes': 400,
                             'shared_bytes': 100, 'active': True}],
            }]}
            cases = [
                ('GET', '/openapi.json', None, '/openapi.json', 200),
                ('GET', '/status', None, '/status', 200),
                ('GET', '/stacks', None, '/stacks', 200),
                ('GET', '/docker-disk-usage', None, '/docker-disk-usage', 200),
                ('GET', '/projects', None, '/projects', 200),
                ('GET', '/configuration', None, '/configuration', 200),
                ('GET', '/operations', None, '/operations', 200),
                ('GET', '/operations/example', None, '/operations/{id}', 200),
                ('GET', '/notifications', None, '/notifications', 200),
                ('GET', '/schedules', None, '/schedules', 200),
                ('POST', '/node-checks', {}, '/node-checks', 202),
                ('POST', '/project-checks', {}, '/project-checks', 202),
                ('POST', '/project-operations', {'project': 'site', 'operation': 'source'}, '/project-operations', 202),
                ('POST', '/publication-previews', {'project': 'site'}, '/publication-previews', 200),
                ('POST', '/publications', {'ticket': 'ticket', 'visibility_confirmed': True}, '/publications', 202),
                ('POST', '/credentials', {'name': 'registry', 'username': 'user', 'token': 'secret'}, '/credentials', 200),
                ('POST', '/notification-credentials', {'username': 'mailer', 'password': 'secret'}, '/notification-credentials', 200),
                ('POST', '/notification-verify', {}, '/notification-verify', 200),
                ('POST', '/notification-test', {}, '/notification-test', 200),
                ('POST', '/notifications/acknowledgements', {'finding_id': 'a' * 64, 'fingerprint': 'b' * 64, 'acknowledged': True}, '/notifications/acknowledgements', 200),
                ('POST', '/notifications/retry', {'report_id': 'c' * 32}, '/notifications/retry', 202),
                ('POST', '/configuration', {'content': raw, 'revision': core_configuration.revision(raw)}, '/configuration', 200),
            ]
            with mock.patch.multiple(app, DB=root / 'state.db', CONFIG=config, PROJECTS=root / 'projects',
                                     SECRETS_DIR=root / 'secrets', CHECK_LOCK=threading.Lock(), ACTIVE=set()), \
                 mock.patch.object(api, 'docker_disk_usage', return_value=disk_usage), \
                 mock.patch.object(core_operations, 'start_node_check', return_value='op'), \
                 mock.patch.object(core_operations, 'start_all_project_checks', return_value='op'), \
                 mock.patch.object(app, 'start_project_operation', return_value='op'), \
                 mock.patch.object(app, 'prepare_publication', return_value=('ticket', project, candidate)), \
                 mock.patch.object(app, 'confirm_publication', return_value='op'), \
                 mock.patch.object(app, 'save_credential'), \
                 mock.patch.object(app, 'save_notification_credential'), \
                 mock.patch.object(core_notifications, 'send_test'), \
                 mock.patch.object(core_notifications, 'verify_connection'):
                with app.db() as con:
                    con.execute("INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?)", ('example', 'source', 'site', 'finished', 1, 2))
                    con.execute("INSERT INTO notification_findings VALUES (?, ?, ?, 1, NULL, NULL, ?)", ('a' * 64, 'b' * 64, json.dumps({'id': 'a' * 64, 'project': 'site', 'service': 'web', 'action': 'pull', 'images': [], 'reasons': [], 'evidence': []}), 1))
                    con.execute("INSERT INTO notification_outbox VALUES (?, ?, ?, ?, ?, 'failed', 8, ?, ?)", ('c' * 32, 1, 1, '{}', 'report', 1, 'failure'))
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', DeprecationWarning)
                    resolver = jsonschema.RefResolver.from_schema(schema_doc)
                    for method, path, payload, spec_path, expected in cases:
                        with self.subTest(method=method, path=path):
                            handler = object.__new__(app.Handler)
                            handler.path = '/api/v1' + path
                            handler.wfile = io.BytesIO()
                            handler.authenticate = mock.Mock(return_value=True)
                            handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                            body = json.dumps(payload).encode() if payload is not None else b''
                            handler.headers = {'Content-Type': 'application/json', 'Content-Length': str(len(body))}
                            handler.rfile = io.BytesIO(body)
                            getattr(handler, 'do_' + method)()
                            handler.send_response.assert_called_once_with(expected)
                            response = json.loads(handler.wfile.getvalue())
                            schema = schema_doc['paths'][spec_path][method.lower()]['responses'][str(expected)]['content']['application/json']['schema']
                            jsonschema.validate(response, schema, resolver=resolver)

    def test_api_error_responses_match_openapi(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest('jsonschema is unavailable')
        document = json.loads((Path(__file__).resolve().parent.parent / 'schema' / 'openapi.json').read_text())
        schema_doc = to_json_schema(copy.deepcopy(document))
        cases = [
            ('GET', '/operations/missing', None, '/operations/{id}', 404, {}),
            ('GET', '/not-a-route', None, '/operations/{id}', 404, {}),
            ('POST', '/node-checks', {'stack': 5}, '/node-checks', 400, {}),
            ('POST', '/project-checks', {'unexpected': True}, '/project-checks', 400, {}),
            ('POST', '/project-operations', {'project': 5, 'operation': 'source'}, '/project-operations', 400, {}),
            ('POST', '/project-operations', {'project': 'site', 'operation': 'unknown'}, '/project-operations', 400, {}),
            ('POST', '/project-checks', {}, '/project-checks', 403, {'Origin': 'https://other.example', 'Host': 'local.example'}),
            ('POST', '/node-checks', {}, '/node-checks', 409, {}),
        ]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'), \
             mock.patch.object(core_operations, 'start_node_check', side_effect=core_operations.OperationError('operation_in_progress')), \
             mock.patch.object(app, 'start_project_operation', side_effect=core_operations.OperationError('invalid_operation')):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                resolver = jsonschema.RefResolver.from_schema(schema_doc)
                for method, path, payload, spec_path, expected, headers in cases:
                    with self.subTest(method=method, path=path, expected=expected):
                        handler = object.__new__(app.Handler)
                        handler.path, handler.wfile = '/api/v1' + path, io.BytesIO()
                        handler.authenticate = mock.Mock(return_value=True)
                        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                        body = json.dumps(payload).encode() if payload is not None else b''
                        handler.headers = {'Content-Type': 'application/json', 'Content-Length': str(len(body)), **headers}
                        handler.rfile = io.BytesIO(body)
                        getattr(handler, 'do_' + method)()
                        handler.send_response.assert_called_once_with(expected)
                        schema = schema_doc['paths'][spec_path][method.lower()]['responses'][str(expected)]['content']['application/json']['schema']
                        jsonschema.validate(json.loads(handler.wfile.getvalue()), schema, resolver=resolver)
