"""Check representative live responses against the published API schemas."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings

from api import api
import app


class ApiContractTest(unittest.TestCase):
    def test_project_and_inventory_responses_match_openapi(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest('jsonschema is unavailable')
        document = json.loads((Path(__file__).resolve().parent.parent / 'schema' / 'openapi.json').read_text())
        # OpenAPI 3.0's nullable extension predates JSON Schema's null type.
        def to_json_schema(value):
            if isinstance(value, dict):
                result = {key: to_json_schema(item) for key, item in value.items() if key != 'nullable'}
                if value.get('nullable') and isinstance(result.get('type'), str):
                    result['type'] = [result['type'], 'null']
                return result
            if isinstance(value, list):
                return [to_json_schema(item) for item in value]
            return value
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
