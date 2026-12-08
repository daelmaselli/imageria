import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app
from core import base_inspection as base
from core import node_inventory as node


def digest(c):
    return 'sha256:' + c * 64


class BaseInspectionTest(unittest.TestCase):
    def item(self):
        return {'id': 'container', 'image_id': digest('a'), 'os': 'linux', 'arch': 'amd64', 'variant': ''}

    def attestation(self, material=None, subject=None):
        if material is None:
            material = {'uri': 'pkg:docker/php@8.6-fpm-alpine?platform=linux%2Famd64', 'digest': {'sha256': 'c' * 64}}
        return {'Statement': {'predicateType': 'https://slsa.dev/provenance/v1', 'subject': [{'digest': {'sha256': subject or 'b' * 64}}], 'predicate': {'buildDefinition': {'resolvedDependencies': [material]}}}}

    def test_provenance_matches_container_subject_and_material(self):
        response = {'Image': digest('a'), 'ImageManifestDescriptor': {'digest': digest('b')}}
        with mock.patch.object(base, 'docker_api', side_effect=[response, [self.attestation()]]):
            materials, incomplete = base.provenance(self.item())
        self.assertFalse(incomplete)
        self.assertEqual(materials[0]['reference'], 'docker.io/library/php:8.6-fpm-alpine')
        self.assertEqual(materials[0]['recorded_digest'], digest('c'))
        self.assertEqual(materials[0]['platform'], {'os': 'linux', 'architecture': 'amd64'})

    def test_wrong_subject_or_changed_container_cannot_identify_base(self):
        response = {'Image': digest('a'), 'ImageManifestDescriptor': {'digest': digest('b')}}
        with mock.patch.object(base, 'docker_api', side_effect=[response, [self.attestation(subject='d')]]), self.assertRaises(ValueError):
            base.provenance(self.item())
        response['Image'] = digest('f')
        with mock.patch.object(base, 'docker_api', return_value=response), self.assertRaises(ValueError):
            base.provenance(self.item())

    def test_partial_or_unrecognised_image_material_is_not_green(self):
        statement = self.attestation()
        statement['Statement']['predicate']['buildDefinition']['resolvedDependencies'].append({'uri': 'docker-image://example.org/other@sha256:abc', 'digest': {'sha256': 'd' * 64}})
        response = {'Image': digest('a'), 'ImageManifestDescriptor': {'digest': digest('b')}}
        with mock.patch.object(base, 'docker_api', side_effect=[response, [statement]]):
            materials, incomplete = base.provenance(self.item())
        self.assertTrue(incomplete)
        with mock.patch.object(base, 'provenance', return_value=(materials, incomplete)), mock.patch.object(base, 'compare_material', return_value={'state': 'ok'}):
            result = base.inspect_local_base(self.item())
        self.assertEqual(result['state'], 'unknown')
        self.assertTrue(result['incomplete'])

    def test_v02_materials_and_reject_secrets_in_reference(self):
        statement = self.attestation()['Statement']
        material = statement['predicate']['buildDefinition']['resolvedDependencies'][0]
        statement['predicateType'] = 'https://slsa.dev/provenance/v0.2'
        statement['predicate'] = {'materials': [material]}
        response = {'Image': digest('a'), 'ImageManifestDescriptor': {'digest': digest('b')}}
        with mock.patch.object(base, 'docker_api', side_effect=[response, [{'Statement': statement}]]):
            materials, incomplete = base.provenance(self.item())
        self.assertEqual(len(materials), 1)
        self.assertFalse(incomplete)
        with self.assertRaises(ValueError):
            base.parse_image_material('pkg:docker/php@8?platform=linux%2Famd64&token=secret', {'sha256': 'c' * 64}, {})

    def test_provenance_failure_falls_back_to_probable_layers(self):
        candidate = {'tags': ['php:8'], 'layers': 4, 'image_id': digest('c')}
        with mock.patch.object(base, 'provenance', side_effect=ValueError()), mock.patch.object(base, 'probable_layers', return_value=[candidate]):
            result = base.inspect_local_base(self.item())
        self.assertEqual(result['state'], 'probable')
        self.assertEqual(result['candidates'], [candidate])
        self.assertIn('are not verified', result['detail'])
        with mock.patch.object(base, 'provenance', side_effect=ValueError()), mock.patch.object(base, 'probable_layers', return_value=[]):
            self.assertEqual(base.inspect_local_base(self.item())['state'], 'unknown')

    def test_layer_matching_uses_longest_prefix_and_same_platform(self):
        item = self.item()
        target = {'Id': digest('a'), 'RootFS': {'Layers': ['one', 'two', 'three']}}
        def img(id_, layers, tags, arch='amd64'):
            return {'Id': digest(id_), 'RootFS': {'Layers': layers}, 'RepoTags': tags, 'Os': 'linux', 'Architecture': arch}
        images = [img('b', ['one'], ['alpine:3']), img('c', ['one', 'two'], ['php:8']), img('d', ['one', 'two'], ['wrong:arch'], 'arm64'), img('e', ['one', 'different'], ['not:base'])]
        with mock.patch.object(node, 'docker_json', side_effect=[[target], images]), mock.patch.object(base.subprocess, 'run', return_value=mock.Mock(stdout='a\nb\nc\nd\n')):
            matches = base.probable_layers(item)
        self.assertEqual([x['tags'] for x in matches], [['php:8']])

    def test_current_recorded_digest_and_changed(self):
        material = {'reference': 'docker.io/library/php:8', 'platform': {'os': 'linux', 'architecture': 'amd64'}, 'recorded_digest': digest('a')}
        with mock.patch.object(node, 'inspect_remote', return_value=(b'new', {})), mock.patch.object(node, 'platform_manifest', return_value=(digest('a'), digest('b'), digest('c'))):
            self.assertEqual(base.compare_material(material)['state'], 'ok')
        with mock.patch.object(node, 'inspect_remote', side_effect=[(b'new', {}), (b'old', {})]), mock.patch.object(node, 'platform_manifest', side_effect=[(digest('d'), digest('e'), digest('f')), (digest('a'), digest('b'), digest('c'))]):
            self.assertEqual(base.compare_material(material)['state'], 'changed')
        with mock.patch.object(node, 'inspect_remote', side_effect=OSError()):
            self.assertEqual(base.compare_material(material)['state'], 'unknown')

    def test_from_tag_compares_remote_platform_config_with_local_base_id(self):
        item = self.item()
        with mock.patch.object(node, 'inspect_remote', return_value=(b'manifest', {})), \
             mock.patch.object(node, 'platform_manifest', return_value=(digest('a'), digest('b'), digest('c'))) as platform_manifest, \
             mock.patch.object(node, 'docker_json', return_value=[{'Id': digest('c'), 'Os': 'linux', 'Architecture': 'amd64'}]):
            result = base.compare_from_reference('alpine:edge', item)
        self.assertEqual(result['state'], 'current')
        self.assertEqual(result['remote_config'], digest('c'))
        self.assertEqual(platform_manifest.call_args.args[3], {'os': 'linux', 'arch': 'amd64', 'variant': ''})

        with mock.patch.object(node, 'inspect_remote', return_value=(b'manifest', {})), \
             mock.patch.object(node, 'platform_manifest', return_value=(digest('a'), digest('b'), digest('d'))), \
             mock.patch.object(node, 'docker_json', return_value=[{'Id': digest('c'), 'Os': 'linux', 'Architecture': 'amd64'}]):
            result = base.compare_from_reference('alpine:edge', item)
        self.assertEqual(result['state'], 'pull_required')

    def test_from_tag_with_no_cached_image_will_be_fetched_by_build(self):
        with mock.patch.object(node, 'inspect_remote', return_value=(b'manifest', {})), \
             mock.patch.object(node, 'platform_manifest', return_value=(digest('a'), digest('b'), digest('c'))), \
             mock.patch.object(node, 'docker_json', side_effect=subprocess.CalledProcessError(1, ['docker', 'image', 'inspect'], stderr=b'Error: No such image: alpine:edge')):
            result = base.check_from_references([{'reference': 'alpine:edge'}], self.item())
        self.assertEqual(result['state'], 'current')
        self.assertTrue(result['checks'][0]['local_missing'])

    def test_from_check_preserves_incomplete_reference_even_if_another_is_current(self):
        with mock.patch.object(base, 'compare_from_reference', return_value={'reference': 'alpine:edge', 'state': 'current'}):
            result = base.check_from_references([{'reference': 'alpine:edge'}], self.item(), ['FROM ${BASE} is unresolved.'])
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(len(result['unchecked']), 1)

    def test_only_local_services_trigger_base_check(self):
        item = dict(self.item(), project='p', service='web', name='web', reference='nginx:latest', repo_digests=[])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with mock.patch.object(node, 'inventory', return_value=[item]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'remote'}), mock.patch.object(node, 'compare_registry', return_value={'state': 'unknown'}), mock.patch.object(base, 'inspect_local_base') as inspect:
                node.perform(app.db, mock.Mock(return_value=([], '', '', None)))
                inspect.assert_not_called()
            with mock.patch.object(node, 'inventory', return_value=[item]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'unknown'}), mock.patch.object(node, 'compare_registry', return_value={'state': 'unknown'}), mock.patch.object(base, 'inspect_local_base') as inspect:
                node.perform(app.db, mock.Mock(return_value=([], '', '', None)))
                inspect.assert_not_called()

    def test_build_identity_enables_check_without_compose_files(self):
        item = dict(self.item(), project='p', service='web', name='web', reference='local:latest', repo_digests=[])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with mock.patch.object(node, 'inventory', return_value=[item]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'unknown'}), mock.patch.object(base, 'docker_origin', return_value='local'), mock.patch.object(base, 'inspect_local_base', return_value={'state': 'probable'}) as inspect:
                node.perform(app.db, mock.Mock(return_value=([], '', '', None)))
                inspect.assert_called_once()
            with app.db() as con:
                record = json.loads(con.execute('SELECT data FROM node_containers').fetchone()[0])
            self.assertEqual(record['source']['kind'], 'local')
            self.assertEqual(record['renovate']['state'], 'unknown')
            self.assertEqual(record['base_digest']['state'], 'probable')

    def test_pulled_identity_prevents_local_base_check_even_with_build_config(self):
        item = dict(self.item(), project='p', service='web', name='web', reference='nginx:latest', repo_digests=[])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with mock.patch.object(node, 'inventory', return_value=[item]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'local', 'dockerfile': '/x'}), mock.patch.object(base, 'docker_origin', return_value='remote'), mock.patch.object(base, 'inspect_local_base') as inspect, mock.patch.object(node, 'compare_registry', return_value={'state': 'unknown'}):
                node.perform(app.db, mock.Mock(return_value=([], '', '', None)))
                inspect.assert_not_called()
            with app.db() as con:
                record = json.loads(con.execute('SELECT data FROM node_containers').fetchone()[0])
            self.assertEqual(record['source']['kind'], 'remote')

    def test_docker_identity_is_conservative(self):
        with mock.patch.object(base, 'docker_api', return_value={'Identity': {'Build': [{}]}}):
            self.assertEqual(base.docker_origin(self.item()), 'local')
        with mock.patch.object(base, 'docker_api', return_value={'Identity': {'Pull': [{}]}}):
            self.assertEqual(base.docker_origin(self.item()), 'remote')
        with mock.patch.object(base, 'docker_api', return_value={'Identity': {'Pull': [{}], 'Build': [{}]}}):
            self.assertEqual(base.docker_origin(self.item()), 'unknown')

    def test_dashboard_marks_probable_as_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            item = dict(self.item(), project='p', service='web', name='web', reference='local:latest', source={'kind': 'local'}, registry={'state': 'not_applicable'}, renovate={'state': 'ok'}, base_digest={'state': 'probable', 'detail': 'Solo probabile', 'candidates': [{'tags': ['php:8'], 'layers': 4}]}, scan={'state': 'complete', 'counts': {}, 'eosl': False})
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', ('container', json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('Likely base', page)
            self.assertIn('php:8', page)
            self.assertIn('status-dot pending', page)


if __name__ == '__main__':
    unittest.main()
