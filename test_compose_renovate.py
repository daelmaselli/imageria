import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app
import compose_renovate as cr
import node_inventory as node


def report(deps, warnings=False):
    messages = []
    if warnings:
        messages.append({'level': 40, 'msg': 'warning containing secret-not-visible'})
    messages.append({'msg': 'packageFiles with updates', 'config': {'docker-compose': [{'deps': deps}]}})
    return '\n'.join(json.dumps(m) for m in messages)


def dep(image, current, updates=None, **kw):
    return {'replaceString': image, 'currentValue': current, 'updates': updates or [], **kw}


class ComposeRenovateTest(unittest.TestCase):
    def test_extracts_updates_and_marks_partial_without_leaking_warning(self):
        output = report([dep('alpine:3.17', '3.17', [{'newValue': '3.25', 'updateType': 'minor'}]), dep('nginx:latest', 'latest', skipReason='invalid-value')], warnings=True)
        result = cr.parse_output(output, ['alpine:3.17', 'nginx:latest'])
        self.assertEqual(result['alpine:3.17']['updates'][0]['new'], 'alpine:3.25')
        self.assertEqual(result['alpine:3.17']['state'], 'partial')
        self.assertEqual(result['nginx:latest']['state'], 'partial')
        self.assertNotIn('secret-not-visible', str(result))

    def test_missing_result_and_ambiguous_proposal_never_green(self):
        output = report([dep('alpine:3.17', '3.17', [{'newValue': '4;evil'}])])
        result = cr.parse_output(output, ['alpine:3.17', 'missing:1'])
        self.assertEqual(result['alpine:3.17']['state'], 'partial')
        self.assertEqual(result['missing:1']['state'], 'unknown')
        with self.assertRaises(ValueError):
            cr.parse_output('{"msg":"unknown"}', ['alpine:3.17'])

    def test_only_synthetic_images_are_sent_to_isolated_renovate(self):
        output = report([dep('alpine:3.17', '3.17')]).encode()
        with mock.patch.object(cr.subprocess, 'run', return_value=mock.Mock(returncode=0, stdout=output)) as run:
            result = cr.renovate_images(['alpine:3.17'])
        call = run.call_args
        self.assertEqual(result['alpine:3.17']['state'], 'complete')
        self.assertIn(b'alpine:3.17', call.kwargs['input'])
        self.assertNotIn(b'PASSWORD', call.kwargs['input'])
        self.assertNotIn('/var/run/docker.sock', call.args[0])
        self.assertIn('RENOVATE_ENABLED_MANAGERS=docker-compose', call.args[0])

    def make_stack(self, root, contents):
        paths = []
        for n, content in enumerate(contents):
            path = root / ('compose.yaml' if n == 0 else f'override{n}.yaml')
            path.write_text(content)
            paths.append(path)
        return [{'id': 'id', 'project': 'p', 'service': 'web', 'reference': 'alpine:3.17', 'compose_dir': str(root), 'compose_files': ','.join(map(str, paths))}], paths

    def test_override_proposals_use_only_effective_service_and_original_stays_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            items, files = self.make_stack(root, ['services:\n  web:\n    image: alpine:3.16\n    environment:\n      PASSWORD: private-value\n', 'services:\n  web:\n    image: alpine:3.17\n'])
            original = [p.read_bytes() for p in files]
            config = {'services': {'web': {'image': 'alpine:3.17'}}}
            output = report([dep('alpine:3.17', '3.17', [{'newValue': '3.25'}])]).encode()
            def run(args, **kw):
                if args[:2] == ['docker', 'compose']:
                    return mock.Mock(stdout=json.dumps(config), returncode=0)
                self.assertNotIn(b'private-value', kw['input'])
                return mock.Mock(stdout=output, returncode=0)
            with mock.patch.dict(cr.os.environ, {'IMAGERIA_STACKS_ROOT': str(root)}), mock.patch.object(cr.subprocess, 'run', side_effect=run):
                results = cr.check_stack(items)
            self.assertEqual(results['id']['state'], 'updates')
            self.assertEqual(results['id']['file'], 'override1.yaml')
            self.assertEqual(results['id']['updates'][0]['new'], 'alpine:3.25')
            self.assertTrue(results['id']['running_matches'])
            self.assertEqual([p.read_bytes() for p in files], original)
            self.assertNotIn('private-value', json.dumps(results))

    def test_variables_includes_and_file_changes_are_not_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            items, paths = self.make_stack(root, ['services:\n  web:\n    image: ${IMAGE}\n'])
            config = {'services': {'web': {'image': 'alpine:3.17'}}}
            with mock.patch.dict(cr.os.environ, {'IMAGERIA_STACKS_ROOT': str(root)}), mock.patch.object(cr.subprocess, 'run', return_value=mock.Mock(stdout=json.dumps(config))):
                results = cr.check_stack(items, runner=mock.Mock())
            self.assertEqual(results['id']['state'], 'unknown')
            paths[0].write_text('include: [base.yaml]\nservices:\n  web:\n    image: alpine:3.17\n')
            with mock.patch.dict(cr.os.environ, {'IMAGERIA_STACKS_ROOT': str(root)}), mock.patch.object(cr.subprocess, 'run', return_value=mock.Mock(stdout=json.dumps(config))):
                self.assertEqual(cr.check_stack(items, runner=mock.Mock())['id']['state'], 'unknown')
            paths[0].write_text('services:\n  web:\n    image: alpine:3.17\n')
            def edit(_):
                paths[0].write_text('services:\n  web:\n    image: alpine:3.18\n')
                return {'alpine:3.17': {'state': 'complete', 'updates': [], 'warnings': []}}
            with mock.patch.dict(cr.os.environ, {'IMAGERIA_STACKS_ROOT': str(root)}), mock.patch.object(cr.subprocess, 'run', return_value=mock.Mock(stdout=json.dumps(config))):
                self.assertEqual(cr.check_stack(items, runner=edit)['id']['state'], 'unknown')

    def test_replicas_do_not_inherit_the_wrong_running_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            items, files = self.make_stack(root, ['services:\n  web:\n    image: alpine:3.17\n'])
            items.append(dict(items[0], id='replica', reference='alpine:3.16'))
            config = {'services': {'web': {'image': 'alpine:3.17'}}}
            runner = mock.Mock(return_value={'alpine:3.17': {'state': 'complete', 'updates': [], 'warnings': []}})
            with mock.patch.dict(cr.os.environ, {'IMAGERIA_STACKS_ROOT': str(root)}), mock.patch.object(cr.subprocess, 'run', return_value=mock.Mock(stdout=json.dumps(config))):
                results = cr.check_stack(items, runner=runner)
            self.assertEqual(results['id']['state'], 'complete')
            self.assertEqual(results['id']['warnings'], [])
            self.assertEqual(results['replica']['state'], 'partial')
            self.assertIn('non coincide', results['replica']['warnings'][0])
            runner.assert_called_once_with(['alpine:3.17'])

    def test_stack_worker_records_remote_tag_result_without_touching_local_build(self):
        import base_inspection
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            shared = {'project': 'p', 'compose_dir': '/unavailable', 'compose_files': '/unavailable/compose.yaml', 'image_id': 'sha256:' + 'a' * 64, 'os': 'linux', 'arch': 'amd64', 'variant': '', 'repo_digests': []}
            remote = dict(shared, id='remote', service='web', name='web', reference='alpine:3.17')
            local = dict(shared, id='local', service='php', name='php', reference='local:latest')
            def origin(item): return 'remote' if item['id'] == 'remote' else 'local'
            proposed = {'remote': {'state': 'updates', 'file': 'compose.yaml', 'configured': 'alpine:3.17', 'updates': [{'old': 'alpine:3.17', 'new': 'alpine:3.25'}]}}
            with mock.patch.object(node, 'inventory', return_value=[remote, local]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'unknown'}), mock.patch.object(base_inspection, 'docker_origin', side_effect=origin), mock.patch.object(base_inspection, 'inspect_local_base', return_value={'state': 'unknown'}), mock.patch.object(node, 'compare_registry', return_value={'state': 'ok'}), mock.patch.object(cr, 'check_stack', return_value=proposed) as check:
                node.perform(app.db, mock.Mock(return_value=([], '', '', None)), stack='p')
            self.assertEqual([x['id'] for x in check.call_args.args[0]], ['remote'])
            with app.db() as con:
                records = {row[0]: json.loads(row[1]) for row in con.execute('SELECT id,data FROM node_containers')}
            self.assertEqual(records['remote']['compose_tag']['state'], 'updates')
            self.assertEqual(records['local']['compose_tag']['state'], 'not_applicable')

    def test_image_reference_cannot_include_embedded_credentials(self):
        self.assertFalse(cr.valid_image('user:secret@registry.example/image:1'))
        self.assertTrue(cr.valid_image('registry.example/image:1@sha256:' + 'a' * 64))

    def test_proposal_rendered_and_complete_clean_can_be_green(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            item = {'id': 'id', 'project': 'p', 'service': 'web', 'name': 'web', 'reference': 'alpine:3.17', 'image_id': 'sha256:' + 'a' * 64, 'source': {'kind': 'remote'}, 'registry': {'state': 'ok', 'version': 2}, 'scan': {'state': 'complete', 'counts': {}, 'eosl': False}, 'compose_tag': {'state': 'updates', 'file': 'compose.yaml', 'configured': 'alpine:3.17', 'updates': [{'old': 'alpine:3.17', 'new': 'alpine:3.25', 'kind': 'minor'}]}}
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', ('id', json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('Aggiornamento disponibile', page)
            self.assertIn('Modifiche proposte — non applicate', page)
            self.assertIn('alpine:3.25', page)
            item['compose_tag'] = {'state': 'complete', 'updates': []}
            with app.db() as con:
                con.execute('UPDATE node_containers SET data=? WHERE id=?', (json.dumps(item), 'id'))
            self.assertIn('status-dot ok', app.render_node(set()))


if __name__ == '__main__':
    unittest.main()
