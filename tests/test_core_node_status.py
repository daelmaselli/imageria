import unittest

from core.core_node_status import assess


class NodeStatusTest(unittest.TestCase):
    def test_confirmed_pull_takes_precedence_over_unknown_lifecycle(self):
        item = {'actual_origin': 'remote'}
        status = assess(item, {'state': 'changed'}, {'state': 'error'}, {}, {}, {}, False)
        self.assertEqual(status['status'], 'update_available')
        self.assertTrue(status['pull_confirmed'])

    def test_eol_is_red_independent_of_cve_counts(self):
        item = {'actual_origin': 'remote', 'lifecycle': {'state': 'unsupported'}}
        status = assess(item, {'state': 'ok'}, {'state': 'complete', 'eosl': False, 'counts': {}}, {}, {}, {'state': 'complete'})
        self.assertEqual(status['status'], 'end_of_support')

    def test_unverified_or_stale_data_is_not_green(self):
        status = assess({}, {'state': 'unknown'}, {'state': 'complete', 'eosl': False}, {}, {}, {'state': 'unknown'}, True)
        self.assertEqual(status['status'], 'incomplete')
        self.assertTrue(status['origin_unknown'])

    def test_cves_do_not_change_a_supported_current_image(self):
        item = {'actual_origin': 'remote'}
        status = assess(item, {'state': 'ok'}, {'state': 'complete', 'eosl': False, 'counts': {'CRITICAL': 99}}, {}, {}, {'state': 'complete'})
        self.assertEqual(status['status'], 'ok')

    def test_unknown_lifecycle_can_be_green_when_image_freshness_is_verified(self):
        remote = assess(
            {'actual_origin': 'remote', 'image_relation': 'same', 'lifecycle': {'state': 'unknown'}},
            {'state': 'ok'}, {'state': 'error'}, {'kind': 'remote'}, {},
            {'state': 'complete'})
        self.assertEqual(remote['status'], 'ok')

        local = assess(
            {'actual_origin': 'local', 'lifecycle': {'state': 'unknown'},
             'from_pull_check': {'state': 'current'}},
            {'state': 'not_applicable'}, {'state': 'error'}, {'kind': 'local'},
            {'state': 'unknown'}, {'state': 'not_applicable'})
        self.assertEqual(local['status'], 'ok')
        self.assertTrue(local['extra_incomplete'])

    def test_remote_registry_failure_is_gray_and_new_tag_suggestion_is_green(self):
        item = {'actual_origin': 'remote'}
        scan = {'state': 'complete', 'eosl': False}
        status = assess(item, {'state': 'unknown'}, scan, {'kind': 'remote'}, {}, {'state': 'complete'})
        self.assertEqual(status['status'], 'incomplete')

        status = assess(item, {'state': 'ok'}, scan, {'kind': 'remote'}, {},
                        {'state': 'updates', 'updates': [{'old': 'app:1', 'new': 'app:2'}]})
        self.assertEqual(status['status'], 'ok')

        status = assess(item, {'state': 'ok'}, scan, {'kind': 'remote'}, {}, {'state': 'complete'})
        self.assertEqual(status['status'], 'ok')

        # A Renovate failure is an incomplete tag-suggestion check, not a
        # failure of the same-tag pull and runtime lifecycle checks.
        status = assess(item, {'state': 'ok'}, scan, {'kind': 'remote'}, {}, {'state': 'unknown'})
        self.assertEqual(status['status'], 'ok')
        self.assertTrue(status['extra_incomplete'])

        status = assess({**item, 'image_relation': 'different'}, {'state': 'ok'}, scan,
                        {'kind': 'remote'}, {}, {'state': 'unknown'})
        self.assertEqual(status['status'], 'incomplete')

    def test_invalid_support_value_is_not_a_completed_check(self):
        item = {'actual_origin': 'remote'}
        for value in ('false', 0, 1, [], {}):
            with self.subTest(value=value):
                result = assess(item, {'state': 'ok'}, {'state': 'complete', 'eosl': value},
                                {'kind': 'remote'}, {'state': 'unknown'}, {'state': 'complete'})
                self.assertEqual(result['lifecycle_state'], 'unknown')
                self.assertEqual(result['status'], 'ok')

    def test_local_tag_mismatch_does_not_prove_running_image_needs_rebuild(self):
        build_inputs = {'checks': [{'reference': 'php:8', 'state': 'pull_required'}]}
        item = {'actual_origin': 'local', 'from_pull_check': {'state': 'pull_required', **build_inputs},
                'renovate': {'state': 'ok'}}
        scan = {'state': 'complete', 'eosl': False, 'counts': {}}

        status = assess(item, {'state': 'not_applicable'}, scan, {'kind': 'local'},
                        {'state': 'probable', 'method': 'layers'}, {'state': 'not_applicable'})
        self.assertEqual(status['status'], 'incomplete')

        item['from_pull_check'] = {'state': 'pull_required', **build_inputs}
        status = assess(item, {'state': 'not_applicable'}, scan, {'kind': 'local'},
                        {'state': 'ok', 'method': 'provenance'}, {'state': 'not_applicable'})
        self.assertEqual(status['status'], 'ok')

        status = assess(item, {'state': 'not_applicable'}, scan, {'kind': 'local'},
                        {'state': 'changed', 'method': 'provenance'}, {'state': 'not_applicable'})
        self.assertEqual(status['status'], 'update_available')

        item.update(from_pull_check={'state': 'current', **build_inputs},
                    renovate={'state': 'partial', 'updates': [{'dependency': 'php', 'new': '8.6-fpm'}]})
        status = assess(item, {'state': 'not_applicable'}, scan, {'kind': 'local'},
                        {'state': 'ok', 'method': 'provenance'}, {'state': 'not_applicable'})
        self.assertEqual(status['status'], 'ok')
