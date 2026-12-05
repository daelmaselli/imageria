import gettext
from pathlib import Path
import unittest
from unittest import mock

from dashboard import dashboard_i18n

class DashboardTranslationTest(unittest.TestCase):
    def test_english_and_missing_catalog_fall_back_to_original(self):
        for language in (None, 'en', 'missing-language'):
            with self.subTest(language=language):
                self.assertEqual(dashboard_i18n.load_catalog(language).gettext('Projects'), 'Projects')

    def test_requested_language_is_used_for_catalog_lookup(self):
        with mock.patch.object(gettext, 'translation', return_value=mock.sentinel.catalog) as lookup:
            self.assertIs(dashboard_i18n.load_catalog('it'), mock.sentinel.catalog)
        self.assertEqual(lookup.call_args.kwargs['languages'], ['it'])
        self.assertEqual(lookup.call_args.kwargs['localedir'], Path(__file__).resolve().parent.parent / 'locale')
        self.assertTrue(lookup.call_args.kwargs['fallback'])

    def test_shell_messages_use_the_selected_catalog(self):
        with mock.patch.object(dashboard_i18n, 'tr', side_effect=lambda text: 'translated:' + text):
            messages = dashboard_i18n.shell_messages()
        self.assertEqual(messages['Projects'], 'translated:Projects')
        self.assertIn('Save configuration', messages)
