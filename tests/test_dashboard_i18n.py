import gettext
import struct
import tempfile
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

    def test_real_gettext_catalog_is_loaded_from_locale_directory(self):
        translations = {'': 'Content-Type: text/plain; charset=UTF-8\n', 'Projects': 'Progetti'}
        keys = sorted(translations)
        originals = b''.join(key.encode('utf-8') + b'\0' for key in keys)
        values = b''.join(translations[key].encode('utf-8') + b'\0' for key in keys)
        count = len(keys)
        original_table = 28
        translated_table = original_table + count * 8
        original_data = translated_table + count * 8
        translated_data = original_data + len(originals)
        def entries(strings, offset):
            table = []
            for value in strings:
                encoded = value.encode('utf-8')
                table.append(struct.pack('<II', len(encoded), offset))
                offset += len(encoded) + 1
            return b''.join(table)
        data = (struct.pack('<7I', 0x950412de, 0, count, original_table, translated_table, 0, 0)
                + entries(keys, original_data)
                + entries([translations[key] for key in keys], translated_data)
                + originals + values)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            catalog = root / 'locale' / 'it' / 'LC_MESSAGES' / 'imageria.mo'
            catalog.parent.mkdir(parents=True)
            catalog.write_bytes(data)
            with mock.patch.object(dashboard_i18n, '__file__', str(root / 'dashboard' / 'dashboard_i18n.py')):
                loaded = dashboard_i18n.load_catalog('it')
            self.assertEqual(loaded.gettext('Projects'), 'Progetti')
            self.assertEqual(loaded.gettext('Not translated'), 'Not translated')
            with mock.patch.object(dashboard_i18n, '_catalog', loaded), mock.patch.dict('os.environ', {'IMAGERIA_LANGUAGE': 'it_IT.UTF-8'}):
                result = dashboard_i18n.shell_messages()
            self.assertEqual(result['Projects'], 'Progetti')
            self.assertEqual(result['_language'], 'it-IT')
        with mock.patch.object(dashboard_i18n, '_catalog', gettext.NullTranslations()), mock.patch.dict('os.environ', {'IMAGERIA_LANGUAGE': 'it'}):
            self.assertEqual(dashboard_i18n.shell_messages()['_language'], 'en')
        untranslated = mock.Mock(spec=gettext.GNUTranslations)
        untranslated.gettext.side_effect = lambda message: message
        with mock.patch.object(dashboard_i18n, '_catalog', untranslated), mock.patch.dict('os.environ', {'IMAGERIA_LANGUAGE': 'it'}):
            self.assertEqual(dashboard_i18n.shell_messages()['_language'], 'en')
