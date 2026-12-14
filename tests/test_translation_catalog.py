"""Keep the gettext template aligned with explicitly registered messages."""
import gettext
import io
import unittest

from tools import extract_translations


class TranslationCatalogTest(unittest.TestCase):
    def test_template_matches_registered_messages(self):
        entries = extract_translations.messages()
        extract_translations.validate(entries)
        actual = (extract_translations.ROOT / 'locale' / 'imageria.pot').read_text(encoding='utf-8')
        self.assertEqual(actual, extract_translations.template(entries))
        self.assertIn('msgid "Confirm publication"', actual)

    def test_missing_registered_message_is_reported(self):
        entries = extract_translations.messages()
        with self.assertRaisesRegex(ValueError, 'Projects'):
            extract_translations.validate([entry for entry in entries if entry != 'Projects'])

    def test_shell_audit_detects_unmarked_text_but_ignores_brand_and_code(self):
        html = '<h1>Imageria</h1><p>Untranslated label</p><code>data/projects</code>'
        self.assertEqual(extract_translations.unmarked_shell_text(html), ['Untranslated label'])
        self.assertEqual(extract_translations.unmarked_shell_text('<p data-i18n="Ready">Ready</p>'), [])

    def test_view_audit_detects_unmarked_text_but_ignores_acronyms(self):
        self.assertEqual(extract_translations.unmarked_view_text('<p>Untranslated text</p>'), ['Untranslated text'])
        self.assertEqual(extract_translations.unmarked_view_text('<span>CVE</span>'), [])

    def test_view_audit_detects_unregistered_prose_and_ignores_registered_text(self):
        source = "const label = 'A new label'; const detail = 'Run the check again to see causes and available previews.';"
        self.assertEqual(extract_translations.unregistered_view_literals(source, set()), ['A new label', 'Run the check again to see causes and available previews.'])
        self.assertEqual(extract_translations.unregistered_view_literals(source, {'A new label', 'Run the check again to see causes and available previews.'}), [])

    def test_generated_template_can_compile_into_gettext_catalog(self):
        try:
            from babel.messages.mofile import write_mo
            from babel.messages.pofile import read_po
        except ImportError:
            self.skipTest('Babel is unavailable')
        pot = extract_translations.ROOT / 'locale' / 'imageria.pot'
        with pot.open('rb') as source:
            catalog = read_po(source)
        self.assertEqual(len(catalog), len(extract_translations.messages()))
        catalog['Projects'].string = 'Progetti'
        compiled = io.BytesIO()
        write_mo(compiled, catalog)
        compiled.seek(0)
        self.assertEqual(gettext.GNUTranslations(compiled).gettext('Projects'), 'Progetti')
