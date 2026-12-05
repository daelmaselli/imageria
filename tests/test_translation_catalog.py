"""Keep the gettext template aligned with explicitly registered messages."""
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
