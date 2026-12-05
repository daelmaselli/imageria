import unittest

from dashboard import dashboard_publication


class PublicationPageTest(unittest.TestCase):
    def test_preview_escapes_values_and_requires_visibility_confirmation(self):
        page = dashboard_publication.render('ticket"<', {'name': '<project>', 'publish': {'image': 'registry/image:tag'}}, {'image': '<candidate>', 'image_id': 'sha256:abc', 'revision': 'rev', 'counts': {'CRITICAL': 1}, 'eosl': False}, 'csrf').decode()
        self.assertIn('&lt;project&gt;', page)
        self.assertIn('&lt;candidate&gt;', page)
        self.assertNotIn('<candidate>', page)
        self.assertIn('ticket&quot;&lt;', page)
        self.assertIn('name="visibility_confirmed"', page)
        self.assertIn('required', page)
        self.assertIn('/dashboard-actions.js', page)
