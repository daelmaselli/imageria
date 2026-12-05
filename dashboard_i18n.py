"""Dashboard message lookup. English is used when no catalog is available."""
import gettext
import os
from pathlib import Path


def load_catalog(language=None):
    """Load a selected catalog, falling back to the original English messages."""
    return gettext.translation('imageria', localedir=Path(__file__).with_name('locale'),
                               languages=[language or 'en'], fallback=True)


_catalog = load_catalog(os.environ.get('IMAGERIA_LANGUAGE'))


def tr(message):
    return _catalog.gettext(message)


def shell_messages():
    """Catalog entries currently used by the dashboard shell."""
    messages = ('Your container image workshop', 'PROTOTYPE', 'Projects',
                'Check all sources and public images', 'Configuration',
                'Save configuration', 'GHCR credentials', 'Save credential',
                'Invalid publication preview.', 'Before publication', 'Nothing has been published yet.',
                'Project', 'Destination', 'Scanned image', 'Image ID', 'Source revision', 'Trivy results',
                'The operating system is out of support; the scan may be incomplete.',
                'The operating system is supported according to Trivy.',
                'Operating system support could not be determined.',
                'GHCR visibility is not verified: the package may be public or private. Check its settings on GitHub before continuing. Publishing can update the remote tag.',
                'I checked the package visibility and want to continue.', 'Publish to GHCR', 'Cancel', 'Confirm publication',
                'The configuration changed. Reload the page before saving.', 'Another operation is already in progress.',
                'The project or its build configuration was not found.', 'The stack is not in the inventory. Run a full inventory first.',
                'No image is available for this scan.', 'The configuration is unavailable or invalid.',
                'The server could not complete the request.', 'The request could not be completed: ',
                'In progress', 'Pending', 'Error', 'Build needed', 'Changes available', 'Attention',
                'OK', 'Not configured', 'Scan complete', 'Out of support', 'Update needed',
                'Configuration changed', 'Remote state unknown', 'Source state unknown', 'Interrupted',
                'Complete', 'Partial', 'Check source', 'Check with Renovate', 'Build the new version',
                'Scan with Trivy', 'Review before push', 'Analyzes without modifying files.',
                'Checks the image; does not publish.', 'Does not publish: opens a preview only.',
                'Update available', 'System out of support', 'Essential checks incomplete', 'Up to date',
                'Check in progress', 'Check incomplete', 'Action available', 'No update detected',
                'No action identified', 'Unverified', 'Current image', 'Not applicable',
                'No update suggested', 'Update suggested', 'Partial analysis')
    return {message: tr(message) for message in messages}
