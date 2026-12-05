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
                'Save configuration', 'GHCR credentials', 'Save credential')
    return {message: tr(message) for message in messages}
