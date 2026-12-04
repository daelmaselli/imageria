"""Dashboard message lookup; English is the default until catalogs are added."""
import gettext
from pathlib import Path


_catalog = gettext.translation('imageria', localedir=Path(__file__).with_name('locale'), languages=['en'], fallback=True)


def tr(message):
    return _catalog.gettext(message)
