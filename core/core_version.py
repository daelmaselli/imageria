"""Build and release metadata exposed by the API and dashboard."""
import os


def build_info():
    version = os.environ.get("IMAGERIA_VERSION", "0.0.0-dev").strip() or "unknown"
    revision = os.environ.get("IMAGERIA_REVISION", "unknown").strip() or "unknown"
    raw_dirty = os.environ.get("IMAGERIA_DIRTY", "unknown").strip().lower()
    dirty = True if raw_dirty == "true" else False if raw_dirty == "false" else None
    return {"version": version, "revision": revision, "dirty": dirty}
