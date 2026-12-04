"""Configuration updates shared by presentation and API layers."""
import hashlib
import os


class ConfigurationConflict(Exception):
    pass


def revision(raw):
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def read_locked(lock, read):
    with lock:
        raw = read()
    return {"content": raw, "revision": revision(raw)}


def save_locked(raw, expected_revision, validate, lock, read, path):
    validate(raw)
    with lock:
        if revision(read()) != expected_revision:
            raise ConfigurationConflict()
        temp = path.with_suffix(".tmp")
        temp.write_text(raw, encoding="utf-8")
        os.replace(temp, path)
