"""Configuration updates shared by presentation and API layers."""
import hashlib
import os
from pathlib import Path
import re

import yaml
from core import core_notifications
from core import core_scheduler

NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")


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


def validate(raw, projects_root):
    doc = yaml.safe_load(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("projects"), list):
        raise ValueError("Configuration must contain a projects list.")
    core_notifications.validate_config(doc.get("notifications"))
    core_scheduler.validate_config(doc.get("scheduler"))
    names = set()
    for p in doc["projects"]:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not NAME.fullmatch(p["name"]):
            raise ValueError("Each project must have a valid alphanumeric name.")
        if p["name"] in names:
            raise ValueError("Project names must be unique.")
        names.add(p["name"])
        src = p.get("source")
        if not isinstance(src, dict) or src.get("type") not in ("directory", "git_remote"):
            raise ValueError(f'{p["name"]}: source.type must be directory or git_remote.')
        interval = p.get("interval_minutes", 60)
        if type(interval) is not int or not 1 <= interval <= 10080:
            raise ValueError(f'{p["name"]}: interval_minutes must be between 1 and 10080.')
        image = p.get("image")
        if image is not None and (not isinstance(image, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,511}", image)):
            raise ValueError(f'{p["name"]}: invalid image reference.')
        build = p.get("build")
        if build is not None:
            if not isinstance(build, dict):
                raise ValueError(f'{p["name"]}: build must be a mapping.')
            for key, default in (("context", "."), ("dockerfile", "Dockerfile")):
                path = build.get(key, default)
                if not isinstance(path, str) or not path or Path(path).is_absolute() or ".." in Path(path).parts:
                    raise ValueError(f'{p["name"]}: build.{key} must be a relative path without ..')
        publication = p.get("publish")
        if publication is not None:
            if not isinstance(publication, dict) or not re.fullmatch(r"ghcr\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", str(publication.get("image", ""))):
                raise ValueError(f'{p["name"]}: publish.image must be a GHCR reference with an explicit tag.')
            if not isinstance(publication.get("credential"), str) or not NAME.fullmatch(publication["credential"]):
                raise ValueError(f'{p["name"]}: publish.credential must be a valid name.')
        if src["type"] == "directory":
            path = src.get("path")
            if not isinstance(path, str) or not path or not (projects_root / path).resolve().is_relative_to(projects_root.resolve()):
                raise ValueError(f'{p["name"]}: invalid source path.')
        else:
            url, branch = src.get("url"), src.get("branch", "main")
            if not isinstance(url, str) or not re.fullmatch(r"https://[^\s/@:]+(?::[0-9]+)?/[^\s?#]+", url) or "@" in url:
                raise ValueError(f'{p["name"]}: invalid HTTPS Git URL; do not include credentials.')
            if not isinstance(branch, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch) or ".." in branch or branch.endswith("/"):
                raise ValueError(f'{p["name"]}: invalid branch.')
    return doc
