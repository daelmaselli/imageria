"""Source fingerprinting independent of the HTTP layer."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import time


def directory_hash(root):
    if not root.is_dir():
        raise ValueError("Source directory not found.")
    digest = hashlib.sha256()
    def fail(exc):
        raise exc
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        relative_dir = Path(directory).relative_to(root).as_posix().encode()
        digest.update(b"d" + len(relative_dir).to_bytes(8, "big") + relative_dir + stat.S_IMODE(Path(directory).stat().st_mode).to_bytes(4, "big"))
        if any((Path(directory) / d).is_symlink() for d in dirs):
            raise ValueError("Source contains symbolic links; checking is unsupported.")
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError("Source contains symbolic links; checking is unsupported.")
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix().encode()
            digest.update(b"f" + len(relative).to_bytes(8, "big") + relative + stat.S_IMODE(path.stat().st_mode).to_bytes(4, "big"))
            content = hashlib.sha256()
            with path.open("rb") as f:
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    content.update(block)
            digest.update(content.digest())
    return digest.hexdigest()


def fingerprint(project, projects_root):
    src = project["source"]
    if src["type"] == "directory":
        return directory_hash((projects_root / src["path"]).resolve())
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME="/nonexistent")
    result = subprocess.run(["git", "ls-remote", "--exit-code", "--heads", src["url"], "refs/heads/" + src.get("branch", "main")], capture_output=True, text=True, timeout=30, env=env)
    if result.returncode:
        raise ValueError("Unable to read the remote branch; check URL and access.")
    fields = result.stdout.split()
    if not fields or not re.fullmatch(r"[a-fA-F0-9]{40,64}", fields[0]):
        raise ValueError("Invalid Git response.")
    return fields[0]



def run_check(project, db, fingerprint, log):
    name = project["name"]
    source = project["source"]
    if source["type"] == "git_remote":
        log.info("%s: checking remote branch %s (%s)", name, source.get("branch", "main"), source["url"])
    else:
        log.info("%s: checking directory %s", name, source["path"])
    with db() as con:
        row = con.execute("SELECT fingerprint, previous FROM checks WHERE name=?", (name,)).fetchone()
        old = row[0] if row else None
        baseline = row[1] if row else None
        try:
            current, error = fingerprint(project), None
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            current, error = old, str(exc)
        con.execute("INSERT INTO checks VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET fingerprint=excluded.fingerprint, previous=COALESCE(checks.previous, excluded.previous), checked=excluded.checked, error=excluded.error", (name, current, current if not error else None, time.time(), error))
    if error:
        log.warning("%s: check failed: %s", name, error)
    elif baseline is None:
        log.info("%s: first check complete; baseline %s", name, current[:12])
    elif current != baseline:
        log.info("%s: changes detected; baseline %s, current value %s", name, baseline[:12], current[:12])
    else:
        log.info("%s: no changes; value %s", name, current[:12])
    return not bool(error)


