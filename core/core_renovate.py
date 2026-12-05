"""Read-only Renovate execution for Dockerfiles."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from core import core_analysis


def renovate_dockerfile(content, filename):
    result = subprocess.run([
            "docker", "run", "--rm", "-i", "--user", "0:0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "128", "--memory", "1g", "-e", "LOG_LEVEL=debug", "-e", "LOG_FORMAT=json",
            "-e", "RENOVATE_ENABLED_MANAGERS=dockerfile", "--entrypoint", "sh", "renovate/renovate:44.263.6", "-c",
            "mkdir -p /tmp/imageria && cat > /tmp/imageria/Dockerfile && cd /tmp/imageria && exec renovate --platform=local --dry-run=lookup"
        ], input=content, capture_output=True, timeout=900)
    if result.returncode:
        raise ValueError("Renovate could not complete the check; verify image availability, network and registry access.")
    return core_analysis.parse_renovate_output(result.stdout.decode("utf-8", errors="replace"), content.decode("utf-8"), filename)




def run_renovate(project, *, data, projects_root, db, active, directory_hash, renovate_dockerfile, lock, log, release_lock=True):
    name = project["name"]
    active(name, "renovate", True)
    revision = None
    try:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO renovate_checks VALUES (?, 'running', NULL, ?, NULL, ?)", (name, "Analysis in progress", time.time()))
        build_dir = data / "builds"
        build_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="renovate-source-", dir=build_dir) as tmp:
            src = project["source"]
            if src["type"] == "directory":
                root = (projects_root / src["path"]).resolve()
                if not root.is_relative_to(projects_root.resolve()):
                    raise ValueError("Directory is outside the projects root.")
                revision = directory_hash(root)
            else:
                root = Path(tmp) / "source"
                env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME="/nonexistent")
                subprocess.run(["git", "clone", "--depth", "1", "--single-branch", "--branch", src.get("branch", "main"), "--", src["url"], str(root)], env=env, check=True, capture_output=True, timeout=300)
                revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True, timeout=30).stdout.strip()
            dockerfile = (root / project.get("build", {}).get("dockerfile", "Dockerfile")).resolve()
            if not dockerfile.is_relative_to(root.resolve()) or not dockerfile.is_file() or dockerfile.stat().st_size > 1048576:
                raise ValueError("Dockerfile not found or too large.")
            content = dockerfile.read_bytes()
            if src["type"] == "directory" and directory_hash(root) != revision:
                raise ValueError("Source changed while reading; retry.")
        log.info("%s: checking Dockerfile with Renovate in an isolated copy", name)
        proposals, warnings = renovate_dockerfile(content, project.get("build", {}).get("dockerfile", "Dockerfile"))
        partial = bool(warnings)
        details = ("Partial analysis:\n" + "\n".join(warnings)) if partial else "Dockerfile analysis complete; proposals only, no files modified."
        with db() as con:
            con.execute("INSERT OR REPLACE INTO renovate_checks VALUES (?, ?, ?, ?, ?, ?)", (name, "partial" if partial else "complete", json.dumps(proposals), details, revision, time.time()))
        log.info("%s: Renovate complete, %d proposals%s", name, len(proposals), " (partial)" if partial else "")
        return True
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        log.warning("%s: Renovate check failed (%s)", name, type(exc).__name__)
        with db() as con:
            con.execute("INSERT OR REPLACE INTO renovate_checks VALUES (?, 'error', NULL, ?, ?, ?)", (name, str(exc) if isinstance(exc, ValueError) else "Renovate analysis failed; check network and Docker.", revision, time.time()))
        return False
    finally:
        active(name, "renovate", False)
        if release_lock:
            lock.release()


