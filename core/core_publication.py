"""Candidate identity and publication eligibility checks."""
import hashlib
import json
import os
import subprocess
import tempfile
import time
import re
import secrets

from core import core_operations
from core import core_views


def candidate_for_publish(project, db):
    with db() as con:
        build = con.execute("SELECT state, image, commit_id FROM builds WHERE name=?", (project["name"],)).fetchone()
        candidate = con.execute("SELECT image, image_id, source_revision FROM candidate_ids WHERE name=?", (project["name"],)).fetchone()
        scan = con.execute("SELECT image, counts, findings, error FROM image_checks WHERE name=?", (project["name"],)).fetchone()
        spec = con.execute("SELECT image_id, spec_hash FROM candidate_specs WHERE name=?", (project["name"],)).fetchone()
        life = con.execute("SELECT image, eosl FROM scan_lifecycle WHERE name=?", (project["name"],)).fetchone()
    if not build or build[0] != "ready" or not candidate or not scan or scan[3] or scan[2] is None or build[1] != candidate[0] or build[2] != candidate[2] or scan[0] != candidate[0] or not spec or spec[0] != candidate[1] or spec[1] != build_spec_hash(project):
        raise ValueError("A current candidate with a successful scan is required; rebuild first.")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", candidate[1]):
        raise ValueError("Invalid candidate image ID.")
    return {"image": candidate[0], "image_id": candidate[1], "revision": candidate[2], "counts": json.loads(scan[1]), "eosl": core_views.support_value(life[1]) if life and life[0] == candidate[0] else None}


def already_published(name, destination, image_id, db):
    with db() as con:
        result = con.execute("SELECT 1 FROM publications WHERE name=? AND image=? AND image_id=? AND state='complete'", (name, destination, image_id)).fetchone()
    return result is not None


def build_spec_hash(project):
    spec = {"source": project["source"], "build": project.get("build", {})}
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()




def publish_candidate(project, expected_id, destination, credential, *, db, fingerprint, candidate_for_publish, secrets_dir, data, active, lock, log, release_lock=True):
    """Publish the already scanned immutable image, never build or scan implicitly."""
    name = project["name"]
    try:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO publications VALUES (?, ?, ?, 'running', ?, ?)", (name, destination, expected_id, "Publishing in progress", time.time()))
        if fingerprint(project) != candidate_for_publish(project)["revision"]:
            raise ValueError("The source changed; rebuild and scan again.")
        if candidate_for_publish(project)["image_id"] != expected_id:
            raise ValueError("The candidate changed; confirm again.")
        credential_file = secrets_dir / (credential + ".json")
        if credential_file.is_symlink():
            raise ValueError("Invalid credential.")
        credentials = json.loads(credential_file.read_text(encoding="utf-8"))
        username, token = credentials["username"], credentials["token"]
        with tempfile.TemporaryDirectory(prefix="docker-auth-", dir=data) as docker_config:
            env = dict(os.environ, DOCKER_CONFIG=docker_config)
            subprocess.run(["docker", "login", "ghcr.io", "--username", username, "--password-stdin"], input=token + "\n", text=True, capture_output=True, check=True, timeout=60, env=env)
            subprocess.run(["docker", "tag", expected_id, destination], capture_output=True, check=True, timeout=30, env=env)
            tagged_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", destination], capture_output=True, text=True, check=True, timeout=30, env=env).stdout.strip()
            if tagged_id != expected_id:
                raise ValueError("The local tag does not identify the confirmed candidate.")
            subprocess.run(["docker", "push", destination], capture_output=True, check=True, timeout=1800, env=env)
        with db() as con:
            con.execute("UPDATE publications SET state='complete', details=?, updated=? WHERE name=?", ("Push complete. Verify package visibility on GHCR.", time.time(), name))
        log.info("%s: publication complete to %s", name, destination)
        return True
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError) else "Publication failed; check credentials, network and GHCR permissions."
        log.warning("%s: publication failed (%s)", name, type(exc).__name__)
        with db() as con:
            con.execute("INSERT OR REPLACE INTO publications VALUES (?, ?, ?, 'error', ?, ?)", (name, destination, expected_id, detail, time.time()))
        return False
    finally:
        active(name, "publish", False)
        if release_lock:
            lock.release()




def prepare_publication(name, *, config_lock, validate, read_config, candidate_for_publish, already_published, fingerprint, secrets_dir, ticket_lock, tickets):
    with config_lock:
        projects = validate(read_config())["projects"]
    project = next((p for p in projects if p["name"] == name and p.get("publish")), None)
    if not project:
        raise ValueError("Publication destination is not configured.")
    candidate = candidate_for_publish(project)
    if already_published(project["name"], project["publish"]["image"], candidate["image_id"]):
        raise ValueError("This candidate was already published to this tag; remote status is not verified.")
    if fingerprint(project) != candidate["revision"]:
        raise ValueError("The source changed; rebuild and scan again.")
    credential_file = secrets_dir / (project["publish"]["credential"] + ".json")
    if not credential_file.is_file() or credential_file.is_symlink():
        raise ValueError("GHCR credential not found; save it first.")
    ticket = secrets.token_urlsafe(32)
    with ticket_lock:
        now = time.time()
        for key in list(tickets):
            if tickets[key]["expires"] <= now:
                del tickets[key]
        tickets[ticket] = {"project": project, "candidate": candidate, "expires": now + 600}
    return ticket, project, candidate


def confirm_publication(ticket, visibility_confirmed, *, config_lock, validate, read_config, candidate_for_publish, already_published, ticket_lock, tickets, check_lock, active, db, publish_candidate):
    if not visibility_confirmed:
        raise ValueError("Confirm that package visibility was checked before publishing.")
    with ticket_lock:
        saved = tickets.pop(ticket, None)
    if not saved or saved["expires"] <= time.time():
        raise ValueError("Confirmation expired or already used; review the preview again.")
    with config_lock:
        projects = validate(read_config())["projects"]
    project = next((p for p in projects if p["name"] == saved["project"]["name"]), None)
    if project != saved["project"] or candidate_for_publish(project) != saved["candidate"]:
        raise ValueError("Configuration or candidate changed; review the preview again.")
    if not check_lock.acquire(blocking=False):
        raise ValueError("An operation is already in progress; confirm again.")
    try:
        if already_published(project["name"], project["publish"]["image"], saved["candidate"]["image_id"]):
            raise ValueError("This candidate was already published to this tag.")
        active(project["name"], "publish", True)
        return core_operations.start_locked_publication(db, check_lock, publish_candidate, project, saved["candidate"]["image_id"], project["publish"]["image"], project["publish"]["credential"])
    except Exception:
        active(project["name"], "publish", False)
        check_lock.release()
        raise


