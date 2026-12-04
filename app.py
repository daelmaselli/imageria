import hashlib
import sys
import html
import json
import base64
import hmac
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import yaml
import node_inventory
import api
import dashboard_node
import dashboard_publication
import dashboard
import core_operations
import core_configuration
import core_storage
import core_views
import core_analysis
import core_sources
import core_scanning
import core_credentials
import core_renovate
import core_publication
import core_build
import core_trials
import core_workers
import http_transport

DATA = Path(os.environ.get("IMAGERIA_DATA", "/data")).resolve()
CONFIG = DATA / "config.yaml"
PROJECTS = DATA / "projects"
DB = DATA / "state.sqlite3"
PASSWORD_FILE = DATA / "dashboard-password"
SECRETS_DIR = DATA / "secrets"
LOCK = threading.Lock()
CHECK_LOCK = threading.Lock()
ACTIVE_LOCK = threading.Lock()
ACTIVE = set()
PUBLISH_TICKETS = {}
TICKET_LOCK = threading.Lock()
CSRF_KEY = secrets.token_bytes(32)
NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("imageria")


def db():
    return core_storage.database(DB)


def validate(raw):
    return core_configuration.validate(raw, PROJECTS)

def read_config():
    return CONFIG.read_text(encoding="utf-8")


directory_hash = core_sources.directory_hash


def fingerprint(project):
    return core_sources.fingerprint(project, PROJECTS)

def run_check(project):
    return core_sources.run_check(project, db, fingerprint, log)


def set_active(name, check, active):
    with ACTIVE_LOCK:
        if active:
            ACTIVE.add((name, check))
        else:
            ACTIVE.discard((name, check))


def scan_image(image, source, platform=None):
    return core_scanning.scan_image(image, source, DATA / "trivy-cache", platform)


def run_image_check(project, source="remote", scan_ref=None):
    return core_scanning.run_image_check(project, db, scan_image, log, source, scan_ref)


def save_build(name, state, image=None, commit=None, details=""):
    return core_trials.save_build(name, state, image, commit, details, db)


def remember_success(name):
    return core_trials.remember_success(name, db)


compare_findings = core_analysis.compare_findings
propose_os_upgrade = core_analysis.propose_os_upgrade


def verify_proposal(project, image, dockerfile_text, filename, findings):
    return core_trials.verify_proposal(project, image, dockerfile_text, filename, findings,
        db=db, propose_os_upgrade=propose_os_upgrade, scan_image=scan_image,
        compare_findings=compare_findings, data=DATA, log=log)


def reference_scan(project):
    return core_trials.reference_scan(project, db)


def csrf_token():
    return hmac.new(CSRF_KEY, b"imageria-publish-v1", hashlib.sha256).hexdigest()


def save_credential(name, username, token):
    return core_credentials.save_credential(SECRETS_DIR, name, username, token)


def publish_candidate(project, expected_id, destination, credential, release_lock=True):
    return core_publication.publish_candidate(
        project, expected_id, destination, credential, db=db, fingerprint=fingerprint,
        candidate_for_publish=candidate_for_publish, secrets_dir=SECRETS_DIR, data=DATA,
        active=set_active, lock=CHECK_LOCK, log=log, release_lock=release_lock,
    )


def candidate_for_publish(project):
    return core_publication.candidate_for_publish(project, db)


def already_published(name, destination, image_id):
    return core_publication.already_published(name, destination, image_id, db)


build_spec_hash = core_publication.build_spec_hash


renovate_diff = core_analysis.renovate_diff
parse_renovate_output = core_analysis.parse_renovate_output

def renovate_dockerfile(content, filename):
    return core_renovate.renovate_dockerfile(content, filename)


def run_renovate(project, release_lock=True):
    return core_renovate.run_renovate(project, data=DATA, projects_root=PROJECTS, db=db,
                                      active=set_active, directory_hash=directory_hash,
                                      renovate_dockerfile=renovate_dockerfile, lock=CHECK_LOCK,
                                      log=log, release_lock=release_lock)


def build_candidate(project, release_lock=True):
    return core_build.build_candidate(
        project, data=DATA, projects_root=PROJECTS, db=db, active=set_active,
        remember_success=remember_success, reference_scan=reference_scan, save_build=save_build,
        directory_hash=directory_hash, run_image_check=run_image_check, verify_proposal=verify_proposal,
        run_check=run_check, build_spec_hash=build_spec_hash, lock=CHECK_LOCK, log=log,
        release_lock=release_lock,
    )


def check_all(force=False, already_locked=False, release_lock=True):
    return core_workers.check_all(force, already_locked, release_lock, check_lock=CHECK_LOCK,
        config_lock=LOCK, validate=validate, read_config=read_config, db=db, active=set_active,
        run_check=run_check, run_image_check=run_image_check, log=log)


def run_single_check(project, kind, release_lock=True):
    return core_workers.run_single_check(project, kind, release_lock, db=db, active=set_active,
        run_check=run_check, run_image_check=run_image_check, remember_success=remember_success,
        check_lock=CHECK_LOCK, log=log)


def run_node_check(stack=None, release_lock=True):
    return core_workers.run_node_check(stack, release_lock, active=set_active, db=db,
        scan_image=scan_image, renovate_dockerfile=renovate_dockerfile, check_lock=CHECK_LOCK, log=log)


def start_project_operation(name, kind):
    with LOCK:
        projects = validate(read_config())["projects"]
    return core_operations.start_project_operation(projects, name, kind, db, CHECK_LOCK, {
        "source": run_single_check, "image": run_single_check,
        "renovate": run_renovate, "build": build_candidate,
    })


def prepare_publication(name):
    return core_publication.prepare_publication(name, config_lock=LOCK, validate=validate,
        read_config=read_config, candidate_for_publish=candidate_for_publish,
        already_published=already_published, fingerprint=fingerprint, secrets_dir=SECRETS_DIR,
        ticket_lock=TICKET_LOCK, tickets=PUBLISH_TICKETS)


def confirm_publication(ticket, visibility_confirmed):
    return core_publication.confirm_publication(ticket, visibility_confirmed, config_lock=LOCK,
        validate=validate, read_config=read_config, candidate_for_publish=candidate_for_publish,
        already_published=already_published, ticket_lock=TICKET_LOCK, tickets=PUBLISH_TICKETS,
        check_lock=CHECK_LOCK, active=set_active, db=db, publish_candidate=publish_candidate)


def render_node(active):
    response = api.list_stacks(db, ("__node__", "inventory") in active, include_details=True)
    run, items = dashboard_node.inventory_view(response)
    return dashboard_node.render_node(active, run, items, csrf_token)


node_next_steps = dashboard_node.node_next_steps
confirmed_from_updates = dashboard_node.confirmed_from_updates


def scheduler():
    while True:
        try:
            check_all()
        except Exception as exc:
            log.exception("Errore nello scheduler: %s", exc)
        time.sleep(30)


def escape(value):
    return html.escape(str(value), quote=True)


def render(message="", watch_check=False):
    try:
        with LOCK:
            raw = read_config()
        projects = validate(raw)["projects"]
        config_error = ""
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raw = CONFIG.read_text(encoding="utf-8") if CONFIG.exists() else ""
        projects, config_error = [], str(exc)
    (states, scans, builds, trials, repairs, snapshots, publications, candidate_specs, candidate_ids, lifecycles, renovations) = dashboard.project_results_view(api.list_projects(projects, db))
    with ACTIVE_LOCK:
        active = set(ACTIVE)
    view = (raw, projects, config_error, states, scans, builds, trials, repairs,
            snapshots, publications, candidate_specs, candidate_ids, lifecycles,
            renovations, active, csrf_token, render_node, compare_findings,
            build_spec_hash)
    return dashboard.render(view, message, watch_check)


class Handler(http_transport.Handler):
    context = sys.modules[__name__]


if __name__ == "__main__":
    DATA.mkdir(parents=True, exist_ok=True)
    PROJECTS.mkdir(parents=True, exist_ok=True)
    if not PASSWORD_FILE.exists():
        try:
            fd = os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as password_file:
                password_file.write(secrets.token_urlsafe(24) + "\n")
            log.info("Password dashboard creata in %s", PASSWORD_FILE)
        except FileExistsError:
            pass
    if not CONFIG.exists():
        CONFIG.write_text("projects: []\n", encoding="utf-8")
    with db():
        pass
    core_operations.interrupt_running(db)
    threading.Thread(target=scheduler, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
