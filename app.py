import hashlib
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
    run, items = core_views.node_results(db)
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
    (states, scans, builds, trials, repairs, snapshots, publications, candidate_specs, candidate_ids, lifecycles, renovations) = core_views.dashboard_results(db)
    with ACTIVE_LOCK:
        active = set(ACTIVE)
    view = (raw, projects, config_error, states, scans, builds, trials, repairs,
            snapshots, publications, candidate_specs, candidate_ids, lifecycles,
            renovations, active, csrf_token, render_node, compare_findings,
            build_spec_hash)
    return dashboard.render(view, message, watch_check)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Keep errors and ordinary navigation visible; routine polling is noisy.
        request = str(args[0]).split() if args else []
        if len(args) >= 2 and str(args[1]) == "200" and request[:2] in (
            ["GET", "/?poll=1"], ["GET", "/status"]
        ):
            return
        super().log_message(format, *args)

    def authenticate(self):
        try:
            kind, value = self.headers.get("Authorization", "").split(" ", 1)
            decoded = base64.b64decode(value, validate=True).decode("utf-8")
            username, password = decoded.split(":", 1)
            valid = kind.lower() == "basic" and hmac.compare_digest(username, "imageria") and hmac.compare_digest(password, PASSWORD_FILE.read_text(encoding="utf-8").strip())
        except (ValueError, UnicodeError, OSError):
            valid = False
        if not valid:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Imageria", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
        return valid

    def page(self, message="", status=200, watch_check=False):
        body = render(message, watch_check=watch_check).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # The browser may have navigated away while an inventory page was
            # being rendered. This does not interrupt the background scan.
            log.debug("Browser disconnected before the page response completed")

    def confirmation(self, ticket, project, candidate):
        body = dashboard_publication.render(ticket, project, candidate, csrf_token())
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.authenticate():
            return
        if urlparse(self.path).path == "/dashboard-actions.js":
            body = Path(__file__).with_name("dashboard_actions.js").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/api/v1/openapi.json":
            body = Path(__file__).with_name("openapi.json").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/api/v1/configuration":
            try:
                result = core_configuration.read_locked(LOCK, read_config)
                status = 200
            except OSError:
                result, status = {"error": {"code": "configuration_unavailable"}}, 503
            body = json.dumps(result).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path.startswith("/api/v1/operations/"):
            operation_id = urlparse(self.path).path.removeprefix("/api/v1/operations/")
            operation = core_operations.get_operation(db, operation_id)
            body = json.dumps(operation if operation else {"error": {"code": "operation_not_found"}}).encode("utf-8")
            self.send_response(200 if operation else 404)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/api/v1/projects":
            try:
                with LOCK:
                    projects = validate(read_config())["projects"]
                result, status = api.list_projects(projects, db), 200
            except (OSError, ValueError, yaml.YAMLError):
                result, status = {"error": {"code": "configuration_unavailable"}}, 503
            body = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/api/v1/stacks":
            with ACTIVE_LOCK:
                active = ("__node__", "inventory") in ACTIVE
            body = json.dumps(api.list_stacks(db, active), ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path in ("/status", "/api/v1/status"):
            body = json.dumps({"checking": CHECK_LOCK.locked()}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if urlparse(self.path).path != "/":
            self.send_error(404)
            return
        self.page()

    def do_POST(self):
        if not self.authenticate():
            return
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            self.send_error(403)
            return
        if self.path in ("/api/v1/node-checks", "/api/v1/project-checks", "/api/v1/project-operations", "/api/v1/publication-previews", "/api/v1/publications", "/api/v1/configuration", "/api/v1/credentials"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = 1048576 if self.path == "/api/v1/configuration" else 16384
                if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json" or not 0 < length <= limit:
                    raise ValueError("invalid_request")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("invalid_request")
                if self.path == "/api/v1/project-checks":
                    if data:
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_all_project_checks(db, CHECK_LOCK, check_all)
                elif self.path == "/api/v1/node-checks":
                    if set(data) - {"stack"} or ("stack" in data and (not isinstance(data["stack"], str) or not data["stack"])):
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_node_check(db, CHECK_LOCK, run_node_check, data.get("stack"))
                elif self.path == "/api/v1/project-operations":
                    if set(data) != {"project", "operation"} or not all(isinstance(data[k], str) and data[k] for k in data):
                        raise ValueError("invalid_request")
                    operation_id = start_project_operation(data["project"], data["operation"])
                elif self.path == "/api/v1/publication-previews":
                    if set(data) != {"project"} or not isinstance(data["project"], str) or not data["project"]:
                        raise ValueError("invalid_request")
                    ticket, project, candidate = prepare_publication(data["project"])
                    status, result = 200, {"ticket": ticket, "project": project["name"], "destination": project["publish"]["image"], "candidate": candidate, "expires_in": 600}
                elif self.path == "/api/v1/publications":
                    if set(data) != {"ticket", "visibility_confirmed"} or not isinstance(data["ticket"], str) or data["visibility_confirmed"] is not True:
                        raise ValueError("invalid_request")
                    operation_id = confirm_publication(data["ticket"], True)
                elif self.path == "/api/v1/configuration":
                    if set(data) != {"content", "revision"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    core_configuration.save_locked(data["content"], data["revision"], validate, LOCK, read_config, CONFIG)
                    status, result = 200, {"revision": core_configuration.revision(data["content"])}
                else:
                    if set(data) != {"name", "username", "token"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    save_credential(data["name"], data["username"], data["token"])
                    status, result = 200, {"state": "saved"}
                if self.path not in ("/api/v1/publication-previews", "/api/v1/configuration", "/api/v1/credentials"):
                    status, result = 202, {"state": "started"}
                    result["operation_id"] = operation_id
            except core_configuration.ConfigurationConflict:
                status, result = 409, {"error": {"code": "configuration_conflict"}}
            except core_operations.OperationError as exc:
                status, result = (409 if exc.code in ("operation_in_progress", "image_not_available") else 400 if exc.code == "invalid_operation" else 404), {"error": {"code": exc.code}}
            except (ValueError, UnicodeError) as exc:
                code = "invalid_request" if str(exc) == "invalid_request" or isinstance(exc, UnicodeError) else "operation_not_available"
                error = {"code": code}
                if self.path in ("/api/v1/configuration", "/api/v1/credentials") and code != "invalid_request":
                    error = {"code": "invalid_configuration" if self.path.endswith("configuration") else "invalid_credential", "message": str(exc)}
                elif self.path in ("/api/v1/publication-previews", "/api/v1/publications") and code != "invalid_request":
                    error["message"] = str(exc)
                status, result = 400, {"error": error}
            except yaml.YAMLError:
                status, result = (400, {"error": {"code": "invalid_configuration", "message": "Invalid YAML syntax."}}) if self.path == "/api/v1/configuration" else (503, {"error": {"code": "configuration_unavailable"}})
            except OSError:
                status, result = 503, {"error": {"code": "configuration_unavailable"}}
            body = json.dumps(result).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if self.path in ("/credentials", "/publish-preview", "/publish", "/renovate", "/source-check", "/trivy-check", "/node-check"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    raise ValueError("Richiesta non valida.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
                if not hmac.compare_digest(fields.get("csrf", [""])[0], csrf_token()):
                    raise ValueError("Sessione scaduta: ricarica la pagina.")
                if self.path == "/node-check":
                    try:
                        stack = fields.get("stack", [""])[0] or None
                        core_operations.start_node_check(db, CHECK_LOCK, run_node_check, stack)
                    except core_operations.OperationError as exc:
                        raise ValueError({"operation_in_progress": "Un'operazione è già in corso.", "stack_not_found": "Stack non presente nell'inventario; esegui il rilevamento generale."}[exc.code]) from exc
                    self.page("Controllo stack avviato: nessun container sarà aggiornato o riavviato.", watch_check=True)
                    return
                if self.path in ("/source-check", "/trivy-check", "/renovate"):
                    kind = {"/source-check": "source", "/trivy-check": "image", "/renovate": "renovate"}[self.path]
                    try:
                        start_project_operation(fields["name"][0], kind)
                    except core_operations.OperationError as exc:
                        raise ValueError({"project_not_found": "Progetto o configurazione build non trovati.", "image_not_available": "Nessuna immagine disponibile per Trivy.", "operation_in_progress": "Un'operazione è già in corso."}.get(exc.code, "Operazione non valida.")) from exc
                    self.page("Controllo avviato; nessun file sarà modificato e nessuna immagine pubblicata.", watch_check=True)
                    return
                if self.path == "/credentials":
                    save_credential(fields["credential"][0], fields["username"][0], fields["token"][0])
                    self.page("Credenziale salvata sul server.")
                    return
                if self.path == "/publish-preview":
                    ticket, project, candidate = prepare_publication(fields["name"][0])
                    self.confirmation(ticket, project, candidate)
                    return
                confirm_publication(fields["ticket"][0], fields.get("visibility_confirmed") == ["yes"])
                self.page("Pubblicazione avviata dopo la tua conferma.", watch_check=True)
                return
            except (ValueError, KeyError, UnicodeError, OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
                self.page(f"Operazione non avviata: {exc}", 400)
                return
        if self.path == "/check":
            try:
                core_operations.start_all_project_checks(db, CHECK_LOCK, check_all)
                message = "Controllo in corso: la pagina si aggiornerà al termine."
            except core_operations.OperationError:
                message = "Un controllo è già in corso: la pagina si aggiornerà al termine."
            self.page(message, watch_check=True)
            return
        if self.path == "/build":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 2048:
                    raise ValueError("Richiesta non valida.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"))
                name = fields["name"][0]
                try:
                    start_project_operation(name, "build")
                except core_operations.OperationError as exc:
                    if exc.code == "operation_in_progress":
                        self.page("Un'operazione è già in corso.", watch_check=True)
                        return
                    raise ValueError("Progetto o configurazione build non trovati.") from exc
                self.page("Build e scansione avviate; nessuna immagine sarà pubblicata.", watch_check=True)
            except (ValueError, KeyError, UnicodeError, yaml.YAMLError) as exc:
                self.page(f"Build non avviata: {exc}", 400)
            return
        if self.path != "/config":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 262144:
                raise ValueError("Dimensione configurazione non valida.")
            data = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
            raw, revision = data["config"][0], data["revision"][0]
            try:
                core_configuration.save_locked(raw, revision, validate, LOCK, read_config, CONFIG)
            except core_configuration.ConfigurationConflict:
                self.page("Il file è cambiato: ricarica la pagina prima di salvare.", 409)
                return
            self.page("Configurazione salvata.")
        except (ValueError, KeyError, UnicodeError, yaml.YAMLError) as exc:
            self.page(f"Configurazione non salvata: {exc}", 400)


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
