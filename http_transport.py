"""HTTP transport for the API and the legacy dashboard fallback."""
import base64
import hmac
import json
from pathlib import Path
import subprocess
import sqlite3
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

import yaml
import api
import core_configuration
import core_operations
import dashboard_publication


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Keep errors and ordinary navigation visible; routine polling is noisy.
        request = str(args[0]).split() if args else []
        if len(args) >= 2 and str(args[1]) == "200" and request[:2] in (
            ["GET", "/?poll=1"], ["GET", "/status"],
            ["GET", "/api/v1/stacks?details=true&poll=1"],
            ["GET", "/api/v1/projects?poll=1"], ["GET", "/api/v1/status?poll=1"]
        ):
            return
        super().log_message(format, *args)

    def authenticate(self):
        try:
            kind, value = self.headers.get("Authorization", "").split(" ", 1)
            decoded = base64.b64decode(value, validate=True).decode("utf-8")
            username, password = decoded.split(":", 1)
            valid = (kind.lower() == "basic" and hmac.compare_digest(username.encode("utf-8"), b"imageria")
                     and hmac.compare_digest(password.encode("utf-8"), self.context.PASSWORD_FILE.read_text(encoding="utf-8").strip().encode("utf-8")))
        except (ValueError, UnicodeError, OSError):
            valid = False
        if not valid:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Imageria", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
        return valid

    def page(self, message="", status=200, watch_check=False):
        body = self.context.render(message, watch_check=watch_check).encode()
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
            self.context.log.debug("Browser disconnected before the page response completed")

    def confirmation(self, ticket, project, candidate):
        body = dashboard_publication.render(ticket, project, candidate, self.context.csrf_token())
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def json_response(self, result, status=200):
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

    def do_GET(self):
        if not self.authenticate():
            return
        if urlparse(self.path).path in ("/dashboard-actions.js", "/dashboard-projects.js", "/dashboard-node.js", "/dashboard-boot.js"):
            filename = {"/dashboard-actions.js": "dashboard_actions.js", "/dashboard-projects.js": "dashboard_projects.js", "/dashboard-node.js": "dashboard_node.js", "/dashboard-boot.js": "dashboard_boot.js"}[urlparse(self.path).path]
            body = Path(__file__).with_name(filename).read_bytes()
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
                result = core_configuration.read_locked(self.context.LOCK, self.context.read_config)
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
        if urlparse(self.path).path == "/api/v1/operations":
            try:
                self.json_response({"operations": core_operations.list_operations(self.context.db)})
            except sqlite3.Error:
                self.json_response({"error": {"code": "storage_unavailable"}}, 503)
            return
        if urlparse(self.path).path.startswith("/api/v1/operations/"):
            operation_id = urlparse(self.path).path.removeprefix("/api/v1/operations/")
            try:
                operation = core_operations.get_operation(self.context.db, operation_id)
            except sqlite3.Error:
                self.json_response({"error": {"code": "storage_unavailable"}}, 503)
                return
            self.json_response(operation if operation else {"error": {"code": "operation_not_found"}}, 200 if operation else 404)
            return
        if urlparse(self.path).path == "/api/v1/projects":
            try:
                with self.context.LOCK:
                    projects = self.context.validate(self.context.read_config())["projects"]
                result, status = api.list_projects(projects, self.context.db), 200
            except (OSError, ValueError, yaml.YAMLError):
                result, status = {"error": {"code": "configuration_unavailable"}}, 503
            except sqlite3.Error:
                result, status = {"error": {"code": "storage_unavailable"}}, 503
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
            with self.context.ACTIVE_LOCK:
                active = ("__node__", "inventory") in self.context.ACTIVE
            include_details = parse_qs(urlparse(self.path).query).get("details") == ["true"]
            try:
                result = api.list_stacks(self.context.db, active, include_details)
            except (sqlite3.Error, ValueError, TypeError, KeyError):
                self.json_response({"error": {"code": "inventory_unavailable"}}, 503)
                return
            body = json.dumps(result, ensure_ascii=False).encode("utf-8")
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
            with self.context.ACTIVE_LOCK:
                active = [{"target": name, "operation": kind}
                          for name, kind in sorted(self.context.ACTIVE)]
            body = json.dumps({"checking": self.context.CHECK_LOCK.locked(), "active": active}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        path = urlparse(self.path).path
        if path == "/legacy":
            self.page()
            return
        if path != "/":
            self.send_error(404)
            return
        body = Path(__file__).with_name("dashboard.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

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
                try:
                    data = json.loads(self.rfile.read(length))
                except (ValueError, UnicodeError) as exc:
                    raise ValueError("invalid_request") from exc
                if not isinstance(data, dict):
                    raise ValueError("invalid_request")
                if self.path == "/api/v1/project-checks":
                    if data:
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_all_project_checks(self.context.db, self.context.CHECK_LOCK, self.context.check_all)
                elif self.path == "/api/v1/node-checks":
                    if set(data) - {"stack"} or ("stack" in data and (not isinstance(data["stack"], str) or not data["stack"])):
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_node_check(self.context.db, self.context.CHECK_LOCK, self.context.run_node_check, data.get("stack"))
                elif self.path == "/api/v1/project-operations":
                    if set(data) != {"project", "operation"} or not all(isinstance(data[k], str) and data[k] for k in data):
                        raise ValueError("invalid_request")
                    operation_id = self.context.start_project_operation(data["project"], data["operation"])
                elif self.path == "/api/v1/publication-previews":
                    if set(data) != {"project"} or not isinstance(data["project"], str) or not data["project"]:
                        raise ValueError("invalid_request")
                    ticket, project, candidate = self.context.prepare_publication(data["project"])
                    status, result = 200, {"ticket": ticket, "project": project["name"], "destination": project["publish"]["image"], "candidate": candidate, "expires_in": 600}
                elif self.path == "/api/v1/publications":
                    if set(data) != {"ticket", "visibility_confirmed"} or not isinstance(data["ticket"], str) or data["visibility_confirmed"] is not True:
                        raise ValueError("invalid_request")
                    operation_id = self.context.confirm_publication(data["ticket"], True)
                elif self.path == "/api/v1/configuration":
                    if set(data) != {"content", "revision"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    core_configuration.save_locked(data["content"], data["revision"], self.context.validate, self.context.LOCK, self.context.read_config, self.context.CONFIG)
                    status, result = 200, {"revision": core_configuration.revision(data["content"])}
                else:
                    if set(data) != {"name", "username", "token"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    self.context.save_credential(data["name"], data["username"], data["token"])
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
            except sqlite3.Error:
                status, result = 503, {"error": {"code": "storage_unavailable"}}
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
                    raise ValueError("Invalid request.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
                if not hmac.compare_digest(fields.get("csrf", [""])[0].encode("utf-8"), self.context.csrf_token().encode("utf-8")):
                    raise ValueError("Session expired: reload the page.")
                if self.path == "/node-check":
                    try:
                        stack = fields.get("stack", [""])[0] or None
                        core_operations.start_node_check(self.context.db, self.context.CHECK_LOCK, self.context.run_node_check, stack)
                    except core_operations.OperationError as exc:
                        raise ValueError({"operation_in_progress": "An operation is already in progress.", "stack_not_found": "Stack is not in the inventory; run a full inventory."}[exc.code]) from exc
                    self.page("Stack check started: no container will be updated or restarted.", watch_check=True)
                    return
                if self.path in ("/source-check", "/trivy-check", "/renovate"):
                    kind = {"/source-check": "source", "/trivy-check": "image", "/renovate": "renovate"}[self.path]
                    try:
                        self.context.start_project_operation(fields["name"][0], kind)
                    except core_operations.OperationError as exc:
                        raise ValueError({"project_not_found": "Project or build configuration not found.", "image_not_available": "No image available for Trivy.", "operation_in_progress": "An operation is already in progress."}.get(exc.code, "Invalid operation.")) from exc
                    self.page("Check started; no files will be modified or images published.", watch_check=True)
                    return
                if self.path == "/credentials":
                    self.context.save_credential(fields["credential"][0], fields["username"][0], fields["token"][0])
                    self.page("Credential saved on the server.")
                    return
                if self.path == "/publish-preview":
                    ticket, project, candidate = self.context.prepare_publication(fields["name"][0])
                    self.confirmation(ticket, project, candidate)
                    return
                self.context.confirm_publication(fields["ticket"][0], fields.get("visibility_confirmed") == ["yes"])
                self.page("Publication started after your confirmation.", watch_check=True)
                return
            except (ValueError, KeyError, UnicodeError, OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
                self.page(f"Operation not started: {exc}", 400)
                return
        if self.path in ("/check", "/build", "/config"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = 262144 if self.path == "/config" else 2048
                if not 0 < length <= limit:
                    raise ValueError("Invalid request.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
                if not hmac.compare_digest(fields.get("csrf", [""])[0].encode("utf-8"), self.context.csrf_token().encode("utf-8")):
                    raise ValueError("Session expired: reload the page.")
            except (ValueError, UnicodeError):
                self.page("Invalid request or expired session: reload the page.", 400)
                return
        if self.path == "/check":
            try:
                core_operations.start_all_project_checks(self.context.db, self.context.CHECK_LOCK, self.context.check_all)
                message = "Check in progress: the page will refresh when it finishes."
            except core_operations.OperationError:
                message = "A check is already in progress: the page will refresh when it finishes."
            self.page(message, watch_check=True)
            return
        if self.path == "/build":
            try:
                name = fields["name"][0]
                try:
                    self.context.start_project_operation(name, "build")
                except core_operations.OperationError as exc:
                    if exc.code == "operation_in_progress":
                        self.page("An operation is already in progress.", watch_check=True)
                        return
                    raise ValueError("Project or build configuration not found.") from exc
                self.page("Build and scan started; no image will be published.", watch_check=True)
            except (ValueError, KeyError, UnicodeError, yaml.YAMLError) as exc:
                self.page(f"Build not started: {exc}", 400)
            return
        if self.path != "/config":
            self.send_error(404)
            return
        try:
            raw, revision = fields["config"][0], fields["revision"][0]
            try:
                core_configuration.save_locked(raw, revision, self.context.validate, self.context.LOCK, self.context.read_config, self.context.CONFIG)
            except core_configuration.ConfigurationConflict:
                self.page("The file changed: reload the page before saving.", 409)
                return
            self.page("Configuration saved.")
        except (ValueError, KeyError, UnicodeError, yaml.YAMLError) as exc:
            self.page(f"Configuration not saved: {exc}", 400)

