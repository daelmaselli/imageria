"""HTTP transport for the versioned API."""
import base64
import hmac
import http.client
import json
from pathlib import Path
import sqlite3
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

import yaml
from api import api
from core import core_configuration
from core import core_operations
from core import core_notifications
from core import core_scheduler
from core import core_version


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Keep errors and ordinary navigation visible; routine polling is noisy.
        request = str(args[0]).split() if args else []
        if len(args) >= 2 and str(args[1]) == "200" and request[:2] in (
            ["GET", "/?poll=1"], ["GET", "/status"],
            ["GET", "/api/v1/stacks?details=true&poll=1"],
            ["GET", "/api/v1/docker-disk-usage?poll=1"],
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
        if urlparse(self.path).path == "/api/v1/openapi.json":
            try:
                document = json.loads(((Path(__file__).resolve().parent.parent / "schema") / "openapi.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.json_response({"error": {"code": "api_contract_unavailable"}}, 503)
                return
            self.json_response(document)
            return
        if urlparse(self.path).path == "/api/v1/configuration":
            try:
                result = core_configuration.read_locked(self.context.LOCK, self.context.read_config)
                status = 200
            except OSError:
                result, status = {"error": {"code": "configuration_unavailable"}}, 503
            self.json_response(result, status)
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
            self.json_response(result, status)
            return
        if urlparse(self.path).path == "/api/v1/stacks":
            with self.context.ACTIVE_LOCK:
                active = (("__node__", "inventory") in self.context.ACTIVE or
                          any(operation == "trivy" for _, operation in self.context.ACTIVE))
            include_details = parse_qs(urlparse(self.path).query).get("details") == ["true"]
            try:
                result = api.list_stacks(self.context.db, active, include_details)
            except (sqlite3.Error, ValueError, TypeError, KeyError):
                self.json_response({"error": {"code": "inventory_unavailable"}}, 503)
                return
            self.json_response(result)
            return
        if urlparse(self.path).path == "/api/v1/docker-disk-usage":
            try:
                result = api.docker_disk_usage()
            except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException):
                self.json_response({"error": {"code": "docker_usage_unavailable"}}, 503)
                return
            self.json_response(result)
            return
        if urlparse(self.path).path == "/api/v1/status":
            with self.context.ACTIVE_LOCK:
                active = [{"target": name, "operation": kind}
                          for name, kind in sorted(self.context.ACTIVE)]
            self.json_response({"checking": self.context.CHECK_LOCK.locked(), "active": active})
            return
        if urlparse(self.path).path == "/api/v1/notifications":
            try:
                document = self.context.validate(self.context.read_config())
                self.json_response(core_notifications.status(self.context.db, document, self.context.SECRETS_DIR))
            except (OSError, ValueError, yaml.YAMLError):
                self.json_response({"error": {"code": "notification_status_unavailable"}}, 503)
            except sqlite3.Error:
                self.json_response({"error": {"code": "storage_unavailable"}}, 503)
            return
        if urlparse(self.path).path == "/api/v1/schedules":
            try:
                document = self.context.validate(self.context.read_config())
                self.json_response(core_scheduler.status(self.context.db, document))
            except (OSError, ValueError, yaml.YAMLError):
                self.json_response({"error": {"code": "schedule_status_unavailable"}}, 503)
            except sqlite3.Error:
                self.json_response({"error": {"code": "storage_unavailable"}}, 503)
            return
        if urlparse(self.path).path == "/api/v1/version":
            self.json_response(core_version.build_info())
            return
        path = urlparse(self.path).path
        if path == "/api/v1" or path.startswith("/api/v1/"):
            self.json_response({"error": {"code": "not_found"}}, 404)
            return
        if not self.dashboard_get(path):
            self.send_error(404)

    def dashboard_get(self, path):
        """Optional presentation adapter; API-only deployments leave it empty."""
        return False

    def dashboard_post(self):
        self.send_error(404)

    def do_POST(self):
        if not self.authenticate():
            return
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            if urlparse(self.path).path.startswith("/api/v1/"):
                self.json_response({"error": {"code": "origin_rejected"}}, 403)
            else:
                self.send_error(403)
            return
        api_path = urlparse(self.path).path
        if api_path in ("/api/v1/node-checks", "/api/v1/node-scans", "/api/v1/project-checks", "/api/v1/project-operations", "/api/v1/publication-previews", "/api/v1/publications", "/api/v1/configuration", "/api/v1/credentials", "/api/v1/notification-credentials", "/api/v1/notification-verify", "/api/v1/notification-test", "/api/v1/notifications/acknowledgements", "/api/v1/notifications/retry"):
            try:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise ValueError("invalid_request") from exc
                limit = 1048576 if api_path == "/api/v1/configuration" else 16384
                if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json" or not 0 < length <= limit:
                    raise ValueError("invalid_request")
                try:
                    data = json.loads(self.rfile.read(length))
                except (ValueError, UnicodeError) as exc:
                    raise ValueError("invalid_request") from exc
                if not isinstance(data, dict):
                    raise ValueError("invalid_request")
                if api_path == "/api/v1/project-checks":
                    if data:
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_all_project_checks(self.context.db, self.context.CHECK_LOCK, self.context.check_all)
                elif api_path == "/api/v1/node-checks":
                    if set(data) - {"stack"} or ("stack" in data and (not isinstance(data["stack"], str) or not data["stack"])):
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_node_check(self.context.db, self.context.CHECK_LOCK, self.context.run_node_check, data.get("stack"))
                elif api_path == "/api/v1/node-scans":
                    if (set(data) - {"stack", "missing_only"}
                            or ("stack" in data and (not isinstance(data["stack"], str) or not data["stack"]))
                            or ("missing_only" in data and type(data["missing_only"]) is not bool)):
                        raise ValueError("invalid_request")
                    operation_id = core_operations.start_node_vulnerability_check(
                        self.context.db, self.context.CHECK_LOCK, self.context.run_node_vulnerability_check,
                        data.get("stack"), data.get("missing_only", False))
                elif api_path == "/api/v1/project-operations":
                    if set(data) != {"project", "operation"} or not all(isinstance(data[k], str) and data[k] for k in data):
                        raise ValueError("invalid_request")
                    operation_id = self.context.start_project_operation(data["project"], data["operation"])
                elif api_path == "/api/v1/publication-previews":
                    if set(data) != {"project"} or not isinstance(data["project"], str) or not data["project"]:
                        raise ValueError("invalid_request")
                    ticket, project, candidate = self.context.prepare_publication(data["project"])
                    status, result = 200, {"ticket": ticket, "project": project["name"], "destination": project["publish"]["image"], "candidate": candidate, "expires_in": 600}
                elif api_path == "/api/v1/publications":
                    if set(data) != {"ticket", "visibility_confirmed"} or not isinstance(data["ticket"], str) or data["visibility_confirmed"] is not True:
                        raise ValueError("invalid_request")
                    operation_id = self.context.confirm_publication(data["ticket"], True)
                elif api_path == "/api/v1/configuration":
                    if set(data) != {"content", "revision"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    core_configuration.save_locked(data["content"], data["revision"], self.context.validate, self.context.LOCK, self.context.read_config, self.context.CONFIG)
                    status, result = 200, {"revision": core_configuration.revision(data["content"])}
                elif api_path == "/api/v1/credentials":
                    if set(data) != {"name", "username", "token"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    self.context.save_credential(data["name"], data["username"], data["token"])
                    status, result = 200, {"state": "saved"}
                elif api_path == "/api/v1/notification-credentials":
                    if data == {"delete": True}:
                        self.context.delete_notification_credential()
                        status, result = 200, {"state": "deleted"}
                    elif set(data) == {"username", "password"} and all(isinstance(data[k], str) for k in data):
                        self.context.save_notification_credential(data["username"], data["password"])
                        status, result = 200, {"state": "saved"}
                    else:
                        raise ValueError("invalid_request")
                elif api_path == "/api/v1/notification-test":
                    if data:
                        raise ValueError("invalid_request")
                    document = self.context.validate(self.context.read_config())
                    core_notifications.send_test(document, self.context.SECRETS_DIR)
                    status, result = 200, {"state": "sent"}
                elif api_path == "/api/v1/notification-verify":
                    if data:
                        raise ValueError("invalid_request")
                    document = self.context.validate(self.context.read_config())
                    core_notifications.verify_connection(document, self.context.SECRETS_DIR)
                    status, result = 200, {"state": "verified"}
                elif api_path == "/api/v1/notifications/acknowledgements":
                    if set(data) != {"finding_id", "fingerprint", "acknowledged"}:
                        raise ValueError("invalid_request")
                    result = core_notifications.acknowledge(self.context.db, data["finding_id"], data["fingerprint"], data["acknowledged"])
                    status = 200
                elif api_path == "/api/v1/notifications/retry":
                    if set(data) != {"report_id"}:
                        raise ValueError("invalid_request")
                    result = core_notifications.retry(self.context.db, data["report_id"])
                    status = 202
                if api_path not in ("/api/v1/publication-previews", "/api/v1/configuration", "/api/v1/credentials", "/api/v1/notification-credentials", "/api/v1/notification-test", "/api/v1/notification-verify", "/api/v1/notifications/acknowledgements", "/api/v1/notifications/retry"):
                    status, result = 202, {"state": "started"}
                    result["operation_id"] = operation_id
            except core_configuration.ConfigurationConflict:
                status, result = 409, {"error": {"code": "configuration_conflict"}}
            except core_operations.OperationError as exc:
                status, result = (409 if exc.code in ("operation_in_progress", "image_not_available") else 400 if exc.code == "invalid_operation" else 404), {"error": {"code": exc.code}}
            except core_notifications.NotificationError as exc:
                status_map = {"finding_changed": 409, "finding_not_found": 404, "report_not_retryable": 409,
                              "email_credential_missing": 400, "email_not_configured": 400,
                              "email_delivery_failed": 502, "email_connection_failed": 502}
                status = status_map.get(exc.code, 400)
                result = {"error": {"code": exc.code}}
            except (ValueError, UnicodeError) as exc:
                code = "invalid_request" if str(exc) == "invalid_request" or isinstance(exc, UnicodeError) else "operation_not_available"
                error = {"code": code}
                if api_path in ("/api/v1/configuration", "/api/v1/credentials", "/api/v1/notification-credentials") and code != "invalid_request":
                    error = {"code": "invalid_configuration" if api_path.endswith("configuration") else "invalid_credential", "message": str(exc)}
                elif api_path in ("/api/v1/publication-previews", "/api/v1/publications") and code != "invalid_request":
                    error["message"] = str(exc)
                status, result = 400, {"error": error}
            except yaml.YAMLError:
                status, result = (400, {"error": {"code": "invalid_configuration", "message": "Invalid YAML syntax."}}) if api_path == "/api/v1/configuration" else (503, {"error": {"code": "configuration_unavailable"}})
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
        path = urlparse(self.path).path
        if path == "/api/v1" or path.startswith("/api/v1/"):
            self.json_response({"error": {"code": "not_found"}}, 404)
            return
        self.dashboard_post()
