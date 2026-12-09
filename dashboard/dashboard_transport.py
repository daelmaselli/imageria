"""Server-rendered fallback for clients without JavaScript."""
import hmac
from pathlib import Path
import subprocess
from urllib.parse import parse_qs

import yaml
from core import core_configuration
from core import core_operations
from dashboard import dashboard_publication
from dashboard import dashboard_i18n


class DashboardFallback:
    def dashboard_get(self, path):
        assets = {"/dashboard-actions.js": "dashboard_actions.js", "/dashboard-projects.js": "dashboard_projects.js",
                  "/dashboard-node.js": "dashboard_node.js", "/dashboard-boot.js": "dashboard_boot.js"}
        if path == "/dashboard-translations.json":
            self.translations()
            return True
        if path == "/legacy":
            self.page()
            return True
        if path == "/status":
            with self.context.ACTIVE_LOCK:
                active = [{"target": name, "operation": kind} for name, kind in sorted(self.context.ACTIVE)]
            self.json_response({"checking": self.context.CHECK_LOCK.locked(), "active": active})
            return True
        if path != "/" and path not in assets:
            return False
        filename = 'dashboard.html' if path == '/' else assets[path]
        body = (Path(__file__).resolve().parent.parent / 'web' / filename).read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8' if path == '/' else 'text/javascript; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        return True

    def dashboard_post(self):
        self.legacy_post()

    def translations(self):
        self.json_response(dashboard_i18n.shell_messages())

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

    def legacy_post(self):
        if self.path in ("/credentials", "/publish-preview", "/publish", "/renovate", "/source-check", "/trivy-check", "/node-check", "/node-scan"):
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
                if self.path == "/node-scan":
                    try:
                        stack = fields.get("stack", [""])[0] or None
                        missing_only = fields.get("missing_only", [""])[0] == "1"
                        core_operations.start_node_vulnerability_check(self.context.db, self.context.CHECK_LOCK, self.context.run_node_vulnerability_check, stack, missing_only)
                    except core_operations.OperationError as exc:
                        raise ValueError({"operation_in_progress": "An operation is already in progress.", "stack_not_found": "Stack is not in the inventory; run a full inventory."}[exc.code]) from exc
                    message = "Trivy scans for images without a current digest-bound result started; no container will be updated or restarted." if missing_only else "Trivy vulnerability scan started; no container will be updated or restarted."
                    self.page(message, watch_check=True)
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

