"""Serve the default API client and its translations."""
from pathlib import Path
from dashboard import dashboard_i18n


class DashboardAssets:
    def dashboard_get(self, path):
        assets = {"/dashboard-actions.js": "dashboard_actions.js", "/dashboard-projects.js": "dashboard_projects.js",
                  "/dashboard-node.js": "dashboard_node.js", "/dashboard-boot.js": "dashboard_boot.js",
                  "/dashboard-scheduler.js": "dashboard_scheduler.js",
                  "/dashboard-notifications.js": "dashboard_notifications.js"}
        if path == "/dashboard-translations.json":
            self.translations()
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

    def translations(self):
        self.json_response(dashboard_i18n.shell_messages())
