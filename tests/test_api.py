import json
import sqlite3
import base64
import io
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from api import api
import app
from core import core_operations
from core import core_configuration


class InventoryApiTest(unittest.TestCase):
    def test_successful_dashboard_api_poll_is_not_logged(self):
        from api import http_transport
        handler = object.__new__(app.Handler)
        with mock.patch.object(http_transport.BaseHTTPRequestHandler, "log_message") as logged:
            handler.log_message('%s %s', 'GET /api/v1/stacks?details=true&poll=1 HTTP/1.1', '200')
            logged.assert_not_called()
            handler.log_message('%s %s', 'GET /api/v1/stacks HTTP/1.1', '200')
            logged.assert_called_once()

    def test_status_exposes_active_targets_to_independent_clients(self):
        handler = object.__new__(app.Handler)
        handler.path, handler.wfile = "/api/v1/status", io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        with mock.patch.object(app, "ACTIVE", {("site", "build"), ("__node__", "inventory")}):
            handler.do_GET()
        self.assertEqual(json.loads(handler.wfile.getvalue())["active"], [
            {"target": "__node__", "operation": "inventory"},
            {"target": "site", "operation": "build"}])

    def test_api_unknown_paths_and_invalid_content_length_have_json_errors(self):
        for method in ('GET', 'POST'):
            with self.subTest(method=method):
                handler = object.__new__(app.Handler)
                handler.path, handler.wfile = '/api/v1/missing', io.BytesIO()
                handler.headers = {}
                handler.authenticate = mock.Mock(return_value=True)
                handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                getattr(handler, 'do_' + method)()
                handler.send_response.assert_called_once_with(404)
                self.assertEqual(json.loads(handler.wfile.getvalue())['error']['code'], 'not_found')
        handler = object.__new__(app.Handler)
        handler.path, handler.wfile = '/api/v1/project-checks', io.BytesIO()
        handler.headers = {'Content-Type': 'application/json', 'Content-Length': 'invalid'}
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        handler.do_POST()
        handler.send_response.assert_called_once_with(400)
        self.assertEqual(json.loads(handler.wfile.getvalue())['error']['code'], 'invalid_request')

    def test_api_basic_auth_accepts_configured_credentials_and_rejects_malformed_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            password_file = Path(tmp) / "password"
            password_file.write_text("secret\n")
            with mock.patch.object(app, "PASSWORD_FILE", password_file):
                for credentials, expected in (("imageria:secret", True), ("imageria:wrong", False), ("imagerià:secret", False), ("imageria:pàss", False)):
                    handler = object.__new__(app.Handler)
                    encoded = base64.b64encode(credentials.encode()).decode()
                    handler.headers = {"Authorization": "Basic " + encoded}
                    handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                    self.assertEqual(handler.authenticate(), expected)
                    if not expected:
                        handler.send_response.assert_called_once_with(401)
                handler.headers = {"Authorization": "Basic !invalid"}
                self.assertFalse(handler.authenticate())

    def test_cross_origin_api_write_is_rejected_before_operation(self):
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/project-checks"
        handler.headers = {"Origin": "https://other.example", "Host": "imageria.example"}
        handler.authenticate = mock.Mock(return_value=True)
        handler.wfile = io.BytesIO()
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        with mock.patch.object(core_operations, "start_all_project_checks") as start:
            handler.do_POST()
        handler.send_response.assert_called_once_with(403)
        self.assertEqual(json.loads(handler.wfile.getvalue())["error"]["code"], "origin_rejected")
        start.assert_not_called()

    def test_fallback_forms_require_session_token_before_writes(self):
        for path in ("/check", "/build", "/config"):
            for body in (b"name=site", b"csrf=%C3%A0"):
                with self.subTest(path=path, body=body):
                    handler = object.__new__(app.Handler)
                    handler.path = path
                    handler.headers = {"Content-Length": str(len(body))}
                    handler.rfile = io.BytesIO(body)
                    handler.authenticate = mock.Mock(return_value=True)
                    handler.page = mock.Mock()
                    with mock.patch.object(core_operations, "start_all_project_checks") as start, \
                         mock.patch.object(app, "start_project_operation") as project, \
                         mock.patch.object(core_configuration, "save_locked") as save:
                        handler.do_POST()
                    handler.page.assert_called_once_with(mock.ANY, 400)
                    start.assert_not_called()
                    project.assert_not_called()
                    save.assert_not_called()

    def test_dashboard_translations_require_authentication(self):
        handler = object.__new__(app.Handler)
        handler.path, handler.wfile = "/dashboard-translations.json", io.BytesIO()
        handler.authenticate = mock.Mock(return_value=False)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        handler.do_GET()
        handler.send_response.assert_not_called()
        handler.authenticate.return_value = True
        handler.do_GET()
        self.assertEqual(json.loads(handler.wfile.getvalue())["Projects"], "Projects")

    def test_static_dashboard_does_not_render_application_state(self):
        handler = object.__new__(app.Handler)
        handler.path, handler.wfile = "/", io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        with mock.patch.object(app, "render", side_effect=AssertionError("unexpected rendering")):
            handler.do_GET()
        handler.send_response.assert_called_once_with(200)
        page = handler.wfile.getvalue()
        self.assertIn(b'/dashboard-boot.js', page)
        self.assertIn(b'url=/legacy', page)
        self.assertNotIn(b'/?poll=1', page)

    def test_dashboard_actions_script_requires_authentication_and_is_served(self):
        handler = object.__new__(app.Handler)
        handler.path = "/dashboard-actions.js"
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=False)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        handler.do_GET()
        handler.send_response.assert_not_called()
        handler.authenticate.return_value = True
        handler.do_GET()
        handler.send_response.assert_called_once_with(200)
        self.assertIn(b"/api/v1/project-operations", handler.wfile.getvalue())

    def test_openapi_is_served_and_describes_available_operations(self):
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/openapi.json"
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        handler.do_GET()
        handler.send_response.assert_called_once_with(200)
        spec = json.loads(handler.wfile.getvalue())
        self.assertEqual(spec["servers"][0]["url"], "/api/v1")
        for path in ("/stacks", "/projects", "/node-checks", "/project-checks", "/project-operations", "/publication-previews", "/publications", "/configuration", "/credentials", "/status"):
            self.assertIn(path, spec["paths"])
        self.assertIn("basicAuth", spec["components"]["securitySchemes"])

    def test_credentials_api_does_not_return_secret(self):
        body = json.dumps({"name": "registry", "username": "alice", "token": "sensitive-token"}).encode()
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/credentials"
        handler.headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        with mock.patch.object(app, "save_credential") as save:
            handler.do_POST()
        save.assert_called_once_with("registry", "alice", "sensitive-token")
        handler.send_response.assert_called_once_with(200)
        self.assertNotIn(b"sensitive-token", handler.wfile.getvalue())

    def test_configuration_api_reports_validation_errors(self):
        data = {"content": "projects: invalid", "revision": "original"}
        body = json.dumps(data).encode()
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/configuration"
        handler.headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
        handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        handler.do_POST()
        handler.send_response.assert_called_once_with(400)
        error = json.loads(handler.wfile.getvalue())["error"]
        self.assertEqual(error["code"], "invalid_configuration")
        self.assertIn("projects list", error["message"])

    def test_configuration_rejects_stale_revision_without_overwriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            path.write_text("projects: []\n")
            lock = threading.Lock()
            read = lambda: path.read_text(encoding="utf-8")
            original = core_configuration.read_locked(lock, read)
            path.write_text("projects: []\n# external edit\n")
            with self.assertRaises(core_configuration.ConfigurationConflict):
                core_configuration.save_locked("projects: []\n# new\n", original["revision"], lambda raw: None, lock, read, path)
            self.assertIn("external edit", read())

    def test_publication_api_requires_explicit_visibility_confirmation(self):
        body = json.dumps({"ticket": "example", "visibility_confirmed": False}).encode()
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/publications"
        handler.headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        with mock.patch.object(app, "confirm_publication") as confirm:
            handler.do_POST()
        confirm.assert_not_called()
        handler.send_response.assert_called_once_with(400)

    def test_publication_api_returns_operation_id_only_after_confirmation(self):
        body = json.dumps({"ticket": "example", "visibility_confirmed": True}).encode()
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/publications"
        handler.headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
        handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        with mock.patch.object(app, "confirm_publication", return_value="publish-id") as confirm:
            handler.do_POST()
        confirm.assert_called_once_with("example", True)
        handler.send_response.assert_called_once_with(202)
        self.assertEqual(json.loads(handler.wfile.getvalue())["operation_id"], "publish-id")

    def test_project_operations_validate_requirements_before_start(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            lock = threading.Lock()
            projects = [{"name": "p", "source": {"type": "directory"}}]
            with self.assertRaises(core_operations.OperationError) as error:
                core_operations.start_project_operation(projects, "p", "image", app.db, lock, {})
            self.assertEqual(error.exception.code, "image_not_available")
            with self.assertRaises(core_operations.OperationError) as error:
                core_operations.start_project_operation(projects, "p", "build", app.db, lock, {})
            self.assertEqual(error.exception.code, "project_not_found")
            self.assertFalse(lock.locked())
            worker = mock.Mock()
            with mock.patch.object(core_operations.threading, "Thread") as thread:
                core_operations.start_project_operation(projects, "p", "source", app.db, lock, {"source": worker})
                self.assertEqual(thread.call_count, 1)
                self.assertTrue(callable(thread.call_args.kwargs["target"]))
            lock.release()

    def test_status_api_reports_shared_operation_lock(self):
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/status"
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        with app.CHECK_LOCK:
            handler.do_GET()
        handler.send_response.assert_called_once_with(200)
        self.assertEqual(json.loads(handler.wfile.getvalue()), {"checking": True, "active": []})

    def test_global_project_check_api_starts_shared_worker(self):
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/project-checks"
        handler.headers = {"Content-Type": "application/json", "Content-Length": "2"}
        handler.rfile = io.BytesIO(b"{}")
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        with mock.patch.object(core_operations, "start_all_project_checks", return_value="op-id") as start:
            handler.do_POST()
        start.assert_called_once_with(app.db, app.CHECK_LOCK, app.check_all)
        self.assertEqual(json.loads(handler.wfile.getvalue())["operation_id"], "op-id")
        handler.send_response.assert_called_once_with(202)

    def test_global_check_obeys_lock_and_releases_it_if_thread_fails(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            lock = threading.Lock()
            with mock.patch.object(core_operations.threading, "Thread", side_effect=RuntimeError("no thread")):
                with self.assertRaises(RuntimeError):
                    core_operations.start_all_project_checks(app.db, lock, lambda *_: None)
            self.assertFalse(lock.locked())
            with app.db() as con:
                self.assertEqual(con.execute("SELECT state FROM operations").fetchone()[0], "failed")
            lock.acquire()
            with self.assertRaises(core_operations.OperationError) as error:
                core_operations.start_all_project_checks(app.db, lock, lambda *_: None)
            self.assertEqual(error.exception.code, "operation_in_progress")
            lock.release()

    def test_operation_lifecycle_records_finish_without_claiming_success_and_recovers_interruptions(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            lock = threading.Lock()
            done = threading.Event()
            def worker(force, locked, release_lock=True):
                self.assertTrue(force and locked)
                self.assertFalse(release_lock)
                done.wait(2)
            operation_id = core_operations.start_all_project_checks(app.db, lock, worker)
            self.assertEqual(core_operations.get_operation(app.db, operation_id)["state"], "running")
            done.set()
            self.assertTrue(lock.acquire(timeout=3))
            lock.release()
            record = core_operations.get_operation(app.db, operation_id)
            self.assertEqual(record["state"], "finished")
            self.assertIsNotNone(record["finished_at"])
            with app.db() as con:
                con.execute("INSERT INTO operations VALUES (?, ?, NULL, 'running', 1, NULL)", ("old", "node_check"))
            core_operations.interrupt_running(app.db)
            self.assertEqual(core_operations.get_operation(app.db, "old")["state"], "interrupted")

    def test_operation_api_returns_record_or_not_found(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            with app.db() as con:
                con.execute("INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?)", ("abc", "source", "site", "finished", 1, 2))
            for operation_id, expected in (("abc", 200), ("missing", 404)):
                handler = object.__new__(app.Handler)
                handler.path = "/api/v1/operations/" + operation_id
                handler.wfile = io.BytesIO()
                handler.authenticate = mock.Mock(return_value=True)
                handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                handler.do_GET()
                handler.send_response.assert_called_once_with(expected)
                data = json.loads(handler.wfile.getvalue())
                self.assertEqual(data["id"] if expected == 200 else data["error"]["code"], "abc" if expected == 200 else "operation_not_found")

    def test_operation_records_reported_failure_without_throwing(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            lock = threading.Lock()
            operation_id = core_operations.start_all_project_checks(app.db, lock, lambda *args, **kwargs: False)
            self.assertTrue(lock.acquire(timeout=3))
            lock.release()
            self.assertEqual(core_operations.get_operation(app.db, operation_id)["state"], "failed")

    def test_operation_worker_exception_is_failed_and_releases_lock(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            lock = threading.Lock()
            def worker(*args, **kwargs):
                raise RuntimeError("unexpected failure")
            with self.assertLogs("imageria", level="ERROR"):
                operation_id = core_operations.start_all_project_checks(app.db, lock, worker)
                self.assertTrue(lock.acquire(timeout=3))
                lock.release()
            self.assertEqual(core_operations.get_operation(app.db, operation_id)["state"], "failed")

    def test_node_check_validates_stack_and_releases_lock_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            lock = threading.Lock()
            with self.assertRaises(core_operations.OperationError) as error:
                core_operations.start_node_check(app.db, lock, lambda stack: None, "missing")
            self.assertEqual(error.exception.code, "stack_not_found")
            self.assertFalse(lock.locked())
            lock.acquire()
            with self.assertRaises(core_operations.OperationError) as error:
                core_operations.start_node_check(app.db, lock, lambda stack: None)
            self.assertEqual(error.exception.code, "operation_in_progress")
            lock.release()

    def test_projects_report_persisted_results_and_keep_missing_checks_unknown(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            with app.db() as con:
                con.execute("INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, ?)",
                            ("site", "nginx:stable", 123, json.dumps({"CRITICAL": 1}), json.dumps([{"id": "CVE-1"}]), None))
                con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)",
                            ("site", "ready", "candidate", "rev", "built", 124))
            result = api.list_projects([{"name": "site", "source": {"path": "/private/source"}}, {"name": "new"}], app.db)
            self.assertEqual([p["name"] for p in result["projects"]], ["new", "site"])
            self.assertIsNone(result["projects"][0]["image_check"])
            site = result["projects"][1]
            self.assertEqual(site["image_check"]["counts"]["CRITICAL"], 1)
            self.assertEqual(site["image_check"]["findings"][0]["id"], "CVE-1")
            self.assertEqual(site["build"]["source_revision"], "rev")
            self.assertNotIn("/private/source", json.dumps(result))

    def test_dashboard_uses_named_candidate_snapshot(self):
        from dashboard import dashboard
        snapshot = {"build": ["ready", "image", "rev", "built", 1],
                    "scan": ["image", 1, '{"HIGH": 1}', '[]', None],
                    "trial": None, "repair": None, "lifecycle": ["image", 0]}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            with app.db() as con:
                con.execute("INSERT INTO last_success VALUES (?, ?)", ("site", json.dumps(snapshot)))
            response = api.list_projects([{"name": "site"}], app.db)
            response["projects"][0]["last_success"]["snapshot"]["build"][1] = "legacy-only"
            saved = dashboard.project_results_view(response)[5]["site"]
            self.assertEqual(saved["build"][1], "image")
            self.assertEqual(json.loads(saved["scan"][2]), {"HIGH": 1})

    def test_snapshot_details_decode_legacy_results_and_preserve_original(self):
        snapshot = {"build": ["ready", "image", "rev", "built", 1],
                    "scan": ["image", 1, '{"HIGH": 1}', '[{"id": "CVE-1"}]', None],
                    "trial": ["old", '[]', "image", '[{"id": "CVE-1"}]', None, "reason"],
                    "repair": None, "lifecycle": ["image", 0]}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            with app.db() as con:
                con.execute("INSERT INTO last_success VALUES (?, ?)", ("site", json.dumps(snapshot)))
            result = api.list_projects([{"name": "site"}], app.db)["projects"][0]["last_success"]
            self.assertEqual(result["snapshot"], snapshot)
            self.assertEqual(result["details"]["scan"]["counts"], {"HIGH": 1})
            self.assertEqual(result["details"]["trial"]["candidate_findings"][0]["id"], "CVE-1")
            self.assertFalse(result["details"]["lifecycle"]["end_of_support"])
            self.assertIsNone(result["details"]["repair"])
            self.assertIsNone(api.snapshot_details({"build": ["ready"]})["build"])
            snapshot["scan"][2] = "broken"
            self.assertIsNone(api.snapshot_details(snapshot)["scan"]["counts"])

    def test_dashboard_receives_sanitized_project_model(self):
        from dashboard import dashboard_controller
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "projects").mkdir()
            config = root / "config.yaml"
            config.write_text("projects:\n  - name: site\n    source:\n      type: directory\n      path: private-path\n    build: {}\n")
            with mock.patch.multiple(app, DB=root / "state.db", CONFIG=config, PROJECTS=root / "projects"), \
                 mock.patch.object(dashboard_controller.dashboard, "render", return_value="page") as render:
                self.assertEqual(app.render(), "page")
            project = render.call_args.args[0][1][0]
            self.assertEqual(project["source"], {"type": "directory"})
            self.assertNotIn("private-path", json.dumps(project))

    def test_project_configuration_summary_excludes_private_source_and_credentials(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            project = {"name": "site", "source": {"type": "directory", "path": "private"},
                       "build": {}, "image": "nginx:stable",
                       "publish": {"image": "ghcr.io/a/b:latest", "credential": "private-token-name"}}
            with app.db() as con:
                con.execute("INSERT INTO candidate_specs VALUES (?, ?, ?)", ("site", "id", "old"))
            data = api.list_projects([project], app.db)["projects"][0]
            self.assertEqual(data["configuration"], {"source_type": "directory", "image": "nginx:stable",
                "build_configured": True, "publication_destination": "ghcr.io/a/b:latest",
                "candidate_configuration_changed": True})
            self.assertNotIn("private", json.dumps(data))

    def test_projects_expose_comparison_and_prior_candidate_without_inventing_success(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            with app.db() as con:
                con.execute("INSERT INTO trials VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            ("site", "old", json.dumps([{"id": "CVE-1"}]), "new", "[]", None, "no repair", 10))
                con.execute("INSERT INTO last_success VALUES (?, ?)", ("site", json.dumps({"build": ["ready", "old"]})))
                con.execute("INSERT INTO scan_lifecycle VALUES (?, ?, ?)", ("site", "new", 0))
            site = api.list_projects([{"name": "site"}], app.db)["projects"][0]
            self.assertEqual(site["comparison"]["baseline_findings"][0]["id"], "CVE-1")
            self.assertEqual(site["last_success"]["snapshot"]["build"][1], "old")
            self.assertIs(site["lifecycle"]["end_of_support"], False)
            self.assertIsNone(site["repair"])

    def test_inventory_status_uses_current_evidence_and_recognizes_interrupted_checks(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = {"id": "one", "project": "site", "service": "web", "name": "web", "reference": "image", "image_id": "sha256:1", "actual_origin": "remote", "registry": {"state": "changed", "version": 2}, "scan": {"state": "error"}}
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", ("one", json.dumps(item)))
            service = api.list_stacks(app.db)["stacks"][0]["services"][0]
            self.assertEqual(service["status"], "update_available")
            item["registry"] = {"state": "running"}
            item["source"] = {"kind": "remote"}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id='one'", (json.dumps(item),))
            self.assertEqual(api.list_stacks(app.db, active=True)["stacks"][0]["services"][0]["status"], "running")
            self.assertEqual(api.list_stacks(app.db)["stacks"][0]["services"][0]["status"], "incomplete")

    def test_old_or_interrupted_inventory_does_not_report_live_results(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = {"id": "one", "project": "site", "service": "web", "name": "web", "reference": "image", "image_id": "sha256:1", "source": {"kind": "checking"}, "registry": {"state": "changed"}, "scan": {"state": "running"}}
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", ("one", json.dumps(item)))
            service = api.list_stacks(app.db)["stacks"][0]["services"][0]
            self.assertEqual(service["registry_state"], "unknown")
            self.assertEqual(service["scan_state"], "error")
            self.assertEqual(service["status"], "incomplete")
            self.assertIn('status-dot pending', app.render_node(set()))

    def test_inventory_exposes_update_evidence_without_source_paths(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = {"id": "one", "project": "site", "service": "web", "name": "web", "reference": "image", "image_id": "sha256:1", "actual_origin": "remote", "source": {"dockerfile": "/secret/path"}, "registry": {"state": "changed", "version": 2, "remote_config": "sha256:new"}, "scan": {"state": "complete", "eosl": False, "findings": [{"id": "CVE-1"}]}, "compose_tag": {"updates": [{"old": "image:1", "new": "image:2", "file": "/secret/path"}]}}
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", ("one", json.dumps(item)))
            data = api.list_stacks(app.db)
            service = data["stacks"][0]["services"][0]
            self.assertEqual(service["registry"]["remote_config"], "sha256:new")
            self.assertEqual(service["findings"][0]["id"], "CVE-1")
            self.assertEqual(service["tag_proposals"][0]["new"], "image:2")
            self.assertNotIn("/secret/path", json.dumps(data))

    def test_detailed_inventory_preserves_dashboard_and_limits_paths_by_default(self):
        from dashboard import dashboard_node
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = {"id": "one", "project": "site", "service": "web", "name": "web", "reference": "image", "image_id": "sha256:1", "actual_origin": "remote", "compose_files": "/private/compose.yml", "source": {"kind": "remote", "dockerfile": "/private/unused"}, "registry": {"state": "ok", "version": 2}, "scan": {"state": "complete", "eosl": True, "family": "alpine", "release": "3.1", "counts": {}}, "compose_tag": {"state": "unknown", "scope": "running"}, "configured_reference_state": "unknown"}
            run = ("complete", "done", 123)
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", ("one", json.dumps(item)))
                con.execute("INSERT INTO node_run VALUES (1, ?, ?, ?)", run)
            ordinary = json.dumps(api.list_stacks(app.db))
            detailed = api.list_stacks(app.db, include_details=True)
            self.assertNotIn("/private/compose.yml", ordinary)
            self.assertIn("/private/compose.yml", json.dumps(detailed))
            self.assertNotIn("/private/unused", json.dumps(detailed))
            adapted_run, adapted = dashboard_node.inventory_view(detailed)
            self.assertEqual(dashboard_node.render_node(set(), run, [item], app.csrf_token),
                             dashboard_node.render_node(set(), adapted_run, adapted, app.csrf_token))

    def test_api_storage_errors_and_invalid_json_are_structured(self):
        for path, target in (("/api/v1/operations/123", "get_operation"),
                             ("/api/v1/project-checks", "start_all_project_checks")):
            with self.subTest(path=path):
                handler = object.__new__(app.Handler)
                handler.path = path
                handler.wfile = io.BytesIO()
                handler.authenticate = mock.Mock(return_value=True)
                handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                handler.headers = {"Content-Type": "application/json", "Content-Length": "2"}
                handler.rfile = io.BytesIO(b"{}")
                with mock.patch.object(core_operations, target, side_effect=sqlite3.OperationalError("private path")):
                    (handler.do_GET if "/operations/" in path else handler.do_POST)()
                handler.send_response.assert_called_once_with(503)
                self.assertEqual(json.loads(handler.wfile.getvalue())["error"]["code"], "storage_unavailable")
                self.assertNotIn(b"private path", handler.wfile.getvalue())
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/project-checks"
        handler.wfile, handler.rfile = io.BytesIO(), io.BytesIO(b"{")
        handler.headers = {"Content-Type": "application/json", "Content-Length": "1"}
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        handler.do_POST()
        self.assertEqual(json.loads(handler.wfile.getvalue())["error"]["code"], "invalid_request")

    def test_malformed_support_flags_remain_unknown_without_changing_saved_data(self):
        item = {'id': 'id', 'project': 'site', 'service': 'web', 'name': 'web',
                'reference': 'image:tag', 'image_id': 'sha256:abc', 'actual_origin': 'remote',
                'source': {'kind': 'remote'}, 'registry': {'state': 'ok', 'version': 2},
                'scan': {'state': 'complete', 'counts': {'HIGH': 1}, 'eosl': 'false'},
                'compose_tag': {'state': 'complete'}}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', ('id', json.dumps(item)))
                con.execute('INSERT INTO scan_lifecycle VALUES (?, ?, ?)', ('site', 'image:tag', 'false'))
            service = api.list_stacks(app.db, include_details=True)['stacks'][0]['services'][0]
            self.assertEqual(service['status'], 'incomplete')
            self.assertIsNone(service['operating_system']['end_of_support'])
            self.assertIsNone(service['details']['scan']['eosl'])
            page = app.render_node(set())
            self.assertIn('status-dot pending', page)
            self.assertNotIn('System out of support', page)
            self.assertIsNone(api.list_projects([{'name': 'site'}], app.db)['projects'][0]['lifecycle']['end_of_support'])
            self.assertIsNone(api.snapshot_details({'lifecycle': ['image:tag', 'false']})['lifecycle']['end_of_support'])
            with app.db() as con:
                self.assertEqual(json.loads(con.execute('SELECT data FROM node_containers').fetchone()[0]), item)

    def test_malformed_inventory_returns_structured_error_without_disclosing_data(self):
        base = {'id': 'id', 'project': 'site', 'service': 'web', 'name': 'web',
                'reference': 'image:tag', 'image_id': 'sha256:abc'}
        bad_values = ({'scan': 'private-path'}, {'scan': {'counts': {'HIGH': 'private-path'}}},
                      {'base_digest': {'materials': ['private-path']}},
                      {'compose_tag': {'updates': ['private-path']}})
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            for bad in bad_values:
                with self.subTest(bad=bad):
                    with app.db() as con:
                        con.execute('INSERT OR REPLACE INTO node_containers VALUES (?, ?)', ('id', json.dumps({**base, **bad})))
                    handler = object.__new__(app.Handler)
                    handler.path, handler.wfile = '/api/v1/stacks?details=true', io.BytesIO()
                    handler.authenticate = mock.Mock(return_value=True)
                    handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
                    handler.do_GET()
                    handler.send_response.assert_called_once_with(503)
                    self.assertEqual(json.loads(handler.wfile.getvalue())['error']['code'], 'inventory_unavailable')
                    self.assertNotIn(b'private-path', handler.wfile.getvalue())

    def test_invalid_candidate_and_previous_support_are_unknown_and_not_rewritten(self):
        item = {'id': 'id', 'project': 'site', 'service': 'web', 'name': 'web',
                'reference': 'image:tag', 'image_id': 'sha256:abc',
                'candidate_check': {'state': 'complete', 'eosl': 'false'},
                'previous': {'scan': {'state': 'complete', 'eosl': 'false'}}}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', ('id', json.dumps(item)))
            details = api.list_stacks(app.db, include_details=True)['stacks'][0]['services'][0]['details']
            self.assertIsNone(details['candidate_check']['eosl'])
            self.assertIsNone(details['previous']['scan']['eosl'])
            with app.db() as con:
                self.assertEqual(json.loads(con.execute('SELECT data FROM node_containers').fetchone()[0]), item)

    def test_inventory_storage_failure_returns_structured_error_without_details(self):
        handler = object.__new__(app.Handler)
        handler.path = "/api/v1/stacks"
        handler.wfile = io.BytesIO()
        handler.authenticate = mock.Mock(return_value=True)
        handler.send_response, handler.send_header, handler.end_headers = mock.Mock(), mock.Mock(), mock.Mock()
        with mock.patch.object(api, "list_stacks", side_effect=sqlite3.OperationalError("private path")):
            handler.do_GET()
        handler.send_response.assert_called_once_with(503)
        self.assertEqual(json.loads(handler.wfile.getvalue())["error"]["code"], "inventory_unavailable")
        self.assertNotIn(b"private path", handler.wfile.getvalue())

    def test_inventory_exposes_results_without_internal_paths(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = {"id": "abc", "project": "site", "service": "web", "name": "site-web-1", "reference": "nginx:stable", "image_id": "sha256:123", "compose_files": "/private/compose.yaml", "scan": {"state": "complete", "eosl": False, "counts": {"CRITICAL": 1}}}
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            with app.db() as con:
                con.execute("INSERT INTO node_run VALUES (1, ?, ?, ?)", ("complete", "done", 123))
            result = api.list_stacks(app.db)
            self.assertEqual(result["stacks"][0]["services"][0]["vulnerabilities"]["CRITICAL"], 1)
            self.assertFalse(result["stacks"][0]["services"][0]["operating_system"]["end_of_support"])
            self.assertNotIn("/private", json.dumps(result))
            self.assertEqual(result["inventory"]["state"], "complete")
            self.assertEqual(result["inventory"]["updated_at"], 123)
