import tempfile
import json
import io
import urllib.parse
import unittest
from pathlib import Path
from unittest import mock

import app


class ChecksTest(unittest.TestCase):
    def test_manual_trivy_scans_candidate_by_immutable_id(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            project = {"name": "p", "source": {"type": "directory", "path": "p"}}
            image_id = "sha256:" + "a" * 64
            with mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.run_image_check", return_value=False) as scan:
                with app.db() as con:
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("p", "ready", "candidate:tag", "r", "ok", 1))
                    con.execute("INSERT INTO candidate_ids VALUES (?, ?, ?, ?)", ("p", "candidate:tag", image_id, "r"))
                app.CHECK_LOCK.acquire()
                app.run_single_check(project, "image")
                scan.assert_called_once_with({"name": "p", "image": "candidate:tag"}, source="docker", scan_ref=image_id)
                self.assertFalse(app.CHECK_LOCK.locked())

    def test_confirmation_displays_risks_and_unknown_visibility(self):
        handler = object.__new__(app.Handler)
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        handler.wfile = io.BytesIO()
        handler.confirmation("ticket", {"name": "samba", "publish": {"image": "ghcr.io/a/b:latest"}}, {"image": "candidate:tag", "image_id": "sha256:" + "a" * 64, "revision": "rev", "eosl": True, "counts": {"CRITICAL": 1, "HIGH": 2}})
        page = handler.wfile.getvalue().decode()
        self.assertIn("Non è stato ancora pubblicato nulla", page)
        self.assertIn("fuori supporto", page)
        self.assertIn("Critiche: 1", page)
        self.assertIn("Visibilità GHCR non verificata", page)
        self.assertIn('action="/publish"', page)

    def test_preview_cannot_publish_or_start_worker(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            config = root / "config.yaml"
            config.write_text('projects:\n- name: p\n  source:\n    type: directory\n    path: p\n  build: {}\n  publish:\n    image: ghcr.io/alice/p:latest\n    credential: ghcr\n')
            secret_dir = root / "secrets"
            secret_dir.mkdir()
            (secret_dir / "ghcr.json").write_text("{}")
            data = urllib.parse.urlencode({"csrf": app.csrf_token(), "name": "p"}).encode()
            handler = object.__new__(app.Handler)
            handler.path = "/publish-preview"
            handler.headers = {"Content-Length": str(len(data))}
            handler.rfile = io.BytesIO(data)
            handler.authenticate = mock.Mock(return_value=True)
            handler.confirmation = mock.Mock()
            handler.page = mock.Mock()
            candidate = {"image": "candidate:tag", "image_id": "sha256:" + "a" * 64, "revision": "rev", "counts": {}, "eosl": True}
            with mock.patch.object(app, "CONFIG", config), mock.patch.object(app, "SECRETS_DIR", secret_dir), mock.patch("app.candidate_for_publish", return_value=candidate), mock.patch("app.already_published", return_value=False), mock.patch("app.fingerprint", return_value="rev"), mock.patch("app.publish_candidate") as publish, mock.patch("app.threading.Thread") as thread:
                handler.do_POST()
            handler.confirmation.assert_called_once()
            handler.page.assert_not_called()
            publish.assert_not_called()
            thread.assert_not_called()

    def test_completed_publish_is_scoped_to_tag_and_image_id(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            with mock.patch.object(app, "DB", Path(tmp) / "state.db"):
                with app.db() as con:
                    con.execute("INSERT INTO publications VALUES (?, ?, ?, ?, ?, ?)", ("p", "ghcr.io/a/b:latest", "sha256:one", "complete", "ok", 1))
                self.assertTrue(app.already_published("p", "ghcr.io/a/b:latest", "sha256:one"))
                self.assertFalse(app.already_published("p", "ghcr.io/a/b:latest", "sha256:two"))
                self.assertFalse(app.already_published("p", "ghcr.io/a/b:other", "sha256:one"))

    def test_second_confirmation_cannot_repeat_completed_push(self):
        project = {"name": "p", "source": {"type": "directory", "path": "p"}, "build": {}, "publish": {"image": "ghcr.io/a/b:latest", "credential": "ghcr"}}
        candidate = {"image_id": "sha256:" + "a" * 64}
        ticket = "test-ticket"
        body = urllib.parse.urlencode({"csrf": app.csrf_token(), "ticket": ticket, "visibility_confirmed": "yes"}).encode()
        handler = object.__new__(app.Handler)
        handler.path = "/publish"
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler.authenticate = mock.Mock(return_value=True)
        handler.page = mock.Mock()
        with app.TICKET_LOCK:
            app.PUBLISH_TICKETS[ticket] = {"project": project, "candidate": candidate, "expires": app.time.time() + 60}
        with mock.patch("app.read_config", return_value="ignored"), mock.patch("app.validate", return_value={"projects": [project]}), mock.patch("app.candidate_for_publish", return_value=candidate), mock.patch("app.already_published", return_value=True), mock.patch("app.threading.Thread") as thread:
            handler.do_POST()
        thread.assert_not_called()
        self.assertIn("già stata pubblicata", handler.page.call_args.args[0])
        self.assertFalse(app.CHECK_LOCK.locked())

    def test_parse_renovate_results_and_incomplete_output(self):
        record = {"level": 20, "msg": "packageFiles with updates", "config": {"dockerfile": [{"deps": [{"depName": "alpine", "currentValue": "3.17", "replaceString": "alpine:3.17", "updates": [{"newValue": "3.24", "updateType": "minor"}]}, {"depName": "samba", "skipReason": "unspecified-version", "updates": []}]}]}}
        updates, partial = app.parse_renovate_output(json.dumps(record), "# FROM alpine:3.17\nFROM alpine:3.17\n")
        self.assertEqual((updates[0]["current"], updates[0]["new"]), ("3.17", "3.24"))
        self.assertIn("+FROM alpine:3.24", updates[0]["diff"])
        self.assertTrue(any("samba" in message and "versione non specificata" in message for message in partial))
        updates, partial = app.parse_renovate_output(json.dumps({"level": 40, "msg": "warning"}) + "\n" + json.dumps(record))
        self.assertTrue(partial)
        with self.assertRaises(ValueError):
            app.parse_renovate_output('{"msg":"unrelated"}')

    def test_renovate_diff_refuses_ambiguous_or_unrecognised_replacements(self):
        dep = {"depName": "alpine", "currentValue": "3.17", "replaceString": "alpine:3.17"}
        update = {"newValue": "3.24"}
        self.assertEqual(app.renovate_diff("FROM alpine:3.17\nFROM alpine:3.17\n", "Dockerfile", dep, update), "")
        self.assertEqual(app.renovate_diff("FROM alpine:3.17\n", "Dockerfile", dep, {"newValue": "3.24;bad"}), "")
        self.assertEqual(app.renovate_diff("FROM alpine:3.17\n", "Dockerfile", dep, {"newValue": "3.24", "newDigest": "sha256:abc"}), "")
        self.assertIn("+FROM alpine:3.24 AS builder", app.renovate_diff("FROM alpine:3.17 AS builder\n", "Dockerfile", dep, update))

    def test_renovate_scans_only_dockerfile_and_does_not_change_source(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            src = root / "projects" / "samba"
            src.mkdir(parents=True)
            content = "FROM alpine:3.17\n"
            (src / "Dockerfile").write_text(content)
            (src / "private.env").write_text("private-test")
            project = {"name": "samba", "source": {"type": "directory", "path": "samba"}, "build": {"dockerfile": "Dockerfile"}}
            report = {"msg": "packageFiles with updates", "config": {"dockerfile": [{"deps": [{"depName": "alpine", "currentValue": "3.17", "updates": [{"newValue": "3.24"}]}]}]}}
            result = mock.Mock(returncode=0, stdout=(json.dumps(report) + "\n").encode())
            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch.object(app, "PROJECTS", root / "projects"), mock.patch("app.subprocess.run", return_value=result) as run:
                app.CHECK_LOCK.acquire()
                app.run_renovate(project)
                self.assertEqual(run.call_args.kwargs["input"], content.encode())
                self.assertNotIn("private-test", repr(run.call_args))
                self.assertEqual((src / "Dockerfile").read_text(), content)
                with app.db() as con:
                    state, updates = con.execute("SELECT state, updates FROM renovate_checks").fetchone()
                self.assertEqual(state, "complete")
                self.assertEqual(json.loads(updates)[0]["new"], "3.24")

    def test_push_cannot_start_without_explicit_private_confirmation(self):
        handler = object.__new__(app.Handler)
        body = urllib.parse.urlencode({"csrf": app.csrf_token(), "ticket": "not-confirmed"}).encode()
        handler.path = "/publish"
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler.authenticate = mock.Mock(return_value=True)
        handler.page = mock.Mock()
        with mock.patch("app.threading.Thread") as thread:
            handler.do_POST()
        thread.assert_not_called()
        self.assertIn("Conferma di aver verificato la visibilità", handler.page.call_args.args[0])

    def test_changed_build_configuration_cannot_publish(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            image_id = "sha256:" + "a" * 64
            old = {"name": "p", "source": {"type": "directory", "path": "p"}, "build": {"dockerfile": "Dockerfile"}}
            changed = {**old, "build": {"dockerfile": "Differentfile"}}
            with mock.patch.object(app, "DB", root / "state.db"):
                with app.db() as con:
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("p", "ready", "candidate:tag", "r", "ok", 1))
                    con.execute("INSERT INTO candidate_ids VALUES (?, ?, ?, ?)", ("p", "candidate:tag", image_id, "r"))
                    con.execute("INSERT INTO candidate_specs VALUES (?, ?, ?)", ("p", image_id, app.build_spec_hash(old)))
                    con.execute("INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("p", "candidate:tag", 1, "{}", "[]"))
                self.assertEqual(app.candidate_for_publish(old)["image_id"], image_id)
                with self.assertRaises(ValueError):
                    app.candidate_for_publish(changed)

    def test_local_directory_build_scans_exact_candidate_and_detects_changes(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            projects = root / "projects"
            source = projects / "samba"
            source.mkdir(parents=True)
            (source / "Dockerfile").write_text("FROM alpine:3.17\n")
            project = {"name": "samba", "source": {"type": "directory", "path": "samba"}, "build": {"context": ".", "dockerfile": "Dockerfile"}}
            image_id = "sha256:" + "c" * 64
            def execute(args, **kwargs):
                result = mock.Mock()
                result.stdout = image_id
                if args[:2] == ["docker", "build"]:
                    self.assertNotEqual(Path(args[-1]), source)
                    self.assertEqual((Path(args[-1]) / "Dockerfile").read_text(), "FROM alpine:3.17\n")
                return result
            def scan(candidate, source):
                with app.db() as con:
                    con.execute("INSERT OR REPLACE INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("samba", candidate["image"], 1, json.dumps({"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}), "[]"))
                return True
            with mock.patch.object(app, "PROJECTS", projects), mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run", side_effect=execute), mock.patch("app.run_image_check", side_effect=scan), mock.patch("app.verify_proposal", return_value=("", "no changes")):
                app.CHECK_LOCK.acquire()
                app.build_candidate(project)
                candidate = app.candidate_for_publish(project)
                self.assertEqual(candidate["image_id"], image_id)
                self.assertEqual(candidate["revision"], app.directory_hash(source))
                (source / "Dockerfile").write_text("FROM alpine:3.24\n")
                self.assertNotEqual(app.fingerprint(project), candidate["revision"])

    def test_publication_requires_scanned_identity_and_uses_stdin_token(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            image_id = "sha256:" + "c" * 64
            project = {"name": "samba", "source": {"type": "directory", "path": "samba"}}
            calls = []
            def execute(args, **kwargs):
                calls.append((args, kwargs))
                result = mock.Mock()
                result.stdout = image_id
                return result
            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "SECRETS_DIR", root / "secrets"), mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run", side_effect=execute), mock.patch("app.fingerprint", return_value="rev"):
                app.save_credential("ghcr", "alice", "test-secret")
                self.assertEqual((root / "secrets/ghcr.json").stat().st_mode & 0o777, 0o600)
                with app.db() as con:
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("samba", "ready", "candidate:tag", "rev", "ok", 1))
                    con.execute("INSERT INTO candidate_ids VALUES (?, ?, ?, ?)", ("samba", "candidate:tag", image_id, "rev"))
                    con.execute("INSERT INTO candidate_specs VALUES (?, ?, ?)", ("samba", image_id, app.build_spec_hash(project)))
                    con.execute("INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("samba", "candidate:tag", 1, "{}", "[]"))
                app.CHECK_LOCK.acquire()
                app.publish_candidate(project, image_id, "ghcr.io/alice/samba:latest", "ghcr")
                with app.db() as con:
                    state = con.execute("SELECT state FROM publications").fetchone()[0]
                self.assertEqual(state, "complete")
                login = next(kwargs for args, kwargs in calls if args[:2] == ["docker", "login"])
                self.assertEqual(login["input"], "test-secret\n")
                self.assertTrue(any(args == ["docker", "tag", image_id, "ghcr.io/alice/samba:latest"] for args, _ in calls))
                self.assertNotIn("test-secret", repr([args for args, _ in calls]))
                self.assertFalse(any(path.name.startswith("docker-auth-") for path in root.iterdir()))

    def test_publish_refuses_stale_source_without_tag_or_push(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            image_id = "sha256:" + "d" * 64
            project = {"name": "samba", "source": {"type": "directory", "path": "samba"}}
            with mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run") as run, mock.patch("app.fingerprint", return_value="changed"):
                with app.db() as con:
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("samba", "ready", "candidate:tag", "old", "ok", 1))
                    con.execute("INSERT INTO candidate_ids VALUES (?, ?, ?, ?)", ("samba", "candidate:tag", image_id, "old"))
                    con.execute("INSERT INTO candidate_specs VALUES (?, ?, ?)", ("samba", image_id, app.build_spec_hash(project)))
                    con.execute("INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("samba", "candidate:tag", 1, "{}", "[]"))
                app.CHECK_LOCK.acquire()
                app.publish_candidate(project, image_id, "ghcr.io/alice/samba:latest", "ghcr")
                run.assert_not_called()
                with app.db() as con:
                    self.assertEqual(con.execute("SELECT state FROM publications").fetchone()[0], "error")

    def test_dashboard_uses_built_commit_and_keeps_previous_results_after_failure(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            config = root / "config.yaml"
            config.write_text('projects:\n- name: photo\n  source:\n    type: git_remote\n    url: https://example.com/a.git\n  build: {}\n')
            before, after = "a" * 40, "b" * 40
            counts = json.dumps({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0})
            findings = json.dumps([{"id": "CVE-1", "severity": "HIGH", "package": "lib", "installed": "1", "fixed": "2"}])
            with mock.patch.object(app, "DB", root / "state.db"), mock.patch.object(app, "CONFIG", config):
                with app.db() as con:
                    con.execute("INSERT INTO checks VALUES (?, ?, ?, ?, NULL)", ("photo", after, before, 1))
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("photo", "ready", "old:tag", before, "Scansione completata", 1))
                    con.execute("INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("photo", "old:tag", 1, counts, findings))
                page = app.render()
                self.assertIn("Novità disponibili", page)
                self.assertIn("Da aggiornare", page)
                self.assertIn("Risultato della candidata precedente", page)
                self.assertIn("Costruisci la nuova versione", page)
                app.remember_success("photo")
                app.save_build("photo", "error", "failed:tag", after, "Build fallita")
                with app.db() as con:
                    con.execute("UPDATE image_checks SET image=?, counts=NULL, findings=NULL, error=? WHERE name=?", ("failed:tag", "Errore Trivy", "photo"))
                page = app.render()
                self.assertIn("Build fallita", page)
                self.assertIn("old:tag", page)
                self.assertIn("CVE-1", page)
                self.assertIn("Ultima candidata riuscita", page)
                with app.db() as con:
                    con.execute("UPDATE checks SET fingerprint=? WHERE name=?", (before, "photo"))
                    con.execute("UPDATE builds SET state=?, image=?, commit_id=?, details=? WHERE name=?", ("ready", "old:tag", before, "Completata", "photo"))
                    con.execute("UPDATE image_checks SET image=?, counts=?, findings=?, error=NULL WHERE name=?", ("old:tag", counts, findings, "photo"))
                page = app.render()
                self.assertIn("Commit remoto e ultima candidata", page)
                self.assertNotIn("Novità disponibili", page)

    def test_unknown_remote_never_claims_candidate_is_current(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            config = root / "config.yaml"
            config.write_text('projects:\n- name: p\n  source:\n    type: git_remote\n    url: https://example.com/a.git\n  build: {}\n')
            with mock.patch.object(app, "DB", root / "state.db"), mock.patch.object(app, "CONFIG", config):
                with app.db() as con:
                    con.execute("INSERT INTO checks VALUES (?, ?, ?, ?, ?)", ("p", "a" * 40, "a" * 40, 1, "offline"))
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("p", "ready", "image:tag", "a" * 40, "ok", 1))
                page = app.render()
                self.assertIn("Stato remoto sconosciuto", page)
                self.assertNotIn("Commit remoto e ultima candidata", page)

    def test_build_rechecks_remote_after_clone(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            config = root / "config.yaml"
            config.write_text('projects:\n- name: photo\n  source:\n    type: git_remote\n    url: https://example.com/a.git\n  build: {}\n')
            project = app.validate(config.read_text())["projects"][0]
            def execute(args, **kwargs):
                result = mock.Mock()
                if args[:2] == ["git", "clone"]:
                    source = Path(args[-1])
                    source.mkdir()
                    (source / "Dockerfile").write_text("FROM scratch\n")
                result.stdout = "sha256:" + "c" * 64 if args[:3] == ["docker", "image", "inspect"] else "a" * 40
                return result
            def scan(candidate, source):
                with app.db() as con:
                    con.execute("INSERT OR REPLACE INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("photo", candidate["image"], 1, json.dumps({"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}), "[]"))
                return True
            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch.object(app, "CONFIG", config), mock.patch("app.subprocess.run", side_effect=execute), mock.patch("app.run_image_check", side_effect=scan), mock.patch("app.verify_proposal", return_value=("", "nessuna proposta")), mock.patch("app.fingerprint", return_value="b" * 40):
                app.CHECK_LOCK.acquire()
                app.build_candidate(project)
                page = app.render()
                self.assertIn("Novità disponibili", page)
                self.assertIn("aaaaaaaaaaaa", page)
                self.assertIn("bbbbbbbbbbbb", page)

    def test_only_successful_poll_requests_are_hidden_from_access_log(self):
        handler = object.__new__(app.Handler)
        with mock.patch.object(app.BaseHTTPRequestHandler, "log_message") as access_log:
            handler.log_message('%s %s %s', 'GET /?poll=1 HTTP/1.1', '200', '-')
            handler.log_message('%s %s %s', 'GET /status HTTP/1.0', '200', '-')
            self.assertEqual(access_log.call_count, 0)
            handler.log_message('%s %s %s', 'GET /?poll=1 HTTP/1.1', '500', '-')
            handler.log_message('%s %s %s', 'GET / HTTP/1.1', '200', '-')
            self.assertEqual(access_log.call_count, 2)

    def test_comparison_matches_cve_and_package_not_version(self):
        before = [{"id": "CVE-1", "package": "lib", "installed": "1"}, {"id": "CVE-2", "package": "old"}]
        after = [{"id": "CVE-1", "package": "lib", "installed": "2"}, {"id": "CVE-3", "package": "new"}]
        fixed, new, remaining = app.compare_findings(before, after)
        self.assertEqual([x["id"] for x in fixed], ["CVE-2"])
        self.assertEqual([x["id"] for x in new], ["CVE-3"])
        self.assertEqual([x["id"] for x in remaining], ["CVE-1"])

    def test_distro_proposals_are_limited_to_fixable_os_packages(self):
        original = "FROM my-custom-base:latest\nRUN true\n"
        for family, command in (("alpine", "apk upgrade --no-cache"), ("debian", "apt-get update"), ("ubuntu", "apt-get update"), ("redhat", "dnf upgrade -y")):
            findings = [{"class": "os-pkgs", "type": family, "package": "libfoo", "fixed": "2"},
                        {"class": "lang-pkgs", "type": "npm", "package": "evil", "fixed": "2"},
                        {"class": "os-pkgs", "type": family, "package": "unsafe;cmd", "fixed": "2"}]
            plan, _ = app.propose_os_upgrade(original, "Dockerfile", family, findings)
            self.assertIn(command, plan["diff"])
            self.assertEqual(plan["packages"], ["libfoo"])
            self.assertNotIn("upgrade", original)
        self.assertIsNone(app.propose_os_upgrade(original, "Dockerfile", "unknown", findings)[0])
        self.assertIsNone(app.propose_os_upgrade(original, "Dockerfile", "alpine", [])[0])

    def test_change_and_error_keep_original_baseline(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            source = root / "projects" / "example"
            source.mkdir(parents=True)
            (source / "Dockerfile").write_text("FROM scratch\n")
            project = {"name": "example", "source": {"type": "directory", "path": "example"}}
            with mock.patch.object(app, "PROJECTS", root / "projects"), mock.patch.object(app, "DB", root / "state.db"):
                app.run_check(project)
                with app.db() as con:
                    before = con.execute("SELECT fingerprint, previous FROM checks").fetchone()
                self.assertEqual(before[0], before[1])
                (source / "Dockerfile").write_text("FROM alpine\n")
                app.run_check(project)
                with app.db() as con:
                    changed = con.execute("SELECT fingerprint, previous FROM checks").fetchone()
                self.assertNotEqual(changed[0], changed[1])
                with mock.patch.object(app, "fingerprint", side_effect=ValueError("offline")):
                    app.run_check(project)
                with app.db() as con:
                    row = con.execute("SELECT fingerprint, previous, error FROM checks").fetchone()
                self.assertEqual(row, (*changed, "offline"))

    def test_rejects_source_outside_projects(self):
        with self.assertRaises(ValueError):
            app.validate("projects:\n - name: test\n   source:\n     type: directory\n     path: ../../etc\n")

    def test_scan_results_and_failure_are_distinct(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            project = {"name": "example", "image": "alpine:3.21"}
            report = {"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH", "PkgName": "lib", "FixedVersion": "2"}]}]}
            with mock.patch.object(app, "DB", Path(tmp) / "state.db"), mock.patch("app.subprocess.run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = json.dumps(report)
                app.run_image_check(project)
                with app.db() as con:
                    counts, error = con.execute("SELECT counts, error FROM image_checks").fetchone()
                self.assertEqual(json.loads(counts)["HIGH"], 1)
                self.assertIsNone(error)
                run.return_value.returncode = 1
                app.run_image_check(project)
                with app.db() as con:
                    counts_after, error = con.execute("SELECT counts, error FROM image_checks").fetchone()
                self.assertEqual(counts_after, counts)
                self.assertIsNotNone(error)

    def test_scanner_records_distro_and_target_type(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            report = {"Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04", "EOSL": True}}, "Results": [{"Class": "os-pkgs", "Type": "ubuntu", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "PkgName": "libc", "FixedVersion": "2"}]}]}
            with mock.patch.object(app, "DB", Path(tmp) / "state.db"), mock.patch("app.subprocess.run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = json.dumps(report)
                self.assertTrue(app.run_image_check({"name": "p", "image": "ubuntu:tag"}))
                with app.db() as con:
                    meta = con.execute("SELECT family, release FROM scan_metadata").fetchone()
                    findings = json.loads(con.execute("SELECT findings FROM image_checks").fetchone()[0])
                    lifecycle = con.execute("SELECT eosl FROM scan_lifecycle").fetchone()[0]
                self.assertEqual(meta, ("ubuntu", "24.04"))
                self.assertEqual((findings[0]["class"], findings[0]["type"]), ("os-pkgs", "ubuntu"))
                self.assertEqual(lifecycle, 1)

    def test_build_scans_candidate_without_publishing(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            project = {"name": "photo", "source": {"type": "git_remote", "url": "https://example.com/a.git", "branch": "main"}, "build": {"context": ".", "dockerfile": "docker/php/Dockerfile"}}
            commands = []

            def execute(args, **kwargs):
                commands.append(args)
                if args[:2] == ["git", "clone"]:
                    dockerfile = Path(args[-1]) / "docker/php/Dockerfile"
                    dockerfile.parent.mkdir(parents=True)
                    dockerfile.write_text("FROM scratch\n")
                result = mock.Mock()
                result.stdout = "sha256:" + "c" * 64 if args[:3] == ["docker", "image", "inspect"] else "a" * 40
                return result

            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run", side_effect=execute), mock.patch("app.run_image_check", return_value=True) as scan:
                app.CHECK_LOCK.acquire()
                app.build_candidate(project)
                with app.db() as con:
                    state, image, commit = con.execute("SELECT state, image, commit_id FROM builds").fetchone()
                self.assertEqual(state, "ready")
                self.assertEqual(commit, "a" * 40)
                self.assertTrue(image.startswith("imageria-candidate:photo-"))
                scan.assert_called_once_with({"name": "photo", "image": image}, source="docker")
                self.assertTrue(any(command[:2] == ["docker", "build"] for command in commands))
                self.assertFalse(any("push" in command for command in commands))

    def test_trial_preserves_baseline_and_compares_candidate(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            project = {"name": "photo", "source": {"type": "git_remote", "url": "https://example.com/a.git"}, "build": {"dockerfile": "Dockerfile"}}
            before = [{"id": "CVE-1", "package": "lib", "fixed": "2"}]
            after = [{"id": "CVE-2", "package": "other", "fixed": "3"}]

            def execute(args, **kwargs):
                if args[:2] == ["git", "clone"]:
                    source = Path(args[-1])
                    source.mkdir()
                    (source / "Dockerfile").write_text("FROM php:8.2-fpm-alpine\n")
                result = mock.Mock()
                result.stdout = "sha256:" + "c" * 64 if args[:3] == ["docker", "image", "inspect"] else "b" * 40
                return result

            def scan(candidate, source):
                with app.db() as con:
                    con.execute("INSERT OR REPLACE INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("photo", candidate["image"], 1, "{}", json.dumps(after)))
                return True

            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run", side_effect=execute), mock.patch("app.run_image_check", side_effect=scan), mock.patch("app.verify_proposal", return_value=("diff", "verificata")):
                with app.db() as con:
                    con.execute("INSERT INTO builds VALUES (?, ?, ?, ?, ?, ?)", ("photo", "ready", "old:tag", "a", "ok", 1))
                    con.execute("INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", ("photo", "old:tag", 1, "{}", json.dumps(before)))
                app.CHECK_LOCK.acquire()
                app.build_candidate(project)
                with app.db() as con:
                    baseline, old, candidate, new, proposal = con.execute("SELECT baseline_image, baseline_findings, candidate_image, candidate_findings, proposal FROM trials").fetchone()
                self.assertEqual(baseline, "old:tag")
                self.assertEqual(json.loads(old), before)
                self.assertEqual(json.loads(new), after)
                self.assertTrue(candidate.startswith("imageria-candidate:"))
                self.assertEqual(proposal, "diff")

    def test_verification_uses_immutable_candidate_and_preserves_scan(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            original = [{"id": "CVE-1", "class": "os-pkgs", "type": "debian", "package": "libfoo", "fixed": "2"}]
            calls = []
            def execute(args, **kwargs):
                calls.append(args)
                result = mock.Mock()
                result.stdout = "sha256:" + "a" * 64
                if args[:2] == ["docker", "build"]:
                    dockerfile = (Path(args[-1]) / "Dockerfile").read_text()
                    self.assertIn("FROM sha256:" + "a" * 64, dockerfile)
                    self.assertIn("--only-upgrade libfoo", dockerfile)
                return result
            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run", side_effect=execute), mock.patch("app.scan_image", return_value=([], "debian", "12", False)):
                with app.db() as con:
                    con.execute("INSERT INTO scan_metadata VALUES (?, ?, ?, ?)", ("p", "candidate:tag", "debian", "12"))
                diff, reason = app.verify_proposal({"name": "p"}, "candidate:tag", "FROM whatever\n", "Dockerfile", original)
                self.assertIn("--only-upgrade libfoo", diff)
                self.assertIn("Risolte 1", reason)
                with app.db() as con:
                    row = con.execute("SELECT state, findings, reference_id FROM repair_trials").fetchone()
                self.assertEqual(row, ("complete", "[]", "sha256:" + "a" * 64))
                self.assertFalse(any("push" in call for call in calls))

    def test_failed_verification_never_reports_success(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root = Path(tmp)
            findings = [{"id": "CVE-1", "class": "os-pkgs", "type": "alpine", "package": "foo", "fixed": "2"}]
            with mock.patch.object(app, "DATA", root), mock.patch.object(app, "DB", root / "state.db"), mock.patch("app.subprocess.run", side_effect=OSError("failed")):
                with app.db() as con:
                    con.execute("INSERT INTO scan_metadata VALUES (?, ?, ?, ?)", ("p", "candidate:tag", "alpine", "3"))
                diff, reason = app.verify_proposal({"name": "p"}, "candidate:tag", "FROM x\n", "Dockerfile", findings)
                self.assertIn("non è verificata", reason)
                with app.db() as con:
                    state, result = con.execute("SELECT state, findings FROM repair_trials").fetchone()
                self.assertEqual((state, result), ("error", None))


if __name__ == "__main__":
    unittest.main()
