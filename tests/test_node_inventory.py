import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app
from core import base_inspection
from core import node_inventory as node


class NodeInventoryTest(unittest.TestCase):
    def item(self):
        return {"id": "container", "project": "stack", "service": "web", "name": "stack-web-1", "reference": "nginx:stable", "image_id": "sha256:" + "a" * 64, "os": "linux", "arch": "amd64", "variant": "", "repo_digests": ["nginx@sha256:" + "b" * 64]}

    def test_remote_image_version_reads_oci_annotation_then_config_label(self):
        digest = "sha256:" + "b" * 64
        with mock.patch.object(node, "inspect_remote", return_value=(b"{}", {"annotations": {"org.opencontainers.image.version": "1.31.2"}})):
            self.assertEqual(node.remote_image_version("docker.io/library/nginx", digest), "1.31.2")

        config = {"config": {"Labels": {"org.opencontainers.image.version": "1.31.3"}}}
        with mock.patch.object(node, "inspect_remote", return_value=(b"{}", {})), mock.patch.object(
                node.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(config).encode())) as run:
            self.assertEqual(node.remote_image_version("docker.io/library/nginx", digest), "1.31.3")
        self.assertIn("--config", run.call_args.args[0])

    def test_current_floating_remote_tag_uses_selected_config_version(self):
        item = self.item()
        item["reference"] = "nginx:stable"
        manifest = {"config": {"digest": item["image_id"]}}
        config_manifest = {"annotations": {"org.opencontainers.image.version": "1.31.2"}}
        with mock.patch.object(node, "inspect_remote", side_effect=[(b'{"current":true}', manifest), (b"{}", config_manifest)]):
            result = node.compare_registry(item)
        self.assertEqual(result["state"], "ok")
        self.assertEqual(result["image_version"], "1.31.2")

    def test_inventory_uses_only_compose_and_never_stores_environment(self):
        item = self.item()
        docker_container = {"Id": "container", "Name": "/stack-web-1", "Image": item["image_id"], "Config": {"Image": "nginx:stable", "Labels": {"com.docker.compose.project": "stack", "com.docker.compose.service": "web"}, "Env": ["SECRET=private"]}}
        image = {"Os": "linux", "Architecture": "amd64", "RepoDigests": item["repo_digests"]}
        with mock.patch.object(node.subprocess, "run", return_value=mock.Mock(stdout="container\n")) as ps, mock.patch.object(node, "docker_json", side_effect=[[docker_container], [image], []]):
            results = node.inventory()
        self.assertEqual({key: results[0][key] for key in item}, item)
        self.assertNotIn("private", json.dumps(results))
        self.assertEqual(ps.call_args.args[0][:3], ["docker", "ps", "--all"])

    def test_missing_image_does_not_discard_running_container(self):
        item = self.item()
        container = {"Id": "container", "Name": "/stack-web-1", "Image": item["image_id"], "Config": {"Image": item["reference"], "Labels": {"com.docker.compose.project": "stack", "com.docker.compose.service": "web"}}}
        with mock.patch.object(node.subprocess, "run", return_value=mock.Mock(stdout="container\n")), mock.patch.object(node, "docker_json", side_effect=[[container], subprocess.CalledProcessError(1, "docker"), subprocess.CalledProcessError(1, "docker")]):
            results = node.inventory()
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["repo_digests"])
        self.assertEqual(node.compare_registry(results[0])["state"], "unknown")

    def test_dashboard_distinguishes_errors_and_risks(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item["registry"] = {"state": "unknown", "detail": "Registry non verificabile"}
            item["scan"] = {"state": "complete", "counts": {"CRITICAL": 1}, "findings": [], "eosl": True}
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn("Unverified", page)
            self.assertIn("System out of support", page)
            self.assertIn("Critical 1", page)
            self.assertIn("action=\"/node-check\"", page)
            self.assertNotIn("action=\"/publish\"", page)

    def test_missing_cve_counts_are_not_reported_as_zero(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "remote"}, registry={"state": "ok", "version": 2},
                        scan={"state": "complete", "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn("CVE: unverified", page)
            self.assertIn("Scan results unavailable.", page)
            self.assertIn("The Trivy vulnerability results are unavailable", page)
            self.assertNotIn("No CVEs detected", page)
            self.assertNotIn("0 critical", page)

    def test_rows_grouped_by_stack_show_all_checks_and_cve_counts(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item["source"] = {"kind": "local"}
            item["base_digest"] = {"state": "ok"}
            item["from_pull_check"] = {"state": "current"}
            item["renovate"] = {"state": "ok"}
            item["registry"] = {"state": "not_applicable"}
            item["scan"] = {"state": "complete", "counts": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "UNKNOWN": 5}, "findings": [], "eosl": False}
            other = dict(item, id="second", service="api", name="stack-api-1", scan={"state": "error"}, registry={"state": "ok"})
            foreign = dict(other, id="third", project="altro", name="altro-api-1")
            with app.db() as con:
                for record in (item, other, foreign):
                    con.execute("INSERT INTO node_containers VALUES (?, ?)", (record["id"], json.dumps(record)))
            page = app.render_node(set())
            self.assertEqual(page.count('class="stack"'), 2)
            self.assertEqual(page.count('class="service-row"'), 3)
            self.assertIn('status-dot ok', page)
            self.assertIn('status-dot pending', page)
            self.assertIn('1 critical', page)
            self.assertIn('14 other', page)
            self.assertIn('Unverified', page)
            self.assertIn('No update detected', page)
            self.assertIn('CVE: unverified', page)
            self.assertIn('data-detail="service-container"', page)
            self.assertIn('2 services', page)

    def test_bollino_depends_on_possible_action_and_worst_stack_service(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            base_item = self.item()
            base_item.update(source={"kind": "remote"}, registry={"state": "ok", "version": 2}, compose_tag={"state": "complete"}, scan={"state": "complete", "counts": {"CRITICAL": 3, "HIGH": 77}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (base_item["id"], json.dumps(base_item)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            self.assertIn('No update detected', page)
            summary = page.split('class="service-summary">', 1)[1].split('</summary>', 1)[0]
            self.assertIn('CVE', summary)
            self.assertIn('cve-pill error', summary)
            self.assertIn('cve-pill warning', summary)
            self.assertIn('Critical 3', page)
            self.assertIn('New tag versions · Renovate', page)
            suggested = dict(base_item, id="suggested", service="worker",
                             compose_tag={"state": "updates", "updates": [{"old": "app:1", "new": "app:2"}]})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (suggested["id"], json.dumps(suggested)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            self.assertIn('Review suggested updates', page)
            # A different registry digest is an available pull, not a proven CVE fix.
            changed = dict(base_item, id="changed", service="api", registry={"state": "changed", "version": 2})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (changed["id"], json.dumps(changed)))
            page = app.render_node(set())
            self.assertIn('status-dot warning', page)
            self.assertIn('Update available', page)
            self.assertIn('<span class="status-dot warning"></span><h3>stack</h3>', page)
            self.assertIn('data-status="warning"', page)
            self.assertIn('data-detail="stack-stack" open><summary', page)

    def test_renovate_partial_proposal_and_eol_are_actionable(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "local"}, registry={"state": "not_applicable"}, renovate={"state": "partial", "updates": [{"dependency": "alpine", "current": "3.19", "new": "3.20", "diff": "--- Dockerfile\n+++ Dockerfile\n-FROM alpine:3.19\n+FROM alpine:3.20\n"}]}, base_digest={"state": "ok"}, scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('Newer base tag suggested', page)
            self.assertNotIn('status-dot error', page)
            self.assertIn('Partial analysis', page)
            item.update(renovate={"state": "ok"}, scan={"state": "complete", "counts": {}, "eosl": True})
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            page = app.render_node(set())
            self.assertIn('status-dot error', page)
            self.assertIn('System out of support', page)

    def test_external_cves_are_details_and_scan_failure_leaves_lifecycle_unknown(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "remote"}, actual_origin="remote", registry={"state": "ok", "version": 2}, compose_tag={"state": "complete"}, scan={"state": "complete", "counts": {"CRITICAL": 3, "HIGH": 77}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            summary = page.split('class="service-summary">', 1)[1].split('</summary>', 1)[0]
            self.assertIn('CVE', summary)
            self.assertIn('cve-pill error', summary)
            self.assertIn('cve-pill warning', summary)
            self.assertIn('Critical 3', page)
            item['scan'] = {"state": "error", "detail": "Scansione non disponibile"}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            page = app.render_node(set())
            self.assertIn('status-dot pending', page)
            self.assertIn('Scansione non disponibile', page)

    def test_local_cves_do_not_change_bollino_and_from_refresh_is_yellow(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "local"}, actual_origin="local", registry={"state": "not_applicable"}, renovate={"state": "ok"}, base_digest={"state": "ok"}, from_pull_check={"state": "current"}, scan={"state": "complete", "counts": {"CRITICAL": 4}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            self.assertIn('4 critical', page)
            self.assertIn('cve-pill error', page)
            self.assertNotIn('cve-pill warning', page)
            item['renovate'] = {"state": "updates", "updates": [{"dependency": "alpine", "current": "3.19", "new": "3.20", "diff": ""}]}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            page = app.render_node(set())
            self.assertNotIn('status-dot error', page)
            self.assertIn('a FROM change could not be confirmed', page)
            item['renovate'] = {"state": "updates", "updates": [{"dependency": "php", "current": "8.4-fpm", "new": "8.6-fpm", "diff": "--- Dockerfile\n+++ Dockerfile\n-FROM php:8.4-fpm\n+FROM php:8.6-fpm\n"}]}
            item['base_digest'] = {"state": "unknown"}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            page = app.render_node(set())
            self.assertNotIn('status-dot error', page)
            self.assertIn('Newer base tag suggested', page)
            self.assertNotIn('proposta non è confermata per questo servizio', page)
            item['base_digest'] = {"state": "changed"}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            self.assertIn('status-dot warning', app.render_node(set()))

    def test_unknown_origin_never_inherits_a_guess_from_registry(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "unknown"}, registry={"state": "ok", "version": 2}, compose_tag={"state": "complete"}, scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot pending', page)
            self.assertIn('Source type is unconfirmed', page)

    def test_missing_new_tag_suggestion_check_does_not_hide_current_runtime_status(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "remote"}, registry={"state": "ok", "version": 2}, scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            self.assertIn('No update detected · other checks incomplete', page)
            self.assertIn('Check not yet performed', page)

    def test_local_base_current_no_cves_green_with_partial_renovate_disclosed(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "local"}, actual_origin="local", registry={"state": "not_applicable"}, renovate={"state": "unknown"}, base_digest={"state": "ok"}, from_pull_check={"state": "current"}, scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            self.assertIn('No update detected · other checks incomplete', page)
            self.assertIn('Source changes are not yet compared', page)
            self.assertIn('No --pull needed', page)

    def test_changed_dockerfile_from_tag_recommends_pull_build(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "local"}, actual_origin="local",
                        registry={"state": "not_applicable"},
                        from_pull_check={"state": "pull_required", "detail": "Base tag moved."},
                        base_digest={"state": "unknown"},
                        scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot warning', page)
            self.assertIn('Build image source changed: build with --pull', page)
            self.assertIn('Rebuild with --pull', page)

    def test_complete_from_pull_check_can_be_green_while_provenance_stays_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "local"}, actual_origin="local", registry={"state": "not_applicable"}, renovate={"state": "ok"}, base_digest={"state": "probable"}, from_pull_check={"state": "current"}, scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot ok', page)
            self.assertIn('The actual base is unverified', page)
            item.update(base_digest={"state": "ok"}, scan={"state": "error"})
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            self.assertIn('status-dot pending', app.render_node(set()))

    def test_registry_match_replaces_opaque_origin_label(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "unknown"}, registry={"state": "ok", "version": 2}, compose_tag={"state": "complete"}, scan={"state": "complete", "counts": {"HIGH": 2}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('Tag compared with registry', page)
            self.assertIn('status-dot pending', page)
            self.assertIn('Source type is unconfirmed', page)
            item['registry'] = {'state': 'changed', 'version': 2}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            page = app.render_node(set())
            self.assertIn('status-dot warning', page)
            self.assertIn('Pull available', page)

    def test_cve_counts_do_not_change_local_or_stack_bollino(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "local"}, actual_origin="local", registry={"state": "not_applicable"}, renovate={"state": "ok"}, base_digest={"state": "ok"}, from_pull_check={"state": "current"}, scan={"state": "complete", "counts": {"CRITICAL": 99, "HIGH": 5}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            summary = page.split('class="service-summary">', 1)[1].split('</summary>', 1)[0]
            self.assertIn('status-dot ok', summary)
            self.assertIn('99 critical', summary)
            self.assertIn('5 other', summary)
            self.assertIn('cve-pill error', summary)
            self.assertIn('cve-pill warning', summary)
            self.assertIn('<span class="status-dot ok"></span><h3>stack</h3>', page)
            self.assertIn('data-status="ok"', page)
            self.assertIn('data-detail="stack-stack"><summary', page)
            self.assertIn('Trivy findings remain available', page)
            item['base_digest'] = {'state': 'changed'}
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            self.assertIn('status-dot warning', app.render_node(set()))
            item['base_digest'] = {'state': 'ok'}
            item['scan']['eosl'] = True
            with app.db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
            self.assertIn('status-dot error', app.render_node(set()))

    def test_unknown_lifecycle_is_not_reported_as_supported(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "remote"}, actual_origin="remote", registry={"state": "ok", "version": 2}, scan={"state": "complete", "counts": {"CRITICAL": 1}, "eosl": None})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('status-dot pending', page)
            self.assertIn('did not determine operating system support', page)
            self.assertIn('Critical 1', page)

    def test_remote_project_scan_badge_does_not_depend_on_cve_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / 'config.yaml'
            config.write_text('projects:\n- name: p\n  source:\n    type: directory\n    path: p\n  image: alpine:3.21\n')
            counts = {"CRITICAL": 3, "HIGH": 10, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
            with mock.patch.object(app, 'DB', root / 'state.db'), mock.patch.object(app, 'CONFIG', config), mock.patch.object(app, 'PROJECTS', root / 'projects'):
                with app.db() as con:
                    con.execute('INSERT INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)', ('p', 'alpine:3.21', 1, json.dumps(counts), '[]'))
                    con.execute('INSERT INTO scan_lifecycle VALUES (?, ?, ?)', ('p', 'alpine:3.21', 0))
                page = app.render()
                scan = page.split('<b>4 · Trivy scan</b>', 1)[1].split('</section>', 1)[0]
                self.assertIn('class="ok">Scan complete', scan)
                self.assertIn('Critical 3', scan)
                self.assertIn('High 10', scan)
                with app.db() as con:
                    con.execute('UPDATE scan_lifecycle SET eosl=1 WHERE name=?', ('p',))
                page = app.render()
                scan = page.split('<b>4 · Trivy scan</b>', 1)[1].split('</section>', 1)[0]
                self.assertIn('class="warning">Out of support', scan)

    def test_tabs_and_preserved_expand_state_are_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "config.yaml"
            config.write_text("projects: []\n")
            with mock.patch.object(app, "DB", root / "state.db"), mock.patch.object(app, "CONFIG", config):
                page = app.render()
            self.assertIn('id="tab-local"', page)
            self.assertIn('id="tab-remote"', page)
            self.assertIn('id="panel-remote" hidden', page)
            self.assertIn('/api/v1/stacks?details=true&poll=1', page)
            self.assertIn('/api/v1/projects?poll=1', page)
            self.assertIn('pendingProjectRefresh', page)
            self.assertIn("sessionStorage.setItem('imageria-tab'", page)
            self.assertIn("detail.open = open.get(detail.dataset.detail)", page)
            self.assertEqual(page.count('id="node-grid"'), 1)
            self.assertEqual(page.count('id="project-grid"'), 1)

    def test_compare_platform_config_and_manifest_digest(self):
        item = self.item()
        raw = json.dumps({"schemaVersion": 2, "config": {"digest": item["image_id"]}}).encode()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        index_raw = json.dumps({"manifests": [{"digest": digest, "platform": {"os": "linux", "architecture": "amd64"}}, {"digest": "sha256:" + "c" * 64, "platform": {"os": "linux", "architecture": "arm64"}}]}).encode()
        with mock.patch.object(node, "inspect_remote", side_effect=[(index_raw, json.loads(index_raw)), (raw, json.loads(raw))]) as inspect:
            result = node.compare_registry(item)
        self.assertEqual(result["state"], "ok")
        self.assertEqual(result["platform_manifest"], digest)
        self.assertEqual(inspect.call_args_list[0].args[0], "docker.io/library/nginx:stable")
        item["image_id"] = "sha256:" + "d" * 64
        with mock.patch.object(node, "inspect_remote", side_effect=[(index_raw, json.loads(index_raw)), (raw, json.loads(raw))]):
            self.assertEqual(node.compare_registry(item)["state"], "changed")

    def test_ambiguous_platform_or_wrong_child_is_unknown(self):
        item = self.item()
        entry = {"digest": "sha256:" + "b" * 64, "platform": {"os": "linux", "architecture": "amd64"}}
        with mock.patch.object(node, "inspect_remote", return_value=(b"{}", {"manifests": [entry, entry]})):
            self.assertEqual(node.compare_registry(item)["state"], "unknown")
        with mock.patch.object(node, "inspect_remote", side_effect=[(b"{}", {"manifests": [entry]}), (b"{}", {"config": {"digest": item["image_id"]}})]):
            self.assertEqual(node.compare_registry(item)["state"], "unknown")

    def test_local_image_and_private_registry_are_not_marked_ok(self):
        item = self.item()
        item["repo_digests"] = []
        with mock.patch.object(node, "inspect_remote") as inspect:
            self.assertEqual(node.compare_registry(item)["state"], "unknown")
            inspect.assert_not_called()
        item["repo_digests"] = ["nginx@sha256:" + "b" * 64]
        with mock.patch.object(node, "inspect_remote", side_effect=subprocess.CalledProcessError(1, "skopeo")):
            self.assertEqual(node.compare_registry(item)["state"], "unknown")

    def test_modern_index_digest_matching_remote_is_not_false_update(self):
        item = self.item()
        child = json.dumps({"config": {"digest": "sha256:" + "f" * 64}}).encode()
        child_digest = "sha256:" + hashlib.sha256(child).hexdigest()
        index = json.dumps({"manifests": [{"digest": child_digest, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        index_digest = "sha256:" + hashlib.sha256(index).hexdigest()
        item.update(image_id=index_digest, descriptor=index_digest, repo_digests=["nginx@" + index_digest])
        with mock.patch.object(node, "inspect_remote", side_effect=[(index, json.loads(index)), (child, json.loads(child))]):
            self.assertEqual(node.compare_registry(item)["state"], "ok")

    def test_modern_changed_index_compares_platform_configs(self):
        item = self.item()
        def manifest(config):
            raw = json.dumps({"config": {"digest": config}}).encode()
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            index = json.dumps({"manifests": [{"digest": digest, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
            return index, raw
        new_index, new_child = manifest("sha256:" + "c" * 64)
        old_index, old_child = manifest("sha256:" + "d" * 64)
        old_digest = "sha256:" + hashlib.sha256(old_index).hexdigest()
        item.update(image_id=old_digest, descriptor=old_digest, repo_digests=["nginx@" + old_digest])
        values = [(v, json.loads(v)) for v in (new_index, new_child, old_index, old_child)]
        with mock.patch.object(node, "inspect_remote", side_effect=values):
            self.assertEqual(node.compare_registry(item)["state"], "changed")
        with mock.patch.object(node, "inspect_remote", side_effect=values[:2] + [subprocess.CalledProcessError(1, "skopeo")]):
            self.assertEqual(node.compare_registry(item)["state"], "unknown")

    def test_untagged_pulled_image_uses_verified_origin_and_descriptor(self):
        item = self.item()
        old = json.dumps({"config": {"digest": "sha256:" + "a" * 64}}).encode()
        current = json.dumps({"config": {"digest": "sha256:" + "b" * 64}}).encode()
        old_digest = 'sha256:' + hashlib.sha256(old).hexdigest()
        item.update(image_id=old_digest, descriptor=old_digest, repo_digests=[], pull_repositories=['docker.io/library/nginx'])
        with mock.patch.object(node, 'inspect_remote', side_effect=[(current, json.loads(current)), (old, json.loads(old))]):
            self.assertEqual(node.compare_registry(item)['state'], 'changed')
        item['pull_repositories'] = ['docker.io/library/other']
        with mock.patch.object(node, 'inspect_remote') as inspect:
            self.assertEqual(node.compare_registry(item)['state'], 'unknown')
            inspect.assert_not_called()
        item['pull_repositories'] = ['docker.io/library/nginx']
        item['descriptor'] = ''
        with mock.patch.object(node, 'inspect_remote') as inspect:
            self.assertEqual(node.compare_registry(item)['state'], 'unknown')
            inspect.assert_not_called()

    def test_pull_identity_fallback_is_used_only_for_matching_unambiguous_origin(self):
        from core import base_inspection
        item = self.item()
        image = {'Id': item['image_id'], 'Descriptor': {'digest': item['image_id']}, 'Identity': {'Pull': [{'Repository': 'docker.io/library/nginx'}]}}
        with mock.patch.object(base_inspection, 'docker_api', return_value=image):
            info = base_inspection.docker_pull_identity(item)
        self.assertEqual(info['repositories'], ['docker.io/library/nginx'])
        self.assertEqual(info['descriptor'], item['image_id'])
        image['Identity']['Build'] = [{'Ref': 'x'}]
        with mock.patch.object(base_inspection, 'docker_api', return_value=image):
            self.assertEqual(base_inspection.docker_pull_identity(item), {})
        image['Identity'].pop('Build')
        image['Id'] = 'sha256:' + 'f' * 64
        with mock.patch.object(base_inspection, 'docker_api', return_value=image):
            self.assertEqual(base_inspection.docker_pull_identity(item), {})

    def test_service_guidance_distinguishes_known_actions_from_unknown_fixes(self):
        scan = {'state': 'complete', 'counts': {'CRITICAL': 1}, 'eosl': False}
        local_base = {'state': 'ok'}
        no_tag = {'state': 'unknown'}
        no_renovate = {'state': 'unknown'}
        text = app.node_next_steps(True, 'not_applicable', scan, local_base, no_renovate, no_tag, core_complete=True)
        self.assertIn('No update detected', text)
        self.assertIn('Trivy findings remain available', text)
        self.assertNotIn('pull it and recreate', text)
        text = app.node_next_steps(False, 'changed', scan, {}, no_renovate, no_tag)
        self.assertIn('pull it and recreate', text)
        self.assertIn('It is not yet known whether this will fix the CVEs', text)
        text = app.node_next_steps(True, 'not_applicable', scan, {'state': 'changed'}, {'state': 'ok'}, {'state': 'not_applicable'})
        self.assertIn('local rebuild', text)
        text = app.node_next_steps(False, 'ok', {'state': 'complete', 'counts': {}, 'eosl': True}, {}, no_renovate, no_tag)
        self.assertIn('supported distribution version', text)

    def test_remote_descriptor_is_retrieved_even_with_repo_digest(self):
        from core import base_inspection
        from core import compose_renovate
        item = self.item()
        item.update(descriptor='', compose_dir='', compose_files='')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with mock.patch.object(node, 'inventory', return_value=[item]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'remote'}), mock.patch.object(base_inspection, 'docker_origin', return_value='remote'), mock.patch.object(base_inspection, 'docker_pull_identity', return_value={'descriptor': item['image_id'], 'repositories': ['docker.io/library/nginx']}) as identity, mock.patch.object(node, 'compare_registry', return_value={'state': 'ok'}) as compare, mock.patch.object(compose_renovate, 'check_stack', return_value={}):
                node.perform(app.db, mock.Mock(return_value=([], '', '', None)), stack='stack')
            identity.assert_called_once()
            self.assertEqual(compare.call_args.args[0]['descriptor'], item['image_id'])
            with app.db() as con:
                self.assertIn('Stack stack check finished', con.execute('SELECT detail FROM node_run').fetchone()[0])

    def test_stale_registry_prompts_specific_stack_check(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            item = self.item()
            item.update(registry={'state': 'changed'}, scan={'state': 'complete', 'counts': {}, 'eosl': False})
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', (item['id'], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('Previous result: check the stack again', page)
            self.assertNotIn('Pull available: open for details', page)

    def test_pulled_registry_image_is_reported_as_needing_container_recreation(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            item = self.item()
            current = 'sha256:' + 'c' * 64
            item.update(actual_origin='remote', source={'kind': 'remote'},
                        registry={'state': 'changed', 'version': 2, 'remote_config': current},
                        configured_image_id=current, image_relation='different',
                        scan={'state': 'complete', 'counts': {}, 'eosl': False},
                        compose_tag={'state': 'complete'})
            with app.db() as con:
                con.execute('INSERT INTO node_containers VALUES (?, ?)', (item['id'], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn('Image pulled: recreate service', page)
            self.assertIn('running container still uses the previous image', page)
            self.assertNotIn('Pull available: open for details', page)

    def test_stack_check_keeps_other_stack_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            other = dict(item, id="other", project="another", scan={"state": "complete", "counts": {"HIGH": 9}})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (other["id"], json.dumps(other)))
            with mock.patch.object(node, "inventory", return_value=[item, other]), mock.patch.object(node, "compose_sources", return_value={"kind": "remote"}), mock.patch.object(node, "compare_registry", return_value={"state": "ok"}):
                scanner = mock.Mock(return_value=([], "alpine", "3.20", False))
                node.perform(app.db, scanner, stack="stack")
            scanner.assert_called_once()
            with app.db() as con:
                stored = json.loads(con.execute("SELECT data FROM node_containers WHERE id=?", ("other",)).fetchone()[0])
            self.assertEqual(stored, other)

    def test_compose_local_source_and_renovate_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            compose = root / "compose.yaml"
            compose.write_text("services: {}")
            dockerfile = root / "Dockerfile"
            dockerfile.write_text("FROM alpine:3.20\n")
            item = dict(self.item(), compose_dir=str(root), compose_files=str(compose))
            report = {"services": {"web": {"build": {"context": str(root), "dockerfile": "Dockerfile"}}}}
            with mock.patch.dict(node.os.environ, {"IMAGERIA_STACKS_ROOT": str(root)}), mock.patch.object(node.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(report))):
                source = node.compose_sources(item)
            self.assertEqual(source["kind"], "local")
            result = node.renovate_local(source, mock.Mock(return_value=([], ["versione non valutata"])))
            self.assertEqual(result["state"], "partial")
            self.assertEqual(result["warnings"], ["versione non valutata"])
            self.assertEqual(dockerfile.read_text(), "FROM alpine:3.20\n")

    def test_compose_source_extracts_external_from_tags_and_marks_unresolved_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            compose = root / "compose.yaml"
            compose.write_text("services: {}")
            dockerfile = root / "Dockerfile"
            dockerfile.write_text("ARG BASE=alpine:edge\nFROM --platform=linux/arm64 alpine:edge AS base\nFROM base AS runtime\nCOPY --from=nginx:latest /etc/nginx/nginx.conf /nginx.conf\nCOPY --from=docs / /docs\nCOPY --from=image-source /etc/os-release /os-release\nFROM ${BASE}\n")
            item = dict(self.item(), compose_dir=str(root), compose_files=str(compose))
            report = {"services": {"web": {"build": {"context": str(root), "dockerfile": "Dockerfile", "additional_contexts": ["docs=./docs", "image-source=docker-image://busybox:latest"]}}}}
            with mock.patch.dict(node.os.environ, {"IMAGERIA_STACKS_ROOT": str(root)}), mock.patch.object(node.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(report))):
                source = node.compose_sources(item)
        self.assertEqual(source["declared_bases"], ["alpine:edge", "base", "${BASE}"])
        self.assertEqual(source["from_references"], [
            {"reference": "alpine:edge", "platform": {"os": "linux", "architecture": "arm64"}, "source": "FROM"},
            {"reference": "nginx:latest", "platform": None, "source": "COPY --from"},
            {"reference": "busybox:latest", "platform": None, "source": "COPY --from"},
        ])
        self.assertIn("uses a build argument", source["from_unchecked"][0])

    def test_compose_sources_explains_paths_outside_authorized_root(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            compose = Path(outside) / "compose.yaml"
            compose.write_text("services: {}")
            item = dict(self.item(), compose_dir=outside, compose_files=str(compose))
            with mock.patch.dict(node.os.environ, {"IMAGERIA_STACKS_ROOT": str(root)}):
                source = node.compose_sources(item)
            self.assertEqual(source["kind"], "unknown")
            self.assertIn("outside IMAGERIA_STACKS_ROOT", source["detail"])

    def test_compose_sources_distinguishes_compose_resolution_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            compose = root / "compose.yaml"
            compose.write_text("services: {}")
            item = dict(self.item(), compose_dir=str(root), compose_files=str(compose))
            failure = subprocess.CalledProcessError(1, "docker compose")
            with mock.patch.dict(node.os.environ, {"IMAGERIA_STACKS_ROOT": str(root)}), mock.patch.object(node.subprocess, "run", side_effect=failure):
                source = node.compose_sources(item)
            self.assertEqual(source["kind"], "unknown")
            self.assertIn("Docker Compose cannot resolve", source["detail"])

    def test_local_build_skips_destination_registry_and_base_stays_unknown(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            source = {"kind": "local", "dockerfile": str(Path(tmp) / "Dockerfile"), "from_references": [{"reference": "alpine:3.20"}]}
            Path(source["dockerfile"]).write_text("FROM alpine:3.20\n")
            with mock.patch.object(node, "inventory", return_value=[item]), mock.patch.object(node, "compose_sources", return_value=source), mock.patch.object(node, "compare_registry") as registry, mock.patch.object(base_inspection, "check_from_references", return_value={"state": "unknown", "checks": [], "detail": "Registry comparison unavailable."}):
                node.perform(app.db, mock.Mock(return_value=([], "alpine", "3.20", False)), renovate=mock.Mock(return_value=([], [])))
                registry.assert_not_called()
            with app.db() as con:
                record = json.loads(con.execute("SELECT data FROM node_containers").fetchone()[0])
            self.assertEqual(record["registry"]["state"], "not_applicable")
            self.assertEqual(record["renovate"]["state"], "ok")
            self.assertEqual(record["base_digest"]["state"], "unknown")
            page = app.render_node(set())
            self.assertIn("status-dot pending", page)
            self.assertIn("no destination registry required", page)
            self.assertIn("Build image freshness", page)
            self.assertIn("Registry comparison unavailable", page)

    def test_obsolete_registry_result_is_not_displayed_as_current(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item.update(source={"kind": "remote"}, registry={"state": "changed", "detail": "old false positive"}, scan={"state": "complete", "counts": {}, "eosl": False})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            page = app.render_node(set())
            self.assertIn("comparison method changed", page)
            self.assertNotIn("status-dot error", page)
            self.assertIn("Check incomplete", page)
            self.assertNotIn("old false positive", page)

    def test_registry_errors_never_expose_raw_secrets(self):
        error = subprocess.CalledProcessError(1, "skopeo", stderr=b"unauthorized token: private-secret")
        detail = node.registry_failure(error)
        self.assertIn("Access denied", detail)
        self.assertNotIn("private-secret", detail)

    def test_failed_inventory_preserves_last_results(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            with mock.patch.object(node, "inventory", side_effect=OSError("offline")), self.assertRaises(OSError):
                node.perform(app.db, app.scan_image)
            with app.db() as con:
                self.assertEqual(json.loads(con.execute("SELECT data FROM node_containers").fetchone()[0]), item)
                self.assertEqual(con.execute("SELECT state FROM node_run").fetchone()[0], "error")

    def test_shared_images_scanned_once_and_never_updated(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            other = dict(item, id="other", service="other")
            scanner = mock.Mock(return_value=([{"severity": "HIGH"}], "alpine", "3.20", True))
            with mock.patch.object(node, "inventory", return_value=[item, other]), mock.patch.object(node, "compare_registry", return_value={"state": "unknown"}):
                node.perform(app.db, scanner)
            scanner.assert_called_once_with(item["image_id"], "docker")
            with app.db() as con:
                records = [json.loads(row[0]) for row in con.execute("SELECT data FROM node_containers")]
            self.assertEqual(len(records), 2)
            self.assertTrue(records[0]["scan"]["eosl"])
            self.assertEqual(records[0]["scan"]["counts"]["HIGH"], 1)


if __name__ == "__main__":
    unittest.main()
