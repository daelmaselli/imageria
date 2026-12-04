import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app
import node_inventory as node


class NodeInventoryTest(unittest.TestCase):
    def item(self):
        return {"id": "container", "project": "stack", "service": "web", "name": "stack-web-1", "reference": "nginx:stable", "image_id": "sha256:" + "a" * 64, "os": "linux", "arch": "amd64", "variant": "", "repo_digests": ["nginx@sha256:" + "b" * 64]}

    def test_inventory_uses_only_compose_and_never_stores_environment(self):
        item = self.item()
        docker_container = {"Id": "container", "Name": "/stack-web-1", "Image": item["image_id"], "Config": {"Image": "nginx:stable", "Labels": {"com.docker.compose.project": "stack", "com.docker.compose.service": "web"}, "Env": ["SECRET=private"]}}
        image = {"Os": "linux", "Architecture": "amd64", "RepoDigests": item["repo_digests"]}
        with mock.patch.object(node.subprocess, "run", return_value=mock.Mock(stdout="container\n")) as ps, mock.patch.object(node, "docker_json", side_effect=[[docker_container], [image]]):
            results = node.inventory()
        self.assertEqual(results, [item])
        self.assertNotIn("private", json.dumps(results))
        self.assertEqual(ps.call_args.args[0][:3], ["docker", "ps", "--filter"])

    def test_missing_image_does_not_discard_running_container(self):
        item = self.item()
        container = {"Id": "container", "Name": "/stack-web-1", "Image": item["image_id"], "Config": {"Image": item["reference"], "Labels": {"com.docker.compose.project": "stack", "com.docker.compose.service": "web"}}}
        with mock.patch.object(node.subprocess, "run", return_value=mock.Mock(stdout="container\n")), mock.patch.object(node, "docker_json", side_effect=[[container], subprocess.CalledProcessError(1, "docker")]):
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
            self.assertIn("Non verificato", page)
            self.assertIn("Sistema fuori supporto", page)
            self.assertIn("Critiche 1", page)
            self.assertIn("action=\"/node-check\"", page)
            self.assertNotIn("action=\"/publish\"", page)

    def test_rows_grouped_by_stack_show_all_checks_and_cve_counts(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            item["registry"] = {"state": "unknown", "detail": "Registry privato"}
            item["scan"] = {"state": "complete", "counts": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "UNKNOWN": 5}, "findings": [], "eosl": False}
            other = dict(item, id="second", service="api", name="stack-api-1", scan={"state": "error"}, registry={"state": "ok"})
            foreign = dict(other, id="third", project="altro", name="altro-api-1")
            with app.db() as con:
                for record in (item, other, foreign):
                    con.execute("INSERT INTO node_containers VALUES (?, ?)", (record["id"], json.dumps(record)))
            page = app.render_node(set())
            self.assertEqual(page.count('class="stack"'), 2)
            self.assertEqual(page.count('class="service-row '), 3)
            self.assertIn('service-row error', page)
            self.assertIn('service-row pending', page)
            self.assertIn('CVE: C 1 · A 2 · M 3 · B 4 · ? 5', page)
            self.assertIn('Registry: Non verificato · Trivy: CVE gravi', page)
            self.assertIn('CVE: non verificate', page)
            self.assertIn('data-detail="service-container"', page)
            self.assertIn('2 servizi', page)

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
            self.assertIn("sessionStorage.setItem('imageria-tab'", page)
            self.assertIn("detail.open = true", page)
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
