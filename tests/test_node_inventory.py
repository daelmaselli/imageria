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


















    def test_compare_platform_config_and_manifest_digest(self):
        item = self.item()
        raw = json.dumps({"schemaVersion": 2, "config": {"digest": item["image_id"]}, "annotations": {"org.opencontainers.image.version": "1.0"}}).encode()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        index_raw = json.dumps({"manifests": [{"digest": digest, "platform": {"os": "linux", "architecture": "amd64"}}, {"digest": "sha256:" + "c" * 64, "platform": {"os": "linux", "architecture": "arm64"}}]}).encode()
        with mock.patch.object(node, "inspect_remote", side_effect=[(index_raw, json.loads(index_raw)), (raw, json.loads(raw)), (raw, json.loads(raw))]) as inspect:
            result = node.compare_registry(item)
        self.assertEqual(result["state"], "ok")
        self.assertEqual(result["platform_manifest"], digest)
        self.assertEqual(inspect.call_args_list[0].args[0], "docker.io/library/nginx:stable")
        item["image_id"] = "sha256:" + "d" * 64
        with mock.patch.object(node, "inspect_remote", side_effect=[(index_raw, json.loads(index_raw)), (raw, json.loads(raw)), (raw, json.loads(raw))]):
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
        child = json.dumps({"config": {"digest": "sha256:" + "f" * 64}, "annotations": {"org.opencontainers.image.version": "1.0"}}).encode()
        child_digest = "sha256:" + hashlib.sha256(child).hexdigest()
        index = json.dumps({"manifests": [{"digest": child_digest, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        index_digest = "sha256:" + hashlib.sha256(index).hexdigest()
        item.update(image_id=index_digest, descriptor=index_digest, repo_digests=["nginx@" + index_digest])
        with mock.patch.object(node, "inspect_remote", side_effect=[(index, json.loads(index)), (child, json.loads(child)), (child, json.loads(child))]):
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


    def test_remote_descriptor_is_retrieved_even_with_repo_digest(self):
        from core import base_inspection
        from core import compose_renovate
        item = self.item()
        item.update(descriptor='', compose_dir='', compose_files='')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, 'DB', Path(tmp) / 'state.db'):
            with mock.patch.object(node, 'inventory', return_value=[item]), mock.patch.object(node, 'compose_sources', return_value={'kind': 'remote'}), mock.patch.object(base_inspection, 'docker_origin', return_value='remote'), mock.patch.object(base_inspection, 'docker_pull_identity', return_value={'descriptor': item['image_id'], 'repositories': ['docker.io/library/nginx']}) as identity, mock.patch.object(node, 'compare_registry', return_value={'state': 'ok'}) as compare, mock.patch.object(compose_renovate, 'check_stack', return_value={}):
                node.perform(app.db, mock.Mock(return_value={'state': 'unknown', 'detail': 'not checked'}), stack='stack')
            identity.assert_called_once()
            self.assertEqual(compare.call_args.args[0]['descriptor'], item['image_id'])
            with app.db() as con:
                self.assertIn('Stack stack check finished', con.execute('SELECT detail FROM node_run').fetchone()[0])



    def test_stack_check_keeps_other_stack_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = self.item()
            other = dict(item, id="other", project="another", scan={"state": "complete", "counts": {"HIGH": 9}})
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (other["id"], json.dumps(other)))
            with mock.patch.object(node, "inventory", return_value=[item, other]), mock.patch.object(node, "compose_sources", return_value={"kind": "remote"}), mock.patch.object(node, "compare_registry", return_value={"state": "ok"}):
                scanner = mock.Mock(return_value={'state': 'supported', 'detail': 'supported', 'incomplete': []})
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
            scanner = mock.Mock(return_value={'state': 'unsupported', 'detail': 'end of support', 'incomplete': [], 'eosl': True})
            with mock.patch.object(node, "inventory", return_value=[item, other]), mock.patch.object(node, "compare_registry", return_value={"state": "unknown"}):
                node.perform(app.db, scanner)
            self.assertEqual(scanner.call_count, 2)
            self.assertEqual([call.args[0] for call in scanner.call_args_list], [item["reference"], item["reference"]])
            with app.db() as con:
                records = [json.loads(row[0]) for row in con.execute("SELECT data FROM node_containers")]
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]["lifecycle"]["state"], "unsupported")


if __name__ == "__main__":
    unittest.main()
