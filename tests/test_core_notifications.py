import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import core_configuration, core_credentials, core_notifications, core_storage
from core.notifications.providers import email as email_provider


class NotificationsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db_path = self.root / "state.db"
        self.db = lambda: core_storage.database(self.db_path)

    def tearDown(self):
        self.temp.cleanup()

    def config(self, enabled=True):
        return {"projects": [], "notifications": {
            "enabled": enabled, "node_name": "test-node", "window_minutes": 5,
            "reminder_hours": 24, "email": {
                "host": "mail.example.invalid", "port": 587, "security": "starttls",
                "sender": "imageria@example.invalid", "recipients": ["ops@example.invalid"],
                "auth_required": False,
            },
        }}

    def inventory_item(self, registry_state="changed", remote_manifest="sha256:one"):
        return {
            "id": "container-1", "project": "site", "service": "web", "name": "web-1",
            "reference": "nginx:stable", "image_id": "sha256:old", "actual_origin": "remote",
            "image_relation": "same", "configured_image_available": True,
            "registry": {"state": registry_state, "version": 2, "remote_manifest": remote_manifest},
            "lifecycle": {"state": "supported"}, "source": {"kind": "remote"},
            "scan": {"state": "not_scanned"}, "base_digest": {"state": "unknown"},
            "from_pull_check": {"state": "unknown"}, "compose_tag": {"state": "not_applicable"},
        }

    def set_inventory(self, state="complete", item=None):
        with self.db() as con:
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, 'test', 100)", (state,))
            con.execute("DELETE FROM node_containers")
            if item:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))

    def test_configuration_rejects_plaintext_auth_and_header_injection(self):
        root = self.root / "projects"
        root.mkdir()
        config = self.config()
        config["notifications"]["email"]["security"] = "none"
        config["notifications"]["email"]["auth_required"] = True
        with self.assertRaisesRegex(ValueError, "authentication requires TLS"):
            core_configuration.validate(__import__("yaml").safe_dump(config), root)
        config = self.config()
        config["notifications"]["email"]["sender"] = "ops@example.invalid\nBcc: other@example.invalid"
        with self.assertRaisesRegex(ValueError, "sender"):
            core_notifications.validate_config(config["notifications"])
        config = self.config()
        config["notifications"]["provider"] = "shell"
        with self.assertRaisesRegex(ValueError, "provider must be email"):
            core_notifications.validate_config(config["notifications"])

        config = self.config()
        config["notifications"]["docker_df"] = {"minimum_reclaimable_bytes": True}
        with self.assertRaisesRegex(ValueError, "minimum_reclaimable_bytes"):
            core_notifications.validate_config(config["notifications"])

    def test_email_credentials_are_private_and_replaced_without_exposing_secret(self):
        directory = self.root / "data" / "secrets"
        core_credentials.save_notification_credential(directory, "mailer", "private-password")
        saved = core_credentials.notification_credential(directory)
        self.assertEqual(saved, {"username": "mailer", "password": "private-password"})
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((directory / "notification-email.json").stat().st_mode), 0o600)
        core_credentials.save_notification_credential(directory, "mailer", "replacement")
        self.assertEqual(core_credentials.notification_credential(directory)["password"], "replacement")
        core_credentials.delete_notification_credential(directory)
        self.assertIsNone(core_credentials.notification_credential(directory))

    def test_only_complete_inventory_resolves_previous_findings(self):
        self.set_inventory(item=self.inventory_item())
        current = core_notifications._actionable_items(self.db)
        self.assertEqual([item["action"] for item in current], ["pull"])
        core_notifications._sync_findings(self.db, current, 100)
        issue = core_notifications.status(self.db, self.config(), self.root / "secrets")["current_actions"][0]
        core_notifications.acknowledge(self.db, issue["id"], issue["fingerprint"], True, now=101)

        self.set_inventory(state="error", item=None)
        self.assertIsNone(core_notifications._actionable_items(self.db))
        retained = core_notifications.status(self.db, self.config(), self.root / "secrets")["current_actions"]
        self.assertEqual(len(retained), 1)
        self.assertTrue(retained[0]["acknowledged"])

        self.set_inventory(item=None)
        core_notifications._sync_findings(self.db, [], 102)
        resolved = core_notifications.status(self.db, self.config(), self.root / "secrets")["current_actions"]
        self.assertEqual(resolved, [])
        with self.db() as con:
            event_kinds = [row[0] for row in con.execute("SELECT kind FROM notification_events ORDER BY created, rowid")]
        self.assertEqual(event_kinds, ["opened", "resolved"])

    def test_findings_and_acknowledgements_are_available_when_email_is_disabled(self):
        self.set_inventory(item=self.inventory_item())
        disabled = self.config(enabled=False)
        disk_report = {"state": "complete", "categories": [
            {"name": "Images", "reclaimable_bytes": 0},
        ]}
        with mock.patch.object(core_notifications, "_deliver_one") as deliver:
            core_notifications.tick(self.db, lambda: disabled, lambda document: document,
                                    self.root / "secrets", mock.Mock(), now=1000,
                                    read_docker_disk_usage=lambda: disk_report)
            deliver.assert_not_called()

        current = core_notifications.status(self.db, disabled, self.root / "secrets")["current_actions"]
        self.assertEqual([item["action"] for item in current], ["pull"])
        issue = current[0]
        core_notifications.acknowledge(self.db, issue["id"], issue["fingerprint"], True, now=1001)
        retained = core_notifications.status(self.db, disabled, self.root / "secrets")["current_actions"]
        self.assertTrue(retained[0]["acknowledged"])

    def test_material_change_clears_ack_and_report_contains_current_actions(self):
        self.set_inventory(item=self.inventory_item())
        issue = core_notifications._actionable_items(self.db)[0]
        core_notifications._sync_findings(self.db, [issue], 100)
        core_notifications.acknowledge(self.db, issue["id"], issue["fingerprint"], True, now=101)
        self.set_inventory(item=self.inventory_item(remote_manifest="sha256:two"))
        changed = core_notifications._actionable_items(self.db)[0]
        self.assertNotEqual(issue["fingerprint"], changed["fingerprint"])
        core_notifications._sync_findings(self.db, [changed], 102)
        status = core_notifications.status(self.db, self.config(), self.root / "secrets")
        self.assertFalse(status["current_actions"][0]["acknowledged"])
        settings = core_notifications.settings_from_document(self.config())
        self.assertTrue(core_notifications._create_report(self.db, settings, 103))
        with self.db() as con:
            body = con.execute("SELECT body FROM notification_outbox").fetchone()[0]
        self.assertIn("Pull images", body)
        self.assertIn("site/web", body)
        self.assertIn("CURRENT ACTIONS", body)
        self.assertIn("Changed: site/web", body)

    def test_action_categories_follow_confirmed_runtime_evidence(self):
        cases = []
        support = self.inventory_item(registry_state="ok")
        support["lifecycle"] = {"state": "unsupported", "support_end": "2025-01-01"}
        support["scan"] = {"state": "complete", "eosl": True, "family": "debian", "release": "old"}
        cases.append((support, "support"))

        pull = self.inventory_item(registry_state="changed")
        cases.append((pull, "pull"))

        recreate = self.inventory_item(registry_state="ok")
        recreate["image_relation"] = "different"
        recreate["configured_reference"] = "nginx:stable"
        cases.append((recreate, "recreate"))

        rebuild = self.inventory_item(registry_state="not_applicable")
        rebuild.update(actual_origin="local", source={"kind": "local"},
                       from_pull_check={"state": "pull_required"},
                       base_digest={"state": "changed", "method": "provenance"})
        cases.append((rebuild, "rebuild"))

        incomplete = self.inventory_item(registry_state="unknown")
        cases.append((incomplete, "verify"))

        for item, expected in cases:
            with self.subTest(action=expected):
                self.set_inventory(item=item)
                self.assertIn(expected, {finding["action"] for finding in core_notifications._actionable_items(self.db)})

    def test_docker_df_findings_require_complete_data_and_use_a_node_threshold(self):
        report = {"state": "complete", "categories": [
            {"name": "Images", "reclaimable_bytes": 700},
            {"name": "Volumes", "reclaimable_bytes": 400},
            {"name": "Build cache", "reclaimable_bytes": 0},
        ]}
        findings = core_notifications._docker_df_findings(report, 1000)
        self.assertEqual([(item["service"], item["action"]) for item in findings],
                         [("Images", "review_disk"), ("Volumes", "review_disk")])
        changed = json.loads(json.dumps(report))
        changed["categories"][0]["reclaimable_bytes"] = 900
        changed_findings = core_notifications._docker_df_findings(changed, 1000)
        self.assertEqual(findings[0]["fingerprint"], changed_findings[0]["fingerprint"])
        self.assertNotEqual(findings[0]["images"], changed_findings[0]["images"])
        report["categories"][1]["reclaimable_bytes"] = None
        self.assertIsNone(core_notifications._docker_df_findings(report, 1000))
        self.assertIsNone(core_notifications._docker_df_findings({"state": "error", "categories": []}, 0))

    def test_notification_tick_tracks_docker_df_and_retains_it_on_incomplete_samples(self):
        self.set_inventory(item=None)
        config = self.config()
        config["notifications"]["docker_df"] = {"minimum_reclaimable_bytes": 1000}
        report = {"state": "complete", "categories": [
            {"name": "Images", "reclaimable_bytes": 700},
            {"name": "Build cache", "reclaimable_bytes": 400},
        ]}
        with mock.patch.object(core_notifications, "_deliver_one"):
            core_notifications.tick(self.db, lambda: config, lambda document: document,
                                    self.root / "secrets", mock.Mock(), now=1000,
                                    read_docker_disk_usage=lambda: report)
            current = core_notifications.status(self.db, config, self.root / "secrets")["current_actions"]
            self.assertEqual({item["action"] for item in current}, {"review_disk"})
            self.assertEqual(len(current), 2)
            first = {item["service"]: item["fingerprint"] for item in current}
            image_finding = next(item for item in current if item["service"] == "Images")
            core_notifications.acknowledge(self.db, image_finding["id"], image_finding["fingerprint"], True, now=1001)
            body = core_notifications._render_report("test-node", 1, 1001, current, [])
            self.assertIn("Review Docker disk usage", body)
            self.assertIn("Docker/Images", body)
            self.assertIn("700.0 B reclaimable", body)

            self.set_inventory(state="error", item=None)
            with mock.patch.object(core_notifications.docker_usage, "read", side_effect=OSError("unavailable")):
                core_notifications.tick(self.db, lambda: config, lambda document: document,
                                        self.root / "secrets", mock.Mock(), now=1300)
            self.assertEqual(len(core_notifications.status(self.db, config, self.root / "secrets")["current_actions"]), 2)

            report["categories"][0]["reclaimable_bytes"] = 900
            report["categories"][1]["reclaimable_bytes"] = 200
            core_notifications.tick(self.db, lambda: config, lambda document: document,
                                    self.root / "secrets", mock.Mock(), now=1600,
                                    read_docker_disk_usage=lambda: report)
            current = core_notifications.status(self.db, config, self.root / "secrets")["current_actions"]
            self.assertEqual({item["service"]: item["fingerprint"] for item in current}, first)
            self.assertTrue(next(item for item in current if item["service"] == "Images")["acknowledged"])
            with self.db() as con:
                transitions = [row[0] for row in con.execute(
                    "SELECT kind FROM notification_events WHERE finding_id IS NOT NULL ORDER BY created, rowid")]
            self.assertEqual(transitions, ["opened", "opened"])

            report["categories"][0]["reclaimable_bytes"] = 400
            report["categories"][1]["reclaimable_bytes"] = 200
            core_notifications.tick(self.db, lambda: config, lambda document: document,
                                    self.root / "secrets", mock.Mock(), now=1900,
                                    read_docker_disk_usage=lambda: report)
            self.assertEqual(core_notifications.status(self.db, config, self.root / "secrets")["current_actions"], [])

    def test_acknowledged_items_do_not_create_periodic_reminders(self):
        self.set_inventory(item=self.inventory_item())
        issue = core_notifications._actionable_items(self.db)[0]
        core_notifications._sync_findings(self.db, [issue], 100)
        settings = core_notifications.settings_from_document(self.config())
        with self.db() as con:
            con.execute("INSERT OR REPLACE INTO notification_meta VALUES ('batch_due', '')")
            con.execute("INSERT OR REPLACE INTO notification_meta VALUES ('last_report', '100')")
        self.assertTrue(core_notifications._ready_for_report(self.db, settings, 100 + 24 * 3600))
        core_notifications.acknowledge(self.db, issue["id"], issue["fingerprint"], True, now=101)
        self.assertFalse(core_notifications._ready_for_report(self.db, settings, 100 + 48 * 3600))

    def test_inventory_run_pauses_an_existing_report_window_even_between_worker_polls(self):
        settings = core_notifications.settings_from_document(self.config())
        with self.db() as con:
            con.execute("INSERT INTO node_run VALUES (1, 'running', 'test', 100)")
            con.execute("INSERT INTO operations VALUES ('inventory', 'node_check', NULL, 'running', 100, NULL)")
            con.execute("INSERT INTO notification_meta VALUES ('batch_due', '0')")
            con.execute("INSERT INTO notification_meta VALUES ('inventory_run_cursor', '250')")
        self.assertTrue(core_notifications._inventory_running(self.db))
        self.assertFalse(core_notifications._ready_for_report(self.db, settings, 250))
        with self.db() as con:
            con.execute("UPDATE node_run SET state='complete' WHERE id=1")
            con.execute("UPDATE operations SET state='finished', finished=400 WHERE id='inventory'")
        self.assertFalse(core_notifications._inventory_running(self.db))
        core_notifications._account_inventory_pauses(self.db, settings, 400)
        self.assertFalse(core_notifications._ready_for_report(self.db, settings, 599))
        self.assertTrue(core_notifications._ready_for_report(self.db, settings, 600))

    def test_inventory_start_after_window_expiry_does_not_add_extra_grace(self):
        settings = core_notifications.settings_from_document(self.config())
        with self.db() as con:
            con.execute("INSERT INTO node_run VALUES (1, 'complete', 'test', 500)")
            con.execute("INSERT INTO operations VALUES ('inventory', 'node_check', NULL, 'finished', 400, 500)")
            con.execute("INSERT INTO notification_meta VALUES ('batch_due', '0')")
            con.execute("INSERT INTO notification_meta VALUES ('inventory_run_cursor', '350')")
        core_notifications._account_inventory_pauses(self.db, settings, 500)
        self.assertTrue(core_notifications._ready_for_report(self.db, settings, 500))

    def test_recent_failed_operations_are_batched_into_report_events(self):
        with self.db() as con:
            con.execute("INSERT INTO operations VALUES ('failed-op', 'build', 'site', 'failed', 90, 99)")
        core_notifications._sync_operation_events(self.db, 100)
        settings = core_notifications.settings_from_document(self.config())
        self.assertTrue(core_notifications._ready_for_report(self.db, settings, 100 + 5 * 60))
        self.assertTrue(core_notifications._create_report(self.db, settings, 100 + 5 * 60))
        with self.db() as con:
            body = con.execute("SELECT body FROM notification_outbox").fetchone()[0]
        self.assertIn("Operation build on site failed", body)
        self.assertIn("CURRENT ACTIONS", body)

    def test_delivery_failure_is_recorded_and_retried_without_raw_smtp_error(self):
        settings = core_notifications.settings_from_document(self.config())
        core_notifications._create_report(self.db, settings, 100)
        with mock.patch.object(email_provider, "send", side_effect=email_provider.DeliveryError("safe SMTP error", True)):
            core_notifications._deliver_one(self.db, self.root / "secrets", settings, 100)
        with self.db() as con:
            state, attempts, error = con.execute("SELECT state, attempts, last_error FROM notification_outbox").fetchone()
        self.assertEqual((state, attempts, error), ("retrying", 1, "safe SMTP error"))

    def test_delivery_calls_provider_before_marking_report_delivered(self):
        settings = core_notifications.settings_from_document(self.config())
        core_notifications._create_report(self.db, settings, 100)
        with mock.patch.object(email_provider, "send") as send:
            core_notifications._deliver_one(self.db, self.root / "secrets", settings, 100)
        send.assert_called_once()
        with self.db() as con:
            state = con.execute("SELECT state FROM notification_outbox").fetchone()[0]
        self.assertEqual(state, "delivered")


if __name__ == "__main__":
    unittest.main()
