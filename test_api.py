import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import api
import app


class InventoryApiTest(unittest.TestCase):
    def test_inventory_exposes_results_without_internal_paths(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(app, "DB", Path(tmp) / "state.db"):
            item = {"id": "abc", "project": "site", "service": "web", "name": "site-web-1", "reference": "nginx:stable", "image_id": "sha256:123", "compose_files": "/private/compose.yaml", "scan": {"state": "complete", "eosl": False, "counts": {"CRITICAL": 1}}}
            with app.db() as con:
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            result = api.list_stacks(app.db)
            self.assertEqual(result["stacks"][0]["services"][0]["vulnerabilities"]["CRITICAL"], 1)
            self.assertFalse(result["stacks"][0]["services"][0]["operating_system"]["end_of_support"])
            self.assertNotIn("/private", json.dumps(result))
            self.assertEqual(result["inventory"]["state"], "not_started")
