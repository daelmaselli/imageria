"""Read-only normalization of Docker Engine disk-usage responses."""
import unittest
from unittest import mock

from core import docker_usage


class DockerUsageTest(unittest.TestCase):
    def test_modern_plural_categories_include_aggregate_and_object_data(self):
        response = {
            "ImagesUsage": {"TotalCount": 3, "ActiveCount": 1, "TotalSize": 900,
                            "Reclaimable": 500, "Items": [{"Id": "image-id", "RepoTags": ["app:1"],
                            "Size": 400, "SharedSize": 120, "Containers": 1}]},
            "ContainersUsage": {"TotalCount": 2, "ActiveCount": 1, "TotalSize": 40,
                                 "Reclaimable": 20, "Items": [{"Id": "container-id", "Names": ["app"],
                                 "Image": "app:1", "State": "running", "SizeRw": 40}]},
            "VolumesUsage": {"TotalCount": 1, "ActiveCount": 1, "TotalSize": 300,
                             "Reclaimable": 0, "Items": [{"Name": "app-data", "Driver": "local",
                             "UsageData": {"RefCount": 1, "Size": 300}}]},
            "BuildCacheUsage": {"TotalCount": 4, "ActiveCount": 2, "TotalSize": 1000,
                                "Reclaimable": 250, "Items": [{"ID": "cache-id", "Description": "build step",
                                "Size": 700, "InUse": True}]},
        }
        with mock.patch.object(docker_usage, "docker_api", return_value=response) as docker_api:
            result = docker_usage.read()

        docker_api.assert_called_once_with("/system/df?verbose=1")
        self.assertEqual(result["state"], "complete")
        images = result["categories"][0]
        self.assertEqual((images["total_count"], images["active_count"], images["total_bytes"], images["reclaimable_bytes"]),
                         (3, 1, 900, 500))
        self.assertEqual(images["objects"][0], {
            "id": "image-id", "name": "app:1", "size_bytes": 400,
            "shared_bytes": 120, "active": True,
        })
        self.assertEqual(result["image_sizes"]["image-id"], {"size_bytes": 400, "shared_bytes": 120})
        self.assertEqual(result["categories"][1]["objects"][0]["name"], "app")
        self.assertEqual(result["categories"][2]["objects"][0]["name"], "app-data")
        self.assertEqual(result["categories"][3]["objects"][0]["name"], "build step")

    def test_singular_modern_keys_and_legacy_response_are_supported(self):
        modern = {"ImageUsage": {"TotalCount": 0, "ActiveCount": 0, "TotalSize": 0,
                                  "Reclaimable": 0, "Items": []}}
        with mock.patch.object(docker_usage, "docker_api", return_value=modern):
            self.assertEqual(docker_usage.read()["categories"][0]["total_bytes"], 0)

        legacy = {"Images": [{"Id": "legacy-id", "RepoTags": ["legacy:tag"],
                              "Size": 256, "SharedSize": 64, "Containers": 0}]}
        with mock.patch.object(docker_usage, "docker_api", return_value=legacy):
            result = docker_usage.read()["categories"][0]
        self.assertTrue(result["estimate"])
        self.assertEqual(result["total_count"], 1)
        self.assertEqual(result["total_bytes"], 256)
        self.assertIsNone(result["reclaimable_bytes"])

    def test_only_largest_fifty_objects_are_returned(self):
        items = [{"Id": str(index), "RepoTags": [f"image:{index}"], "Size": index,
                  "SharedSize": 0, "Containers": 0} for index in range(60)]
        response = {"ImagesUsage": {"TotalCount": 60, "ActiveCount": 0,
                                    "TotalSize": 1770, "Reclaimable": 1770, "Items": items}}
        with mock.patch.object(docker_usage, "docker_api", return_value=response):
            report = docker_usage.read()
        result = report["categories"][0]
        self.assertEqual(len(result["objects"]), 50)
        self.assertTrue(result["objects_truncated"])
        self.assertEqual(result["objects"][0]["name"], "image:59")
        self.assertEqual(len(report["image_sizes"]), 60)

    def test_unrecognized_docker_response_is_an_error(self):
        with mock.patch.object(docker_usage, "docker_api", return_value={"unexpected": []}):
            with self.assertRaises(ValueError):
                docker_usage.read()


if __name__ == "__main__":
    unittest.main()
