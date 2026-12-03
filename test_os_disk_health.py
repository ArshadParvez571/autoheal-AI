"""Mocked tests for read-only Windows disk health monitoring."""

import json
import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_disk_health


class DiskHealthTests(unittest.TestCase):
    @patch.object(os_disk_health.platform, "system", return_value="Windows")
    @patch.object(os_disk_health.subprocess, "run")
    def test_volume_and_physical_disk_data(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({
                "volumes": [{"drive_letter": "C:", "volume_label": "Windows",
                             "filesystem": "NTFS", "total_bytes": 1000,
                             "free_bytes": 50, "status": "OK"}],
                "physical_disks": [{"name": "Disk 0", "health_status": "Healthy"}],
                "query_errors": [],
            }), stderr="",
        )
        result = os_disk_health.get_disk_health()
        self.assertEqual(result["volumes"][0]["free_percent"], 5.0)
        self.assertTrue(result["volumes"][0]["critical_low_space"])
        self.assertEqual(result["physical_disks"][0]["health_status"], "Healthy")
        self.assertEqual(result["summary"]["critical_volumes"], 1)

    @patch.object(os_disk_health.platform, "system", return_value="Windows")
    @patch.object(os_disk_health.subprocess, "run")
    def test_missing_fields_are_returned_without_crashing(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"volumes": [{"drive_letter": "D:"}],
                               "physical_disks": [], "query_errors": []}), stderr="",
        )
        result = os_disk_health.get_disk_health()
        self.assertIsNone(result["volumes"][0]["free_percent"])
        self.assertFalse(result["volumes"][0]["critical_low_space"])

    @patch.object(os_disk_health.platform, "system", return_value="Windows")
    @patch.object(os_disk_health.subprocess, "run", side_effect=OSError("powershell missing"))
    def test_command_failure_is_reported(self, _run, _platform):
        result = os_disk_health.get_disk_health()
        self.assertTrue(result["errors"])

    @patch.object(os_disk_health.platform, "system", return_value="Linux")
    def test_unsupported_platform_is_reported(self, _platform):
        result = os_disk_health.get_disk_health()
        self.assertTrue(result["errors"])
        self.assertEqual(result["volumes"], [])


if __name__ == "__main__":
    unittest.main()
