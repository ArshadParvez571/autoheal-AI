"""Mocked tests for read-only VSS and restore-point monitoring."""

import json
import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_restore_health


class RestoreHealthMonitorTests(unittest.TestCase):
    def test_normalizes_shadow_storage_restore_points_and_quota_usage(self):
        payload = {
            "shadow_storage": [{"source_volume": "C:", "shadow_volume": "C:",
                                "used_bytes": 90, "allocated_bytes": 95, "max_bytes": 100}],
            "shadow_copies": [{"volume": "C:", "created": "2026-12-01", "state": 12}],
            "restore_points": [{"sequence_number": 1, "description": "Test point",
                                "created": "2026-12-01", "restore_point_type": 12}],
        }
        with patch.object(os_restore_health.platform, "system", return_value="Windows"), \
             patch.object(os_restore_health.subprocess, "run", return_value=subprocess.CompletedProcess(
                 args=[], returncode=0, stdout=json.dumps(payload), stderr="")):
            result = os_restore_health.get_restore_health()
        self.assertEqual(result["shadow_storage"][0]["utilization_percent"], 90.0)
        self.assertTrue(result["shadow_storage"][0]["near_limit"])
        self.assertEqual(result["restore_points"][0]["description"], "Test point")

    def test_permission_timeout_and_missing_data_are_reported(self):
        with patch.object(os_restore_health.platform, "system", return_value="Windows"), \
             patch.object(os_restore_health.subprocess, "run", side_effect=PermissionError):
            denied = os_restore_health.get_restore_health()
        self.assertIn("Permission denied", denied["errors"][0])

        with patch.object(os_restore_health.platform, "system", return_value="Windows"), \
             patch.object(os_restore_health.subprocess, "run",
                          side_effect=subprocess.TimeoutExpired("powershell.exe", 30)):
            timed_out = os_restore_health.get_restore_health()
        self.assertIn("timed out", timed_out["errors"][0])

        self.assertEqual(os_restore_health._normalize({})["shadow_storage"], [])


if __name__ == "__main__":
    unittest.main()
