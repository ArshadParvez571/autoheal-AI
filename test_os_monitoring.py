"""Safe mocked tests for the read-only OS monitoring helper."""

import time
import unittest
from datetime import datetime
from unittest.mock import patch

from monitoring import os_monitoring


class OsMonitoringTests(unittest.TestCase):
    def test_returns_expected_structure_with_mocked_windows_values(self):
        boot_epoch = time.time() - (3 * 86400 + 5 * 3600 + 30 * 60)
        with patch.object(os_monitoring.platform, "system", return_value="Windows"), \
             patch.object(os_monitoring.platform, "release", return_value="11"), \
             patch.object(os_monitoring.platform, "version", return_value="10.0.22631"), \
             patch.object(os_monitoring.platform, "machine", return_value="AMD64"), \
             patch.object(os_monitoring.psutil, "boot_time", return_value=boot_epoch):
            result = os_monitoring.get_os_info()

        self.assertEqual(set(result), {
            "os_name", "windows_version", "build_number", "architecture",
            "system_boot_time", "system_uptime", "current_system_time", "errors",
        })
        self.assertEqual(result["os_name"], "Windows")
        self.assertEqual(result["windows_version"], "11")
        self.assertEqual(result["build_number"], "22631")
        self.assertEqual(result["architecture"], "64-bit")
        self.assertIsInstance(datetime.fromisoformat(result["system_boot_time"]), datetime)
        self.assertIsInstance(datetime.fromisoformat(result["current_system_time"]), datetime)
        self.assertIn("3 days", result["system_uptime"])
        self.assertIn("5 hours", result["system_uptime"])
        self.assertEqual(result["errors"], [])

    def test_reports_32_bit_architecture(self):
        with patch.object(os_monitoring.platform, "machine", return_value="x86"):
            result = os_monitoring.get_os_info()
        self.assertEqual(result["architecture"], "32-bit")

    def test_failed_platform_probes_are_reported_without_raising(self):
        with patch.object(os_monitoring.platform, "system", side_effect=OSError("unavailable")), \
             patch.object(os_monitoring.platform, "release", side_effect=OSError("unavailable")), \
             patch.object(os_monitoring.platform, "version", side_effect=OSError("unavailable")), \
             patch.object(os_monitoring.platform, "machine", side_effect=OSError("unavailable")), \
             patch.object(os_monitoring.psutil, "boot_time", side_effect=OSError("unavailable")):
            result = os_monitoring.get_os_info()

        self.assertIsNone(result["os_name"])
        self.assertIsNone(result["windows_version"])
        self.assertIsNone(result["build_number"])
        self.assertIsNone(result["system_boot_time"])
        self.assertIsNone(result["system_uptime"])
        self.assertIn("os_name", result["errors"])
        self.assertIn("system_boot_time", result["errors"])
        self.assertIsInstance(result["current_system_time"], str)

    def test_invalid_architecture_is_unavailable(self):
        with patch.object(os_monitoring.platform, "machine", return_value="unknown"), \
             patch.object(os_monitoring.struct, "calcsize", return_value=16):
            result = os_monitoring.get_os_info()
        self.assertIsNone(result["architecture"])
        self.assertIn("architecture", result["errors"])


if __name__ == "__main__":
    unittest.main()
