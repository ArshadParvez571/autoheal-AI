"""Mocked tests for read-only Windows pending-restart detection."""

import unittest
from unittest.mock import patch

from monitoring import os_restart_monitor


class PendingRestartTests(unittest.TestCase):
    @patch.object(os_restart_monitor.platform, "system", return_value="Windows")
    @patch.object(os_restart_monitor, "_read_indicator", return_value=None)
    def test_missing_indicators_mean_no_pending_restart(self, read, _platform):
        result = os_restart_monitor.get_restart_status()
        self.assertFalse(result["restart_required"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(read.call_count, len(os_restart_monitor._INDICATORS))

    @patch.object(os_restart_monitor.platform, "system", return_value="Windows")
    @patch.object(os_restart_monitor, "_read_indicator")
    def test_detects_pending_rename_and_permission_error(self, read, _platform):
        read.side_effect = [None, PermissionError(), ["old", "new"], None]
        result = os_restart_monitor.get_restart_status()
        self.assertTrue(result["restart_required"])
        self.assertEqual(result["reasons"], ["Pending file rename operations"])
        self.assertTrue(result["details"])
        self.assertTrue(result["errors"])

    @patch.object(os_restart_monitor.platform, "system", return_value="Linux")
    def test_unsupported_platform_is_reported(self, _platform):
        result = os_restart_monitor.get_restart_status()
        self.assertFalse(result["restart_required"])
        self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
