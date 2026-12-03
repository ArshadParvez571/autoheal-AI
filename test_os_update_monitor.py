"""Mocked tests for read-only Windows Update monitoring."""

import json
import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_update_monitor


class WindowsUpdateMonitoringTests(unittest.TestCase):
    def test_signed_hresult_is_rendered_as_unsigned_32_bit_hex(self):
        self.assertEqual(os_update_monitor._format_hresult(-2145124300), "0x80240034")
        self.assertEqual(os_update_monitor._format_hresult(0x80240034), "0x80240034")
        self.assertIsNone(os_update_monitor._format_hresult("not an HRESULT"))

    @patch.object(os_update_monitor.platform, "system", return_value="Windows")
    @patch.object(os_update_monitor.subprocess, "run")
    def test_history_error_does_not_mark_successful_pending_query_unavailable(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({
                "recent_activity": [], "pending_updates": [{"title": "Security update", "update_id": "u1"}],
                "history_errors": ["history formatting failed"], "pending_errors": [],
            }), stderr="",
        )
        result = os_update_monitor.get_windows_update_status()
        self.assertEqual(result["pending_updates_status"], "available")
        self.assertEqual(result["pending_updates"], 1)
        self.assertTrue(any("History:" in item for item in result["errors"]))
        script = run.call_args.args[0][-1]
        self.assertIn("$result.history_errors += $_.Exception.Message", script)
        self.assertIn("$result.pending_errors += $_.Exception.Message", script)
        self.assertIn("Search('IsInstalled=0 and IsHidden=0')", script)
        self.assertIn("[BitConverter]::ToUInt32", script)

    @patch.object(os_update_monitor.platform, "system", return_value="Windows")
    @patch.object(os_update_monitor.subprocess, "run")
    def test_returns_recent_activity_and_last_update(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({
                "last_update": {"hotfix_id": "KB123", "installed_on": "2026-01-01"},
                "recent_activity": [{"event_id": 19, "message": "Installed", "result_code": 2,
                                     "update_id": "update-guid"}],
                "pending_updates": [{"title": "Security update", "update_id": "pending-guid",
                                     "is_downloaded": False}],
                "errors": [],
            }), stderr="",
        )
        result = os_update_monitor.get_windows_update_status(5)
        self.assertEqual(result["last_update"]["result_code"], 2)
        self.assertEqual(result["recent_activity"][0]["event_id"], 19)
        self.assertEqual(result["pending_updates"], 1)
        self.assertEqual(result["pending_update_records"][0]["update_id"], "pending-guid")
        self.assertIn("-MaxEvents 5", run.call_args.args[0][-1])
        self.assertIn("QueryHistory", run.call_args.args[0][-1])
        self.assertIn("Search('IsInstalled=0 and IsHidden=0')", run.call_args.args[0][-1])

    @patch.object(os_update_monitor.platform, "system", return_value="Linux")
    def test_unsupported_platform_is_reported(self, _platform):
        result = os_update_monitor.get_windows_update_status()
        self.assertIsNone(result["pending_updates"])
        self.assertTrue(result["errors"])

    @patch.object(os_update_monitor.platform, "system", return_value="Windows")
    @patch.object(os_update_monitor.subprocess, "run", side_effect=FileNotFoundError)
    def test_missing_powershell_is_reported(self, _run, _platform):
        result = os_update_monitor.get_windows_update_status()
        self.assertTrue(result["errors"])
        self.assertIsNone(result["last_update"])

    @patch.object(os_update_monitor.platform, "system", return_value="Windows")
    @patch.object(os_update_monitor.subprocess, "run")
    def test_redacts_product_and_recovery_key_shaped_event_text(self, run, _platform):
        key = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"
        recovery = "123456-" * 7 + "123456"
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"recent_activity": [{"timestamp": "t", "event_id": 1,
                                                   "message": key + " " + recovery}],
                               "pending_updates": [], "errors": []}), stderr="",
        )
        result = os_update_monitor.get_windows_update_status()
        message = result["recent_activity"][0]["message"]
        self.assertNotIn(key, message)
        self.assertNotIn(recovery, message)
        self.assertIn("redacted", message)

    @patch.object(os_update_monitor.platform, "system", return_value="Windows")
    @patch.object(os_update_monitor.subprocess, "run", side_effect=subprocess.TimeoutExpired("powershell", 50))
    def test_timeout_leaves_pending_state_unknown(self, _run, _platform):
        result = os_update_monitor.get_windows_update_status()
        self.assertIsNone(result["pending_updates"])
        self.assertEqual(result["pending_updates_status"], "unavailable")
        self.assertTrue(any("timed out" in item for item in result["errors"]))

    @patch.object(os_update_monitor.platform, "system", return_value="Windows")
    @patch.object(os_update_monitor.subprocess, "run", side_effect=PermissionError)
    def test_permission_denial_is_not_treated_as_no_pending_updates(self, _run, _platform):
        result = os_update_monitor.get_windows_update_status()
        self.assertIsNone(result["pending_updates"])
        self.assertEqual(result["pending_updates_status"], "unavailable")
        self.assertTrue(any("Permission denied" in item for item in result["errors"]))


if __name__ == "__main__":
    unittest.main()
