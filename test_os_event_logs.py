"""Mocked tests for read-only Windows event log monitoring."""

import json
import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_event_logs


class EventLogMonitoringTests(unittest.TestCase):
    @patch.object(os_event_logs.platform, "system", return_value="Windows")
    @patch.object(os_event_logs.subprocess, "run")
    def test_parses_severity_and_summary(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps([
                {"TimeCreated": "2026-01-02T03:04:05Z", "ProviderName": "Kernel",
                 "Id": 7, "Level": 1, "LogName": "System", "Message": "critical"},
                {"TimeCreated": "2026-01-02T03:04:05Z", "ProviderName": "App",
                 "Id": 8, "Level": 2, "LogName": "Application", "Message": "error"},
                {"TimeCreated": "2026-01-02T03:04:05Z", "ProviderName": "App",
                 "Id": 9, "Level": 3, "LogName": "Application", "Message": "warning"},
            ]), stderr="",
        )
        result = os_event_logs.get_windows_event_logs(12)
        self.assertEqual(result["summary"], {"Critical": 1, "Error": 1, "Warning": 1})
        self.assertEqual(result["events"][0]["source"], "Kernel")
        self.assertEqual(result["events"][0]["event_id"], 7)
        script = run.call_args.args[0][-1]
        self.assertIn("-MaxEvents 12", script)
        self.assertIn("@('System', 'Application')", script)
        self.assertIn("Level = @(1, 2, 3)", script)
        self.assertIn("} catch {", script)
        self.assertIn("ConvertTo-Json", script)
        self.assertEqual(result["events"][0]["level"], 1)
        self.assertIn("Microsoft-Windows-WLAN-AutoConfig/Operational", script)
        self.assertIn("RTWlanE", script)

    @patch.object(os_event_logs.platform, "system", return_value="Windows")
    @patch.object(os_event_logs.subprocess, "run")
    def test_powershell_query_error_is_returned_for_debugging(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"_query_error": "System: access denied"}), stderr="",
        )
        result = os_event_logs.get_windows_event_logs(3)
        self.assertEqual(result["errors"], ["System: access denied"])
        self.assertEqual(result["events"], [])

    @patch.object(os_event_logs.platform, "system", return_value="Windows")
    @patch.object(os_event_logs.subprocess, "run")
    def test_includes_information_level_restart_history_events(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps([
                {"TimeCreated": "2026-12-01T03:04:05Z", "ProviderName": "User32",
                 "Id": 1074, "Level": 4, "LogName": "System", "Message": "planned restart"},
                {"TimeCreated": "2026-12-01T03:04:05Z", "ProviderName": "EventLog",
                 "Id": 6006, "Level": 4, "LogName": "System", "Message": "clean shutdown"},
            ]), stderr="",
        )
        result = os_event_logs.get_windows_event_logs(10)
        self.assertEqual([item["event_id"] for item in result["events"]], [1074, 6006])
        self.assertEqual(result["summary"]["Information"], 2)
        script = run.call_args.args[0][-1]
        self.assertIn("Id = @(12, 13, 17, 18, 19, 20, 21, 25, 27, 33, 36, 41", script)
        self.assertIn("24641", script)
        for event_id in (7000, 7001, 7009, 7011, 7023, 7031, 7034, 7040):
            self.assertIn(str(event_id), script)
        for event_id in (33, 36, 8193, 8194, 12289, 12290):
            self.assertIn(str(event_id), script)

    @patch.object(os_event_logs.platform, "system", return_value="Windows")
    @patch.object(os_event_logs.subprocess, "run")
    def test_recovery_key_shaped_event_text_is_redacted(self, run, _platform):
        key = "123456-123456-123456-123456-123456-123456-123456-123456"
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"TimeCreated": "2026-12-01T03:04:05Z",
                               "ProviderName": "Microsoft-Windows-BitLocker-Driver",
                               "Id": 24641, "Level": 2, "LogName": "System",
                               "Message": "Sensitive text " + key}), stderr="",
        )
        result = os_event_logs.get_windows_event_logs(10)
        message = result["events"][0]["message"]
        self.assertNotIn(key, message)
        self.assertIn("[redacted key material]", message)
        self.assertIn("redacted key material", run.call_args.args[0][-1])

    @patch.object(os_event_logs.platform, "system", return_value="Linux")
    def test_unsupported_platform_is_reported(self, _platform):
        result = os_event_logs.get_windows_event_logs()
        self.assertTrue(result["errors"])
        self.assertEqual(result["events"], [])

    @patch.object(os_event_logs.platform, "system", return_value="Windows")
    @patch.object(os_event_logs.subprocess, "run", side_effect=PermissionError)
    def test_permission_error_does_not_escape(self, _run, _platform):
        result = os_event_logs.get_windows_event_logs()
        self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
