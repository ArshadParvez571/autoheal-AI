"""Mocked read-only service recovery-action configuration tests."""

import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_service_recovery


class OsServiceRecoveryTests(unittest.TestCase):
    def test_parses_recovery_actions_without_exposing_command_line(self):
        output = """[SC] QueryServiceConfig2 SUCCESS
RESET_PERIOD (in seconds) : 86400
FAILURE_ACTIONS: RESTART -- Delay = 5000 milliseconds.
    RUN PROCESS -- Delay = 1000 milliseconds. """
        with patch.object(os_service_recovery.platform, "system", return_value="Windows"), \
             patch.object(os_service_recovery.subprocess, "run", return_value=subprocess.CompletedProcess(
                 args=[], returncode=0, stdout=output, stderr="")) as run:
            result = os_service_recovery.get_service_recovery_configuration(["BITS"])
        config = result["services"]["BITS"]
        self.assertEqual(config["status"], "available")
        self.assertEqual(config["reset_period_seconds"], 86400)
        self.assertEqual([item["type"] for item in config["actions"]], ["restart", "run_process"])
        self.assertEqual(run.call_args.args[0], ["sc.exe", "qfailure", "BITS"])
        self.assertNotIn("QueryServiceConfig2", str(config))

    def test_reports_no_actions_and_permission_or_timeout_errors(self):
        no_actions = "[SC] QueryServiceConfig2 SUCCESS\nFAILURE_ACTIONS: 0"
        with patch.object(os_service_recovery.platform, "system", return_value="Windows"), \
             patch.object(os_service_recovery.subprocess, "run", return_value=subprocess.CompletedProcess(
                 args=[], returncode=0, stdout=no_actions, stderr="")):
            result = os_service_recovery.get_service_recovery_configuration(["BITS"])
        self.assertFalse(result["services"]["BITS"]["has_actions"])

        with patch.object(os_service_recovery.platform, "system", return_value="Windows"), \
             patch.object(os_service_recovery.subprocess, "run", side_effect=PermissionError):
            denied = os_service_recovery.get_service_recovery_configuration(["BITS"])
        self.assertEqual(denied["services"]["BITS"]["status"], "unavailable")
        self.assertIn("permission denied", denied["errors"][0])

    def test_service_name_allowlist_prevents_arbitrary_command_target(self):
        with patch.object(os_service_recovery.platform, "system", return_value="Windows"), \
             patch.object(os_service_recovery.subprocess, "run") as run:
            result = os_service_recovery.get_service_recovery_configuration(["BITS & whoami"])
        run.assert_not_called()
        self.assertFalse(result["services"])
        self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
