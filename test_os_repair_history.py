"""Mocked check that OS repair approval and verification evidence is persisted."""

import unittest
from unittest.mock import patch

from monitoring import system_monitoring


class OSRepairHistoryTests(unittest.TestCase):
    def test_monitor_history_preserves_os_diagnosis_approval_and_verification(self):
        decision = {
            "issue": "Windows Device Issue",
            "root_cause": "HID device reports Configuration Manager code 43.",
            "selected_action": "rescan_windows_device",
            "target_device": "HID\\MOCK\\INSTANCE",
            "requires_approval": True,
            "approval_request": {"action": "rescan_windows_device", "target_device": "HID\\MOCK\\INSTANCE"},
        }
        repair_result = {
            "status": "completed",
            "action": "rescan_windows_device",
            "approval_result": "approved",
            "execution_attempted": True,
            "verification_outcome": "verified",
        }
        agent_result = {
            "healing_decision": decision,
            "healing_decisions": [decision],
            "repair_result": repair_result,
            "repairs": [{"decision": decision, "repair_result": repair_result}],
            "investigations": [],
            "ai_assessment": "Device error identified; approved rescan verified healthy.",
        }
        network = {
            "internet_reachable": True, "dns_working": True,
            "latency_ms": 12, "packet_loss_pct": 0, "problems": [],
        }
        with patch.object(system_monitoring, "TEST_MODE", False), \
             patch.object(system_monitoring.psutil, "cpu_percent", return_value=5), \
             patch.object(system_monitoring.psutil, "virtual_memory", return_value=type("M", (), {"percent": 40})()), \
             patch.object(system_monitoring.psutil, "disk_usage", return_value=type("D", (), {"percent": 50})()), \
             patch.object(system_monitoring, "check_network", return_value=network), \
             patch.object(system_monitoring, "detect_issues", return_value=["Windows Device Issue"]), \
             patch.object(system_monitoring, "analyze_processes", return_value=[]), \
             patch.object(system_monitoring, "diagnose_system", return_value="Device error confirmed."), \
             patch.object(system_monitoring, "run_agent", return_value=agent_result), \
             patch.object(system_monitoring, "save_system_log") as save_log:
            system_monitoring.monitor_system()

        repair_summary = save_log.call_args.args[5]
        agent_details = save_log.call_args.args[6]
        self.assertEqual(repair_summary[0]["diagnosis"], decision["root_cause"])
        self.assertEqual(repair_summary[0]["action"], "rescan_windows_device")
        self.assertEqual(repair_summary[0]["approval_result"], "approved")
        self.assertTrue(repair_summary[0]["execution_attempted"])
        self.assertEqual(repair_summary[0]["verification_outcome"], "verified")
        self.assertEqual(agent_details["repairs"][0]["decision"]["target_device"], decision["target_device"])


if __name__ == "__main__":
    unittest.main()
