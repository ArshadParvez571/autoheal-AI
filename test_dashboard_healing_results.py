"""Mocked subsystem healing result display and history persistence tests."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from dashboard.healing_results import (
    render_cpu_result, render_ram_result, render_network_result,
)
from healing.network_reporting import finalize_network_healing_report, network_execution_summary


class FakeStreamlit:
    def __init__(self):
        self.events = []

    def subheader(self, value): self.events.append(("subheader", value))
    def write(self, value): self.events.append(("write", str(value)))
    def metric(self, label, value, *args, **kwargs): self.events.append(("metric", label, str(value)))
    def columns(self, count): return [self for _ in range(count)]

    def text(self):
        return "\n".join(" ".join(event[1:]) for event in self.events)


class DashboardHealingResultTests(unittest.TestCase):
    def setUp(self):
        self.cpu = {"subsystem": "CPU", "action": "reduce_process_priority",
                    "outcome": {"status": "completed", "action": "reduce_process_priority",
                                "process": "worker.exe", "pid": 42, "old_priority": "normal",
                                "new_priority": "below normal", "priority_change_verified": True,
                                "process_cpu_before": 70, "process_cpu_after": 35,
                                "cpu_verification": {"status": "process_improved"}}}
        self.ram = {"subsystem": "RAM", "action": "close_approved_app",
                    "outcome": {"status": "completed", "action": "close_approved_app",
                                "process": "editor.exe", "pids": [51, 52], "ram_before": 82,
                                "ram_after": 70, "ram_freed_mb": 400,
                                "closed_successfully": True,
                                "verification": {"status": "verified"}}}
        old = {"wifi_radio": "Off", "internet_reachable": False, "dns_working": False,
               "latency_ms": None, "packet_loss_pct": 100,
               "adapter_states": [{"name": "Wi-Fi", "status": "Disconnected"}]}
        new = {"wifi_radio": "On", "internet_reachable": True, "dns_working": True,
               "latency_ms": 22, "packet_loss_pct": 0,
               "adapter_states": [{"name": "Wi-Fi", "status": "Up"}]}
        self.network = {"subsystem": "Network", "action": "enable_wifi_radio",
                        "outcome": {"status": "recovered", "action": "network_heal",
                                    "attempted_actions": ["enable_wifi_radio"],
                                    "network_before": old, "network_after": new,
                                    "network_recovered": True, "final_network_healthy": True}}

    def _render(self, renderer, record):
        streamlit = FakeStreamlit()
        renderer(streamlit, record)
        return streamlit.text()

    def test_cpu_display_success_failure_partial_and_unverified(self):
        text = self._render(render_cpu_result, self.cpu)
        self.assertIn("CPU Healing Results", text)
        self.assertIn("Success", text)
        self.assertIn("worker.exe", text)
        self.assertIn("42", text)
        self.assertIn("normal", text)
        self.assertIn("Priority change verified: Yes", text)
        for status in ("failed", "partial", "unknown"):
            record = {**self.cpu, "outcome": {"status": status, "reason": "mock reason"}}
            rendered = self._render(render_cpu_result, record)
            self.assertIn({"failed": "Failed", "partial": "Partial", "unknown": "Unverified"}[status], rendered)
            self.assertIn("mock reason", rendered)

    def test_ram_display_success_failure_partial_and_unverified(self):
        text = self._render(render_ram_result, self.ram)
        self.assertIn("RAM Healing Results", text)
        self.assertIn("Success", text)
        self.assertIn("editor.exe", text)
        self.assertIn("51, 52", text)
        self.assertIn("400 MB", text)
        self.assertIn("RAM before", text)
        for status in ("failed", "partial", "unknown"):
            record = {**self.ram, "outcome": {"status": status, "reason": "mock reason"}}
            rendered = self._render(render_ram_result, record)
            self.assertIn({"failed": "Failed", "partial": "Partial", "unknown": "Unverified"}[status], rendered)
            self.assertIn("mock reason", rendered)

    def test_network_display_success_failure_partial_and_unverified(self):
        successful = finalize_network_healing_report({
            "network_before": {"problems": ["DNS failure"], "dns_working": False,
                               "wifi_radio": "Off", "adapter_states": [{"name": "Wi-Fi"}]},
            "network_after": {"problems": [], "dns_working": True,
                              "wifi_radio": "On", "adapter_states": [{"name": "Wi-Fi"}]},
            "attempts": [{"action": "restore_dns_server", "network_before": {"problems": ["DNS failure"]},
                          "network_after": {"problems": []}, "outcome": {
                              "status": "recovered", "attempted": True,
                              "action_succeeded": True, "verification_performed": True,
                              "verification_result": "healthy",
                              "step": {"status": "done", "adapter": "Wi-Fi"},
                          }}],
        })
        record = {**self.network, "outcome": successful}
        text = self._render(render_network_result, record)
        self.assertIn("Network Healing Results", text)
        self.assertIn("Repair executed successfully: Yes", text)
        self.assertIn("Command executed: Yes", text)
        self.assertIn("Verification performed: Yes", text)
        self.assertIn("Wi-Fi", text)
        self.assertIn("Off / On", text)
        self.assertIn("Network recovered: Yes", text)
        for status in ("failed", "improved", "unknown"):
            record = {**self.network, "outcome": {"status": status, "reason": "mock reason"}}
            rendered = self._render(render_network_result, record)
            self.assertIn({"failed": "Failed", "improved": "Improved", "unknown": "Unknown"}[status], rendered)
            self.assertIn("mock reason", rendered)

    def test_network_recovery_classifications_keep_execution_states_separate(self):
        before = {"problems": ["DNS failure"], "dns_working": False}
        after = {"problems": [], "dns_working": True}
        failed = finalize_network_healing_report({
            "network_before": before, "network_after": after,
            "attempts": [{"action": "restore_dns_server", "network_before": before,
                          "network_after": after, "outcome": {
                              "status": "failed", "attempted": True,
                              "action_succeeded": False, "verification_performed": True,
                              "verification_result": "healthy",
                              "step": {"status": "failed"},
                          }}],
        })
        self.assertEqual(failed["status"], "recovered_after_failed_attempt")
        self.assertTrue(failed["network_recovered"])
        self.assertFalse(network_execution_summary(failed["attempts"])["action_succeeded"])

        without_repair = finalize_network_healing_report({
            "network_before": before, "network_after": after, "attempts": [],
        })
        self.assertEqual(without_repair["status"], "recovered_without_repair")
        self.assertTrue(without_repair["network_recovered"])
        self.assertFalse(network_execution_summary(without_repair["attempts"])["command_executed"])

    def test_missing_network_execution_metadata_remains_unknown(self):
        report = finalize_network_healing_report({
            "network_before": {"problems": ["DNS failure"]},
            "network_after": {"problems": []},
            "attempts": [{"action": "restore_dns_server", "outcome": {"status": "unknown"}}],
        })
        summary = network_execution_summary(report["attempts"])
        self.assertEqual(report["status"], "recovered_execution_unknown")
        self.assertIsNone(summary["attempted"])
        self.assertIsNone(summary["command_executed"])
        self.assertIsNone(summary["action_succeeded"])
        self.assertIsNone(summary["verification_performed"])
        text = self._render(render_network_result, {"outcome": report})
        self.assertIn("Repair executed successfully: Unknown / Not recorded", text)
        no_attempt_metadata = self._render(render_network_result, {
            "outcome": {"status": "recovered_without_repair", "network_recovered": True,
                        "final_network_healthy": True},
        })
        self.assertIn("Action attempted: Unknown / Not recorded", no_attempt_metadata)

    def test_network_history_projects_each_attempt_without_cross_attribution(self):
        from logs import system_logs
        attempts = [
            {"attempt_number": 1, "action_selected": "restore_dns_server",
             "outcome_details": {"status": "failed", "attempted": True,
                                 "action_succeeded": False, "verification_performed": True,
                                 "verification_result": "problems_remain"}},
            {"attempt_number": 2, "action_selected": "flush_dns",
             "outcome_details": {"status": "recovered", "attempted": True,
                                 "action_succeeded": True, "verification_performed": True,
                                 "verification_result": "healthy"}},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "history.json")
            with patch.object(system_logs, "LOG_FILE", path):
                system_logs.save_system_log(
                    None, None, None, ["Network Issue"], "mock",
                    [{"issue": "Network Issue", "action": "flush_dns", "status": "recovered"}],
                    {"repair_result": {"action": "network_heal", "attempt_count": 2,
                                       "attempts": attempts}},
                )
            with open(path, encoding="utf-8") as handle:
                saved = json.load(handle)[0]
                rows = saved["repair_results"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["action"], "restore_dns_server")
        self.assertFalse(rows[0]["command_succeeded"])
        self.assertEqual(rows[0]["verification_outcome"], "problems_remain")
        self.assertEqual(rows[1]["action"], "flush_dns")
        self.assertTrue(rows[1]["command_succeeded"])
        self.assertEqual(rows[1]["verification_outcome"], "healthy")
        self.assertEqual(saved["agent_details"]["repair_result"]["attempts"], attempts)

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "unknown-history.json")
            with patch.object(system_logs, "LOG_FILE", path):
                system_logs.save_system_log(
                    None, None, None, ["Network Issue"], "mock",
                    [{"issue": "Network Issue", "action": "restore_dns_server"}],
                    {"repair_result": {"action": "network_heal", "attempt_count": 1,
                                       "attempts": [{"action_selected": "restore_dns_server",
                                                     "outcome_details": {"status": "unknown"}}]}},
                )
            with open(path, encoding="utf-8") as handle:
                unknown_row = json.load(handle)[0]["repair_results"][0]
        self.assertIsNone(unknown_row["execution_attempted"])
        self.assertIsNone(unknown_row["command_executed"])
        self.assertIsNone(unknown_row["command_succeeded"])
        self.assertIsNone(unknown_row["verification_performed"])

    def test_actual_result_is_saved_to_history_without_running_repair(self):
        from logs import system_logs
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "history.json")
            with patch.object(system_logs, "LOG_FILE", path):
                system_logs.save_system_log(80, 70, 50, ["High CPU Usage"], "mock",
                                            [{"issue": "High CPU Usage", "status": "completed",
                                              "action": "reduce_process_priority",
                                              "outcome": self.cpu["outcome"]}])
            with open(path, encoding="utf-8") as handle:
                saved = json.load(handle)
        self.assertEqual(saved[0]["repair_results"][0]["outcome"], self.cpu["outcome"])


if __name__ == "__main__":
    unittest.main()
