"""Mocked subsystem healing result display and history persistence tests."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from dashboard.healing_results import (
    render_cpu_result, render_ram_result, render_network_result,
)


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
        text = self._render(render_network_result, self.network)
        self.assertIn("Network Healing Results", text)
        self.assertIn("Success", text)
        self.assertIn("Wi-Fi", text)
        self.assertIn("Off / On", text)
        self.assertIn("Connectivity restored: Yes", text)
        for status in ("failed", "improved", "unknown"):
            record = {**self.network, "outcome": {"status": status, "reason": "mock reason"}}
            rendered = self._render(render_network_result, record)
            self.assertIn({"failed": "Failed", "improved": "Partial", "unknown": "Unverified"}[status], rendered)
            self.assertIn("mock reason", rendered)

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
