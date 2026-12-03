"""Mocked unit tests for the AI investigation and health-report context."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent import agent_controller


def _response(content="Assessment text", tool_calls=None):
    message = SimpleNamespace(content=content, tool_calls=tool_calls)
    return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def _large_report():
    return {
        "overall_status": "WARNING",
        "system": {"hostname": "sample-pc", "platform": "Windows"},
        "resources": {"cpu": 81, "ram": 74, "disk": 92},
        "network": {
            "internet_reachable": True, "dns_working": True,
            "latency_ms": 18, "packet_loss_pct": 0, "problems": [],
            "active_adapters": [{"name": "Wi-Fi", "virtual": False}],
            "adapter_states": [{"name": "Wi-Fi", "status": "Up"}],
        },
        "os": {"os_name": "Windows", "windows_version": "11", "errors": []},
        "services": {
            "summary": {"running": 10, "unhealthy": 1},
            "services": [
                {"name": "wuauserv", "display_name": "Windows Update",
                 "status": "Stopped", "healthy": False},
            ],
        },
        "event_logs": {
            "summary": {"Critical": 30, "Error": 15, "Warning": 20},
            "events": [
                {"timestamp": f"2026-01-01T00:{index:02}:00", "source": "Source",
                 "event_id": index, "severity": "Error", "log_name": "System",
                 "message": f"historical event {index}"}
                for index in range(50)
            ],
        },
        "restart": {"restart_required": True, "reasons": ["Windows Update"]},
        "windows_update": {
            "pending_updates": None, "pending_updates_status": "unknown",
            "last_update": {"hotfix_id": "KB123"},
            "recent_activity": [{"level": "Information", "message": "completed"}],
        },
        "disk_health": {
            "summary": {"volume_count": 1, "critical_volumes": 0},
            "volumes": [{"drive_letter": "C:", "volume_label": "System",
                         "filesystem": "NTFS", "total_bytes": 1000,
                         "free_bytes": 250, "free_percent": 25,
                         "critical_low_space": False, "status": "OK"}],
            "physical_disks": [{"name": "Disk 0", "health_status": "Healthy"}],
        },
        "hardware": {"cpu_name": "Example CPU", "installed_ram_bytes": 16000},
        "device_health": {
            "summary": {"device_count": 51, "error_count": 1},
            "devices": [
                {"name": f"Healthy device {index}", "status": "OK",
                 "has_error": False, "config_manager_error_code": 0}
                for index in range(50)
            ] + [{"name": "Problem device", "device_class": "USB", "status": "Error",
                  "has_error": True, "config_manager_error_code": 10}],
        },
        "issues": [{"severity": "WARNING", "source": "resources",
                    "message": "CPU usage above threshold"}],
        "errors": [],
    }


class AgentHealthDiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.report_patch = patch.object(
            agent_controller, "get_system_health_report", return_value=_large_report()
        )
        self.get_report = self.report_patch.start()
        self.addCleanup(self.report_patch.stop)
        self.api = MagicMock()
        self.api.chat.completions.create.return_value = _response()
        self.client_patch = patch.object(agent_controller, "client", self.api)
        self.client_patch.start()
        self.addCleanup(self.client_patch.stop)

    def test_compact_unified_report_is_sent_to_ai_and_diagnosis_stops_before_healing(self):
        decision = patch.object(agent_controller, "decide_healing_actions")
        execute = patch.object(agent_controller, "execute_auto_repair")
        with decision as decide_mock, execute as execute_mock:
            result = agent_controller.run_agent(
                {"cpu": 81, "ram": 74, "disk": 92, "issues": ["High CPU Usage"]},
                diagnosis_only=True,
            )

        self.get_report.assert_called_once_with()
        decide_mock.assert_not_called()
        execute_mock.assert_not_called()
        self.assertEqual(result["type"], "diagnosis_only")
        request_messages = self.api.chat.completions.create.call_args.kwargs["messages"]
        prompt = request_messages[1]["content"]
        self.assertIn('"overall_status": "WARNING"', prompt)
        self.assertIn('"cpu_percent": 81', prompt)
        self.assertIn('"problem_devices"', prompt)
        self.assertIn('"event_id": 0', prompt)
        self.assertNotIn("historical event 0", prompt)
        self.assertNotIn("historical event 4", prompt)
        self.assertIn("Problem device", prompt)
        self.assertNotIn("Healthy device 49", prompt)
        system_prompt = request_messages[0]["content"]
        normalized_prompt = " ".join(system_prompt.split())
        self.assertIn("Possible causes", normalized_prompt)
        self.assertIn("Event records are historical", normalized_prompt)
        self.assertIn("Never invent a specific error or result", normalized_prompt)
        self.assertIn("Do not introduce generic malware, BitLocker, driver", normalized_prompt)
        self.assertIn("Confirmed findings, Possible causes", normalized_prompt)
        self.assertIn("actual resource-consuming processes", normalized_prompt)
        self.assertIn("process-level evidence is unavailable", normalized_prompt)
        self.assertIn("generic error count alone", normalized_prompt)
        self.assertIn("Do not recommend disabling hardware unless strong report evidence", normalized_prompt)
        self.assertIn("Do not recommend restarting Windows as a default", normalized_prompt)
        self.assertIn("Explain a code only when its meaning is known", normalized_prompt)
        self.assertIn("A device error does not establish that the device caused high CPU or RAM", normalized_prompt)
        self.assertIn("Recommend investigation before disruptive actions", normalized_prompt)

    def test_report_collection_failure_is_passed_as_context_without_crashing(self):
        self.get_report.side_effect = RuntimeError("monitor unavailable")
        result = agent_controller.run_agent({"issues": []}, diagnosis_only=True)
        self.assertEqual(result["type"], "diagnosis_only")
        prompt = self.api.chat.completions.create.call_args.kwargs["messages"][1]["content"]
        self.assertIn("Unified report collection failed", prompt)
        self.assertIn("monitor unavailable", prompt)

    def test_existing_read_only_investigation_tool_flow_is_preserved(self):
        tool_call = SimpleNamespace(
            id="call-1",
            function=SimpleNamespace(name="analyze_high_cpu", arguments="{}"),
        )
        self.api.chat.completions.create.side_effect = [
            _response("Investigating", [tool_call]),
            _response("CPU findings reviewed."),
        ]
        with patch.object(
            agent_controller, "execute_investigation",
            return_value={"status": "completed", "tool": "analyze_high_cpu", "result": []},
        ) as investigate, patch.object(agent_controller, "decide_healing_actions") as decide:
            result = agent_controller.run_agent(
                {"issues": ["High CPU Usage"]}, diagnosis_only=True
            )
        investigate.assert_called_once_with("analyze_high_cpu")
        decide.assert_not_called()
        self.assertEqual(result["investigations"][0]["tool"], "analyze_high_cpu")
        self.assertEqual(result["ai_assessment"], "CPU findings reviewed.")

    def test_missing_api_client_returns_diagnosis_only_without_offline_healing(self):
        with patch.object(agent_controller, "client", None), patch.object(
            agent_controller, "run_offline_agent_fallback"
        ) as offline, patch.object(agent_controller, "execute_auto_repair") as execute:
            result = agent_controller.run_agent({"issues": ["Network Issue"]}, diagnosis_only=True)
        offline.assert_not_called()
        execute.assert_not_called()
        self.assertEqual(result["type"], "diagnosis_only")
        self.assertIn("unavailable", result["ai_assessment"])

    def test_single_request_mode_makes_one_non_tool_call_and_no_repair_call(self):
        with patch.object(agent_controller, "decide_healing_actions") as decide, patch.object(
            agent_controller, "execute_auto_repair"
        ) as execute:
            result = agent_controller.run_agent(
                {"issues": ["High CPU Usage"]},
                diagnosis_only=True,
                single_request=True,
            )
        self.api.chat.completions.create.assert_called_once()
        self.assertNotIn("tools", self.api.chat.completions.create.call_args.kwargs)
        decide.assert_not_called()
        execute.assert_not_called()
        self.assertEqual(result["type"], "diagnosis_only")


if __name__ == "__main__":
    unittest.main()
