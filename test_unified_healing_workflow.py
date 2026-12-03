"""End-to-end orchestration coverage with all system mutations mocked."""

import unittest
from unittest.mock import patch

from agent import agent_controller
from healing import auto_repair
from healing.repair_approval import build_approval_request


class UnifiedHealingWorkflowTests(unittest.TestCase):
    def test_monitor_diagnose_propose_approve_execute_verify_and_log(self):
        report = {
            "overall_status": "WARNING",
            "resources": {"cpu": 95, "ram": 30, "disk": 40},
            "network": {"internet_reachable": True, "problems": []},
            "services": {"services": [], "summary": {"unhealthy": 0}},
            "event_logs": {"events": [], "summary": {}},
            "restart": {"restart_required": False},
            "windows_update": {}, "disk_health": {"volumes": []},
            "hardware": {}, "device_health": {"devices": [], "summary": {"error_count": 0}},
            "issues": [{"severity": "WARNING", "source": "resources", "message": "CPU high"}],
            "errors": [], "system": {"platform": "Windows"}, "os": {},
        }
        decision = {
            "issue": "High CPU Usage", "selected_action": "reduce_process_priority",
            "target_pid": 4242, "target_process": "worker.exe",
            "reason": "Observed high CPU", "requires_approval": True,
        }
        approval = {**build_approval_request(
            "reduce_process_priority", 4242, "worker.exe"), "approved": True}
        def response(message):
            return type("Response", (), {"choices": [type("Choice", (), {"message": message})()]})()
        tool_call = type("ToolCall", (), {
            "id": "cpu-investigation", "function": type("Function", (), {
                "name": "analyze_high_cpu", "arguments": "{}"})()
        })()
        first = type("Message", (), {"content": "Inspecting CPU evidence.", "tool_calls": [tool_call]})()
        final = type("Message", (), {"content": "CPU pressure is confirmed; worker.exe is a candidate.", "tool_calls": None})()
        with patch.object(agent_controller, "get_system_health_report", return_value=report), \
             patch.object(agent_controller, "client") as client, \
             patch.object(agent_controller, "decide_healing_actions", return_value=[decision]), \
             patch.object(agent_controller, "analyze_high_cpu", return_value=[
                 {"pid": 4242, "name": "worker.exe", "cpu": 70, "ram": 2}
             ]), \
             patch.object(auto_repair, "reduce_process_priority", return_value={
                 "status": "completed", "verification": {"status": "verified"}
             }) as repair_operation, \
             patch.object(agent_controller.logger, "info") as log:
            client.chat.completions.create.side_effect = [response(first), response(final)]
            result = agent_controller.run_agent({}, approved_actions=[approval])

        self.assertEqual(result["type"], "completed")
        self.assertEqual(result["repairs"][0]["repair_result"]["status"], "completed")
        self.assertEqual(result["repairs"][0]["repair_result"]["verification"]["status"], "verified")
        repair_operation.assert_called_once()
        self.assertEqual(result["system_health_report"]["resources"]["cpu_percent"], 95)
        self.assertEqual(result["investigations"][0]["tool"], "analyze_high_cpu")
        stages = [call.kwargs.get("extra", {}).get("healing_workflow", {}).get("stage")
                  for call in log.call_args_list]
        self.assertIn("proposal", stages)
        self.assertIn("outcome", stages)

    def test_unapproved_proposal_stays_pending_and_never_mutates(self):
        with patch.object(auto_repair, "reduce_process_priority") as mutation:
            result = auto_repair.execute_auto_repair(
                "reduce_process_priority", {"cpu": 99}, target_pid=4242,
                target_process="worker.exe")
        self.assertEqual(result["status"], "awaiting_approval")
        mutation.assert_not_called()


if __name__ == "__main__":
    unittest.main()
