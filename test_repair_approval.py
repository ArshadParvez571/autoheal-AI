"""Mocked tests for the centralized, action-specific repair approval gate."""

import unittest
from unittest.mock import patch

from agent import agent_controller
from healing import auto_repair, network_repair
from healing.repair_approval import build_approval_request


def approved(action, target_pid=None, target_process=None):
    return {
        **build_approval_request(action, target_pid, target_process),
        "approved": True,
    }


class RepairApprovalTests(unittest.TestCase):
    def test_unapproved_cpu_repair_is_blocked_before_execution(self):
        with patch.object(auto_repair, "reduce_process_priority") as execute:
            result = auto_repair.execute_auto_repair(
                "reduce_process_priority", {"cpu": 99}, target_pid=42,
                target_process="worker.exe",
            )
        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(result["approval_request"]["target_pid"], 42)
        execute.assert_not_called()

    def test_unapproved_ram_repair_is_blocked_before_execution(self):
        with patch.object(auto_repair, "close_approved_app") as execute:
            result = auto_repair.execute_auto_repair(
                "close_approved_app", {"ram": 99}, target_pid=42,
                target_process="approved.exe",
            )
        self.assertEqual(result["status"], "awaiting_approval")
        execute.assert_not_called()

    def test_unapproved_network_repair_is_blocked_at_both_boundaries(self):
        with patch.object(auto_repair, "execute_network_repair_action") as execute:
            result = auto_repair.execute_auto_repair("flush_dns", {})
        self.assertEqual(result["status"], "awaiting_approval")
        execute.assert_not_called()

        with patch.object(network_repair, "check_network") as diagnostics:
            direct = network_repair.execute_network_repair_action("flush_dns")
        self.assertEqual(direct["status"], "awaiting_approval")
        diagnostics.assert_not_called()

    def test_unapproved_disk_cleanup_is_blocked_without_scanning_or_deleting(self):
        with patch.object(auto_repair, "preview_temp_cleanup") as preview, patch.object(
            auto_repair, "cleanup_temp_files"
        ) as cleanup:
            result = auto_repair.execute_auto_repair("temp_cleanup", {})
        self.assertEqual(result["status"], "awaiting_approval")
        preview.assert_not_called()
        cleanup.assert_not_called()

        direct = auto_repair.cleanup_temp_files(confirm=True)
        self.assertEqual(direct["status"], "awaiting_approval")

    def test_approved_disk_cleanup_reaches_existing_cleanup_with_exact_approval(self):
        request = approved("temp_cleanup")
        with patch.object(auto_repair, "preview_temp_cleanup", return_value={"file_count": 1}), \
             patch.object(auto_repair, "cleanup_temp_files", return_value={"status": "mocked"}) as cleanup:
            result = auto_repair.execute_auto_repair(
                "temp_cleanup", {}, approval=request
            )
        self.assertEqual(result["status"], "mocked")
        cleanup.assert_called_once_with(confirm=True, approval=request)

    def test_exact_approved_cpu_action_reaches_existing_validation(self):
        request = approved("reduce_process_priority", 42, "worker.exe")
        process = type("FakeProcess", (), {})()
        process.current_priority = 0
        process.name = lambda: "worker.exe"

        def fake_nice(value=None):
            if value is not None:
                process.current_priority = value
            return process.current_priority

        process.nice = fake_nice
        with patch.object(auto_repair.psutil, "Process", return_value=process) as get_process, \
             patch.object(auto_repair, "measure_cpu", return_value=(10.0, 10.0)), \
             patch.object(auto_repair.psutil, "BELOW_NORMAL_PRIORITY_CLASS", 1, create=True):
            result = auto_repair.execute_auto_repair(
                "reduce_process_priority", {"cpu": 100}, target_pid=42,
                target_process="worker.exe", approval=request,
            )
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["priority_change_verified"])
        get_process.assert_called_once_with(42)

        wrong_target = auto_repair.execute_auto_repair(
            "reduce_process_priority", {"cpu": 100}, target_pid=43,
            target_process="worker.exe", approval=request,
        )
        self.assertEqual(wrong_target["status"], "awaiting_approval")

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_approved_network_action_reaches_existing_dispatch(self):
        request = approved("flush_dns")
        with patch.object(
            auto_repair, "execute_network_repair_action", return_value={"status": "mocked"}
        ) as execute:
            result = auto_repair.execute_auto_repair(
                "flush_dns", {}, approval=request
            )
        self.assertEqual(result["status"], "mocked")
        execute.assert_called_once_with("flush_dns", approval=request)

    def test_diagnosis_only_never_executes_repair(self):
        fake_client = patch.object(agent_controller, "client")
        with fake_client as client, patch.object(
            agent_controller, "get_system_health_report", return_value={}
        ), patch.object(agent_controller, "execute_auto_repair") as execute:
            client.chat.completions.create.return_value.choices = [
                type("Choice", (), {"message": type("Message", (), {
                    "content": "read only", "tool_calls": None
                })()})()
            ]
            result = agent_controller.run_agent(
                {"issues": ["High CPU Usage"]}, diagnosis_only=True
            )
        self.assertEqual(result["type"], "diagnosis_only")
        execute.assert_not_called()

    def test_normal_agent_path_reports_awaiting_approval_without_execution(self):
        fake_client = patch.object(agent_controller, "client")
        decision = {
            "issue": "High CPU Usage", "selected_action": "reduce_process_priority",
            "target_pid": 42, "target_process": "worker.exe", "reason": "mocked",
        }
        with fake_client as client, patch.object(
            agent_controller, "get_system_health_report", return_value={}
        ), patch.object(agent_controller, "decide_healing_actions", return_value=[decision]), \
             patch.object(agent_controller, "validate_decision",  # mocked decider = pre-validated
                          side_effect=lambda d, *a, **k: d), \
             patch.object(auto_repair, "reduce_process_priority") as execute:
            client.chat.completions.create.return_value.choices = [
                type("Choice", (), {"message": type("Message", (), {
                    "content": "investigated", "tool_calls": None
                })()})()
            ]
            result = agent_controller.run_agent(
                {"cpu": 99, "issues": ["High CPU Usage"]}
            )
        repair = result["repairs"][0]
        self.assertEqual(repair["repair_result"]["status"], "awaiting_approval")
        self.assertEqual(repair["decision"]["approval_request"]["target_pid"], 42)
        self.assertTrue(repair["decision"]["requires_approval"])
        execute.assert_not_called()

    def test_offline_monitoring_path_cannot_bypass_gate(self):
        network = {
            "problems": ["No internet connectivity"], "internet_reachable": False,
            "dns_working": False, "wifi_radio": "On", "adapter_status": "Up",
        }
        with patch.object(agent_controller, "check_network", return_value=network), \
             patch.object(agent_controller, "select_local_network_action", return_value="flush_dns"), \
             patch.object(agent_controller, "validate_network_repair_decision", return_value={
                 "issue": "Network Issue", "selected_action": "flush_dns", "reason": "mocked"
             }), \
             patch.object(agent_controller, "execute_auto_repair", wraps=auto_repair.execute_auto_repair) as execute, \
             patch.object(network_repair, "check_network") as network_execute:
            result = agent_controller.run_offline_network_healing_loop(
                initial_network=network
            )
        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(result["approval_request"]["action"], "flush_dns")
        network_execute.assert_not_called()
        self.assertEqual(execute.call_args.kwargs["approval"], None)


if __name__ == "__main__":
    unittest.main()
