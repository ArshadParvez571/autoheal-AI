"""Mocked integration coverage for service proposals and approved dispatch."""

import unittest
from unittest.mock import Mock, patch

from agent import agent_controller
from healing import auto_repair, os_service_healing
from healing import os_recovery_cooldown
from healing.repair_approval import build_approval_request


def health_with_service(name="wuauserv", status="Stopped", start_type="manual"):
    # Mirrors monitoring/os_services.py: a stopped Manual service is healthy/idle.
    should_run = status == "Running" or start_type in {"automatic", "delayed automatic", "boot", "system"}
    return {
        "overall_status": "WARNING",
        "services": {"services": [{
            "name": name, "display_name": name, "status": status,
            "healthy": not (status == "Stopped" and should_run),
            "state_expectation": "should_run" if should_run else "may_be_stopped_when_idle",
            "recognized": True, "start_type": start_type,
        }]},
    }


def approved(name):
    return {
        **build_approval_request("start_windows_service", target_process=name),
        "approved": True,
    }


class FakeService:
    def __init__(self, status="stopped", start_type="manual", error=None):
        self.status = status
        self.start_type = start_type
        self.error = error
        self.start_calls = 0
        self.configuration = {"start_type": start_type, "dependencies": ["mock"]}

    def as_dict(self):
        return {"status": self.status, "start_type": self.start_type}

    def start(self):
        self.start_calls += 1
        if self.error:
            raise self.error
        self.status = "running"


class WindowsServiceIntegrationTests(unittest.TestCase):
    def setUp(self):
        os_recovery_cooldown.clear()

    def decisions_for(self, service):
        response = Mock()
        response.choices = [Mock(message=Mock(content='{"decisions": [{"issue": "Windows Service Issue", "selected_action": "no_action"}]}'))]
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            return agent_controller.decide_healing_actions(
                {"system_health_report": agent_controller.summarize_system_health_report(
                    health_with_service(**service)
                )},
                [],
            )

    def test_healthy_service_has_no_start_proposal(self):
        decisions = self.decisions_for({"status": "Running", "start_type": "automatic"})
        self.assertFalse(any(item["selected_action"] == "start_windows_service" for item in decisions))

    def test_stopped_eligible_service_proposes_approval_gated_start(self):
        decisions = self.decisions_for({"status": "Stopped", "start_type": "automatic"})
        proposal = next(item for item in decisions if item["selected_action"] == "start_windows_service")
        self.assertEqual(proposal["target_process"], "wuauserv")
        self.assertTrue(proposal["requires_approval"])

    def test_approval_denied_does_not_call_service_healer(self):
        with patch.object(auto_repair.os_service_healing, "start_approved_service") as start:
            result = auto_repair.execute_auto_repair(
                "start_windows_service", {}, target_process="wuauserv", approval=None
            )
        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(result["approval_request"]["service_name"], "wuauserv")
        start.assert_not_called()

    def test_approval_for_other_service_does_not_start(self):
        with patch.object(auto_repair.os_service_healing, "start_approved_service") as start:
            result = auto_repair.execute_auto_repair(
                "start_windows_service", {}, target_process="wuauserv", approval=approved("BITS")
            )
        self.assertEqual(result["status"], "awaiting_approval")
        start.assert_not_called()

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_exact_approval_dispatches_to_existing_healer(self):
        with patch.object(
            auto_repair.os_service_healing,
            "start_approved_service",
            return_value={"status": "completed", "service_name": "wuauserv"},
        ) as start:
            result = auto_repair.execute_auto_repair(
                "start_windows_service", {}, target_process="wuauserv", approval=approved("wuauserv")
            )
        self.assertEqual(result["status"], "completed")
        start.assert_called_once_with("wuauserv", approval=approved("wuauserv"))

    def test_protected_service_is_blocked(self):
        with patch.object(os_service_healing, "_is_administrator", return_value=True), \
             patch.object(os_service_healing.psutil, "win_service_get") as query:
            result = auto_repair.execute_auto_repair(
                "start_windows_service", {}, target_process="WinDefend",
                approval=approved("WinDefend"),
            )
        self.assertEqual(result["status"], "blocked")
        query.assert_not_called()

    def test_disabled_service_is_blocked_without_start(self):
        service = FakeService(start_type="disabled")
        with patch.object(os_service_healing, "_is_administrator", return_value=True), \
             patch.object(os_service_healing.psutil, "win_service_get", return_value=service):
            result = auto_repair.execute_auto_repair(
                "start_windows_service", {}, target_process="wuauserv",
                approval=approved("wuauserv"),
            )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(service.start_calls, 0)

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_start_failure_returns_safe_failure_result(self):
        service = FakeService(error=PermissionError("access denied"))
        with patch.object(os_service_healing.subprocess, "run", return_value=Mock(
                returncode=5, stdout="", stderr="Access is denied.")) as command, \
             patch.object(os_service_healing, "_is_administrator", return_value=True), \
             patch.object(os_service_healing.psutil, "win_service_get", return_value=service):
            result = auto_repair.execute_auto_repair(
                "start_windows_service", {}, target_process="wuauserv",
                approval=approved("wuauserv"),
            )
        self.assertEqual(result["status"], "start_failed")
        command.assert_called_once()
        self.assertEqual(service.configuration["start_type"], "manual")


if __name__ == "__main__":
    unittest.main()
