"""Mocked tests for safe, approval-gated Windows service starting."""

import subprocess
import unittest
from unittest.mock import Mock

from healing import os_service_healing as healing

_AUTO_APPROVAL = object()


def approved(name):
    return {**healing.build_service_approval(name), "approved": True}


class FakeService:
    def __init__(self, status="stopped", start_type="manual"):
        self.status = status
        self.start_type = start_type
        self.configuration = {"start_type": start_type, "dependencies": ["mock-dependency"]}

    def as_dict(self):
        return {"status": self.status, "start_type": self.start_type}


class WindowsServiceHealingTests(unittest.TestCase):
    def run_action(self, name="wuauserv", service=None, approval=_AUTO_APPROVAL, admin=True,
                   query=None, command_runner=None, **kwargs):
        service = service or FakeService()
        query = query or Mock(return_value=service)
        if command_runner is None:
            def successful_start(*_args, **_kwargs):
                service.status = "running"
                return Mock(returncode=0, stdout="", stderr="")
            command_runner = Mock(side_effect=successful_start)
        self.command_runner = command_runner
        kwargs.setdefault("timeout", 1)
        return healing.start_approved_service(
            name, approval=approved(name) if approval is _AUTO_APPROVAL else approval,
            is_administrator=lambda: admin, service_get=query,
            command_runner=command_runner, poll_interval=0, **kwargs,
        ), service, query

    def test_approved_stopped_service_starts_and_is_verified(self):
        result, _, query = self.run_action()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["verified_status"], "running")
        self.assertEqual(result["before_state"], {"status": "stopped", "start_type": "manual"})
        self.assertEqual(result["after_state"], {"status": "running", "start_type": "manual"})
        self.command_runner.assert_called_once_with(
            ["sc.exe", "start", "wuauserv"], capture_output=True, text=True,
            timeout=healing.START_COMMAND_TIMEOUT_SECONDS, check=False,
        )
        self.assertGreaterEqual(query.call_count, 3)

    def test_already_running_service_is_not_started(self):
        result, _, _ = self.run_action(service=FakeService(status="running"))
        self.assertEqual(result["status"], "already_running")
        self.assertEqual(result["verification_outcome"], "verified")
        self.assertEqual(result["verified_status"], "running")
        self.assertFalse(result["execution_attempted"])
        self.assertIn("no start command", result["reason"])
        self.command_runner.assert_not_called()

    def test_service_not_allowlisted_is_blocked_before_operations(self):
        query = Mock()
        result, _, _ = self.run_action("RpcSs", query=query)
        self.assertEqual(result["status"], "blocked")
        query.assert_not_called()

    def test_missing_or_mismatched_approval_does_not_start(self):
        for approval in (None, approved("BITS"),
                         {**approved("wuauserv"), "action": "restart_windows_service"},
                         {**approved("wuauserv"), "approved": False}):
            result, _, _ = self.run_action(approval=approval)
            self.assertEqual(result["status"], "awaiting_approval")
            self.command_runner.assert_not_called()

    def test_disabled_service_is_blocked(self):
        result, _, _ = self.run_action(service=FakeService(start_type="disabled"))
        self.assertEqual(result["status"], "blocked")
        self.command_runner.assert_not_called()

    def test_administrator_permission_unavailable_blocks_action(self):
        result, _, query = self.run_action(admin=False)
        self.assertEqual(result["status"], "blocked")
        self.command_runner.assert_not_called()
        query.assert_not_called()

    def test_command_failure_is_reported(self):
        runner = Mock(return_value=Mock(returncode=5, stdout="", stderr="Access is denied."))
        result, _, _ = self.run_action(command_runner=runner)
        self.assertEqual(result["status"], "start_failed")
        self.assertIn("exit 5", result["reason"])
        self.assertIn("Access is denied", result["reason"])

    def test_command_timeout_is_reported(self):
        runner = Mock(side_effect=subprocess.TimeoutExpired(["sc.exe", "start", "BITS"], 20))
        result, _, _ = self.run_action(command_runner=runner)
        self.assertEqual(result["status"], "start_failed")
        self.assertIn("timed out", result["reason"])

    def test_verification_failure_after_successful_command_is_reported(self):
        service = FakeService()
        runner = Mock(return_value=Mock(returncode=0, stdout="START_PENDING", stderr=""))
        ticks = iter([0, 0, 1, 1])
        result, _, _ = self.run_action(service=service, command_runner=runner, timeout=1,
                                       clock=lambda: next(ticks), sleeper=lambda _: None)
        self.assertEqual(result["status"], "verification_failed")
        self.assertEqual(result["verification_outcome"], "failed")
        self.assertEqual(result["verified_status"], "stopped")

    def test_verification_timeout_is_reported(self):
        service = FakeService()
        runner = Mock(return_value=Mock(returncode=0, stdout="START_PENDING", stderr=""))
        ticks = iter([0, 0, 1, 1])
        result, _, _ = self.run_action(service=service, command_runner=runner, timeout=1,
                                       clock=lambda: next(ticks), sleeper=lambda _: None)
        self.assertEqual(result["status"], "verification_failed")
        self.assertIn("Timed out", result["reason"])

    def test_status_query_failure_during_verification_is_reported(self):
        service = FakeService()
        query = Mock(side_effect=[service, service, OSError("service manager unavailable")])
        result, _, _ = self.run_action(query=query)
        self.assertEqual(result["status"], "verification_failed")
        self.assertIn("Could not verify", result["reason"])

    def test_state_change_before_execution_prevents_start(self):
        query = Mock(side_effect=[FakeService(), FakeService(status="running")])
        result, _, _ = self.run_action(query=query)
        self.assertEqual(result["status"], "already_running")
        self.command_runner.assert_not_called()

    def test_protected_critical_and_security_services_are_rejected(self):
        for name in ("RpcSs", "EventLog", "WinDefend", "MpsSvc", "DcomLaunch"):
            result, _, _ = self.run_action(name)
            self.assertEqual(result["status"], "blocked", name)

    def test_service_configuration_is_never_modified(self):
        service = FakeService()
        initial_configuration = {key: list(value) if isinstance(value, list) else value
                                 for key, value in service.configuration.items()}
        result, _, _ = self.run_action(service=service)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(service.configuration, initial_configuration)


if __name__ == "__main__":
    unittest.main()
