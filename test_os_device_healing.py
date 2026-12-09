"""Mocked tests for safe Windows PnP device recovery and dispatch."""

import unittest
from unittest.mock import Mock, patch

from agent import agent_controller
from healing import auto_repair, os_device_healing
from healing import os_recovery_cooldown
from healing.repair_approval import build_approval_request


INSTANCE = r"HID\VID_1234&PID_5678\7&MOCK&0&0000"


def device(status="Error", code=43, device_class="HIDClass", name="USB Input Device", instance_id=INSTANCE):
    return {
        "name": name,
        "device_class": device_class,
        "status": status,
        "config_manager_error_code": code,
        "instance_id": instance_id,
        "has_error": status != "OK" or code not in (None, 0),
    }


def approval(instance_id=INSTANCE, accepted=True):
    return {
        **build_approval_request("rescan_windows_device", target_device=instance_id),
        "approved": accepted,
    }


class DeviceHealingTests(unittest.TestCase):
    def setUp(self):
        os_recovery_cooldown.clear()

    def test_healthy_device_is_not_a_recovery_candidate(self):
        classification = os_device_healing.classify_device(device("OK", 0))
        self.assertEqual(classification["state"], "healthy")
        self.assertIsNone(classification["action"])

    def test_agent_proposes_exact_approved_rescan_for_recoverable_issue(self):
        summary = agent_controller.summarize_system_health_report({
            "device_health": {
                "devices": [device()],
                "summary": {"device_count": 1, "error_count": 1},
            }
        })
        response = Mock()
        response.choices = [Mock(message=Mock(content='{"decisions": [{"issue": "Device", "selected_action": "no_action"}]}'))]
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            decisions = agent_controller.decide_healing_actions(
                {"system_health_report": summary}, []
            )
        proposal = next(item for item in decisions if item["selected_action"] == "rescan_windows_device")
        self.assertEqual(proposal["target_device"], INSTANCE)
        self.assertTrue(proposal["requires_approval"])

    def test_device_cooldown_starts_at_attempt_not_at_proposal(self):
        summary = agent_controller.summarize_system_health_report({
            "device_health": {
                "devices": [device()],
                "summary": {"device_count": 1, "error_count": 1},
            }
        })
        response = Mock()
        response.choices = [Mock(message=Mock(content='{"decisions": [{"issue": "Device", "selected_action": "no_action"}]}'))]
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            first = agent_controller.decide_healing_actions(
                {"system_health_report": summary}, []
            )
            second = agent_controller.decide_healing_actions(
                {"system_health_report": summary}, []
            )
            # Only a real rescan attempt (recorded by the healer) starts the cooldown.
            os_recovery_cooldown.record(os_device_healing.ACTION, INSTANCE)
            third = agent_controller.decide_healing_actions(
                {"system_health_report": summary}, []
            )
        self.assertTrue(any(item["selected_action"] == "rescan_windows_device" for item in first))
        self.assertTrue(any(item["selected_action"] == "rescan_windows_device" for item in second))
        self.assertFalse(any(item["selected_action"] == "rescan_windows_device" for item in third))

    def test_approval_denied_does_not_query_or_rescan_device(self):
        with patch.object(auto_repair.os_device_healing, "rescan_approved_device") as recover:
            result = auto_repair.execute_auto_repair(
                "rescan_windows_device", {}, target_device=INSTANCE, approval=None
            )
        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(result["approval_request"]["target_device"], INSTANCE)
        recover.assert_not_called()

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_exact_approval_dispatches_existing_device_healer(self):
        request = approval()
        with patch.object(
            auto_repair.os_device_healing,
            "rescan_approved_device",
            return_value={"status": "completed"},
        ) as recover:
            result = auto_repair.execute_auto_repair(
                "rescan_windows_device", {}, target_device=INSTANCE, approval=request
            )
        self.assertEqual(result["status"], "completed")
        recover.assert_called_once_with(INSTANCE, approval=request)

    def test_recoverable_device_rescans_and_verifies_healthy_state(self):
        current = device()
        query = Mock(side_effect=lambda _instance: dict(current))

        def rescan(_instance):
            current.update(status="OK", config_manager_error_code=0, has_error=False)

        result = os_device_healing.rescan_approved_device(
            INSTANCE, approval(), device_get=query, rescan=rescan,
            is_administrator=lambda: True,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["verified_config_manager_error_code"], 0)
        self.assertEqual(query.call_count, 3)

    def test_protected_device_is_blocked_without_rescan(self):
        protected = device(device_class="Net", name="Intel Network Adapter")
        rescan = Mock()
        result = os_device_healing.rescan_approved_device(
            INSTANCE, approval(), device_get=lambda _instance: protected,
            rescan=rescan, is_administrator=lambda: True,
        )
        self.assertEqual(result["status"], "blocked")
        rescan.assert_not_called()

    def test_nonrecoverable_driver_code_recommends_manual_intervention(self):
        classification = os_device_healing.classify_device(device(code=28))
        self.assertEqual(classification["state"], "manual_review")
        self.assertIsNone(classification["action"])
        self.assertIn("will not install", classification["diagnosis"])

    def test_reinstall_required_and_unknown_devices_cannot_be_rescanned(self):
        for candidate in (device(code=18), device(code=43, device_class="Unknown")):
            rescan = Mock()
            result = os_device_healing.rescan_approved_device(
                INSTANCE, approval(), device_get=lambda _instance, record=candidate: record,
                rescan=rescan, is_administrator=lambda: True,
            )
            self.assertEqual(result["status"], "blocked")
            rescan.assert_not_called()

    def test_failed_rescan_is_reported_safely(self):
        result = os_device_healing.rescan_approved_device(
            INSTANCE, approval(), device_get=lambda _instance: device(),
            rescan=Mock(side_effect=OSError("mock PnP failure")),
            is_administrator=lambda: True,
        )
        self.assertEqual(result["status"], "start_failed")
        self.assertIn("mock PnP failure", result["reason"])

    def test_verification_failure_when_device_remains_unhealthy(self):
        result = os_device_healing.rescan_approved_device(
            INSTANCE, approval(), device_get=lambda _instance: device(),
            rescan=Mock(), is_administrator=lambda: True,
        )
        self.assertEqual(result["status"], "verification_failed")

    def test_healthy_state_recheck_avoids_rescan(self):
        rescan = Mock()
        result = os_device_healing.rescan_approved_device(
            INSTANCE, approval(), device_get=lambda _instance: device("OK", 0),
            rescan=rescan, is_administrator=lambda: True,
        )
        self.assertEqual(result["status"], "already_healthy")
        rescan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
