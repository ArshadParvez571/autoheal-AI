"""Mocked tests for event grouping, diagnosis, approval, and dispatch."""

import unittest
from unittest.mock import Mock, patch

from agent import agent_controller
from healing import auto_repair, event_log_healing
from healing import os_recovery_cooldown
from healing.repair_approval import build_approval_request


def event(source="Service Control Manager", event_id=7031, message="The wuauserv service terminated unexpectedly.", timestamp="2026-12-01T10:00:00Z"):
    return {
        "source": source,
        "event_id": event_id,
        "timestamp": timestamp,
        "severity": "Error",
        "log_name": "System",
        "message": message,
    }


# Current monitor snapshot of a service that is expected to run but is stopped.
ELIGIBLE_WUAUSERV = {"name": "wuauserv", "status": "Stopped", "healthy": False,
                     "start_type": "automatic", "state_expectation": "should_run"}


def group_for(item):
    return event_log_healing.group_event_records([item])[0]


def approval_for(group, accepted=True):
    request = build_approval_request(
        group["proposed_action"], group.get("target_pid"), group.get("target_process")
    )
    return {**request, "approved": accepted}


class EventLogHealingTests(unittest.TestCase):
    def setUp(self):
        event_log_healing.clear_cooldowns()
        os_recovery_cooldown.clear()

    def decisions_for_events(self, events, services=None):
        report = agent_controller.summarize_system_health_report({
            "event_logs": {"events": events, "summary": {"Error": len(events)}},
            **({"services": {"services": services}} if services else {}),
        })
        response = type("Response", (), {"choices": [type("Choice", (), {
            "message": type("Message", (), {
                "content": '{"decisions": [{"issue": "Event Log", "selected_action": "no_action"}]}'
            })()
        })()]})()
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            return agent_controller.decide_healing_actions(
                {"system_health_report": report}, []
            )

    def test_agent_proposes_one_repair_for_grouped_known_events(self):
        # A start needs current evidence that the service should be running.
        decisions = self.decisions_for_events(
            [event(), event(), event()], services=[ELIGIBLE_WUAUSERV])
        proposals = [item for item in decisions if item.get("event_log_group")]
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["selected_action"], "start_windows_service")
        self.assertEqual(proposals[0]["event_log_group"]["occurrences"], 3)

    def test_agent_keeps_unknown_events_diagnosis_only(self):
        decisions = self.decisions_for_events([event("Unrecognized Provider", 777, "unknown")])
        self.assertFalse(any(item.get("event_log_group") for item in decisions))
        self.assertFalse(any(item.get("selected_action") in {
            "start_windows_service", "flush_dns", "restart_approved_app"
        } for item in decisions))

    def test_duplicate_service_and_event_proposals_merge_event_evidence(self):
        report = agent_controller.summarize_system_health_report({
            "services": {"services": [{
                **ELIGIBLE_WUAUSERV, "display_name": "Windows Update",
            }]},
            "event_logs": {"events": [event()], "summary": {"Error": 1}},
        })
        response = Mock()
        response.choices = [Mock(message=Mock(content='{"decisions": [{"issue": "Service", "selected_action": "no_action"}]}'))]
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            decisions = agent_controller.decide_healing_actions(
                {"system_health_report": report}, []
            )
        proposals = [item for item in decisions if item["selected_action"] == "start_windows_service"]
        self.assertEqual(len(proposals), 1)
        self.assertIn("event_log_group", proposals[0])

    def test_known_service_failure_maps_to_existing_service_healing(self):
        result = event_log_healing.classify_event(event())
        self.assertEqual(result["proposed_action"], "start_windows_service")
        self.assertEqual(result["target_process"], "wuauserv")

    def test_known_dns_event_maps_to_existing_network_action(self):
        result = event_log_healing.classify_event(event(
            "Microsoft-Windows-DNS-Client", 1014,
            "Name resolution for host timed out.",
        ))
        self.assertEqual(result["proposed_action"], "flush_dns")

    def test_known_application_failure_requires_configured_app_and_pid(self):
        result = event_log_healing.classify_event(event(
            "Application Error", 1000,
            "Faulting application name: chrome.exe, version: 1.0\nFaulting process id: 0x1234",
        ))
        self.assertEqual(result["proposed_action"], "restart_approved_app")
        self.assertEqual(result["target_process"], "chrome.exe")
        self.assertEqual(result["target_pid"], 0x1234)

    def test_unknown_event_is_diagnosis_only(self):
        result = event_log_healing.classify_event(event("Unknown Provider", 99999, "unfamiliar error"))
        self.assertIsNone(result["proposed_action"])
        self.assertIn("diagnosis only", result["diagnosis"])

    def test_repeated_events_are_grouped_into_one_record(self):
        groups = event_log_healing.group_event_records([event(), event(), event()])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["occurrences"], 3)
        self.assertEqual(groups[0]["event_ids"], [7031])

    def test_approval_denied_never_reaches_service_start(self):
        group = group_for(event())
        denied_request = approval_for(group, accepted=False)
        with patch.object(auto_repair.os_service_healing, "start_approved_service") as start:
            approval_result, outcome = event_log_healing.dispatch_event_repair(
                group, {}, [denied_request]
            )
        self.assertEqual(approval_result, "denied")
        self.assertEqual(outcome["status"], "awaiting_approval")
        start.assert_not_called()

    def test_approved_repair_dispatches_through_existing_repair_gate(self):
        group = group_for(event(
            "Microsoft-Windows-DNS-Client", 1014, "Resolver timeout."
        ))
        accepted = approval_for(group)
        with patch.object(
            auto_repair, "execute_auto_repair", return_value={"status": "recovered"}
        ) as dispatch:
            approval_result, outcome = event_log_healing.dispatch_event_repair(
                group, {"network": {}}, [accepted]
            )
        self.assertEqual(approval_result, "approved")
        self.assertEqual(outcome["status"], "recovered")
        dispatch.assert_called_once_with(
            action="flush_dns", system_data={"network": {}}, target_pid=None,
            target_process=None, approval=accepted,
        )

    def test_repair_exception_is_reported_and_logged(self):
        group = group_for(event())
        accepted = approval_for(group)
        with patch.object(auto_repair, "execute_auto_repair", side_effect=RuntimeError("mock failure")), \
             patch.object(event_log_healing, "_LOGGER") as logger:
            approval_result, outcome = event_log_healing.dispatch_event_repair(
                group, {}, [accepted]
            )
        self.assertEqual(approval_result, "approved")
        self.assertEqual(outcome["status"], "failed")
        logger.info.assert_called_once()
        payload = logger.info.call_args.kwargs["extra"]["event_healing"]
        self.assertEqual(payload["event_ids"], [7031])
        self.assertEqual(payload["approval_result"], "approved")
        self.assertEqual(payload["repair_outcome"]["status"], "failed")

    def test_cooldown_prevents_repeat_dispatch(self):
        group = group_for(event())
        event_log_healing.record_attempt(group, now=100)
        self.assertTrue(event_log_healing.cooldown_active(group, now=101))
        with patch.object(event_log_healing.time, "monotonic", return_value=101), \
             patch.object(auto_repair, "execute_auto_repair") as dispatch:
            approval_result, outcome = event_log_healing.dispatch_event_repair(
                group, {}, [approval_for(group)]
            )
        self.assertEqual(approval_result, "cooldown")
        self.assertEqual(outcome["status"], "cooldown")
        dispatch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
