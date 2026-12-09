"""Mocked restart/crash correlation and approval-gated recovery tests."""

import unittest
from unittest.mock import patch

from agent import agent_controller
from healing import auto_repair, event_log_healing, os_restart_healing
from healing.repair_approval import build_approval_request


def record(source, event_id, message="", timestamp="2026-12-01T10:00:00Z"):
    return {
        "source": source, "event_id": event_id, "message": message,
        "timestamp": timestamp, "severity": "Error", "log_name": "System",
    }


def analyze(events):
    return os_restart_healing.analyze_restart_history(
        {"restart_required": False}, events, boot_time="2026-12-01T09:59:00Z"
    )


class WindowsRestartHealingTests(unittest.TestCase):
    def setUp(self):
        event_log_healing.clear_cooldowns()

    def test_unexpected_restart_is_detected_and_events_are_coalesced(self):
        result = analyze([
            record("Microsoft-Windows-Kernel-Power", 41),
            record("EventLog", 6008, "Previous shutdown was unexpected.", "2026-12-01T10:01:00Z"),
        ])
        self.assertEqual(result["status"], "unexpected_restart")
        self.assertEqual(result["unexpected_count"], 1)
        self.assertEqual(result["restart_event_ids"], [41, 6008])
        self.assertEqual(result["previous_boot"]["reported_boot_time"], "2026-12-01T09:59:00Z")
        self.assertEqual(len(result["incidents"]), 1)
        self.assertEqual(len(result["incidents"][0]["events"]), 2)

    def test_duplicate_records_do_not_inflate_incident_or_event_counts(self):
        event = record("Microsoft-Windows-Kernel-Power", 41)
        result = analyze([event, dict(event)])
        self.assertEqual(result["unexpected_count"], 1)
        self.assertEqual(result["unexpected_event_count"], 1)

    def test_tpm_bitlocker_and_update_timeline_is_context_not_cause(self):
        result = analyze([
            record("Microsoft-Windows-BitLocker-Driver", 24641, "Key retrieval issue.", "2026-12-01T09:59:00Z"),
            record("Microsoft-Windows-Kernel-Power", 41, timestamp="2026-12-01T10:00:00Z"),
            record("Microsoft-Windows-TPM-WMI", 17, "TPM command failed.", "2026-12-01T10:01:00Z"),
        ])
        incident = result["incidents"][0]
        self.assertEqual(result["cause"]["type"], "unknown")
        self.assertFalse(result["cause"]["causal_link_confirmed"])
        self.assertEqual(incident["related_event_count"], 2)
        self.assertIn("does not prove", incident["evidence_limitations"])

    def test_planned_event_is_separate_from_unexpected_incident(self):
        result = analyze([
            record("User32", 1074, "Restart requested.", "2026-12-01T08:00:00Z"),
            record("Microsoft-Windows-Kernel-Power", 41, timestamp="2026-12-01T10:00:00Z"),
        ])
        self.assertEqual(len(result["incidents"]), 2)
        self.assertEqual([item["classification"] for item in result["incidents"]], ["planned", "unexpected"])

    def test_normal_restart_is_classified_without_repair(self):
        result = analyze([
            record("User32", 1074, "Restart initiated by user.", "2026-12-01T10:00:00Z"),
            record("EventLog", 6006, "Event log service stopped.", "2026-12-01T10:01:00Z"),
        ])
        self.assertEqual(result["status"], "normal_restart")
        self.assertIsNone(result["cause"]["proposed_action"])

    def test_repeated_restart_and_crash_incidents_are_counted(self):
        result = analyze([
            record("Microsoft-Windows-Kernel-Power", 41, timestamp="2026-12-01T08:00:00Z"),
            record("Microsoft-Windows-WER-SystemErrorReporting", 1001, "Bugcheck", "2026-12-01T08:01:00Z"),
            record("Microsoft-Windows-Kernel-Power", 41, timestamp="2026-12-01T09:00:00Z"),
        ])
        self.assertEqual(result["status"], "repeated_unexpected_restart")
        self.assertEqual(result["unexpected_count"], 2)
        self.assertEqual(result["crash_count"], 1)
        self.assertTrue(result["repeated"])

    def test_correlated_known_service_cause_reuses_existing_action(self):
        result = analyze([
            record("Service Control Manager", 7031,
                   "The wuauserv service terminated unexpectedly.", "2026-12-01T09:59:00Z"),
            record("Microsoft-Windows-Kernel-Power", 41,
                   "The system rebooted without cleanly shutting down.", "2026-12-01T10:00:00Z"),
        ])
        cause = result["cause"]
        self.assertEqual(cause["type"], "service_failure")
        self.assertEqual(cause["proposed_action"], "start_windows_service")
        self.assertFalse(cause["causal_link_confirmed"])

    def test_unknown_restart_cause_remains_diagnosis_only(self):
        result = analyze([record("Microsoft-Windows-Kernel-Power", 41)])
        self.assertEqual(result["cause"]["type"], "unknown")
        self.assertIsNone(result["cause"]["proposed_action"])

    def test_agent_attaches_restart_correlation_to_existing_event_proposal(self):
        source = [
            record("Service Control Manager", 7031,
                   "The wuauserv service terminated unexpectedly.", "2026-12-01T09:59:00Z"),
            record("Microsoft-Windows-Kernel-Power", 41,
                   "Unexpected shutdown.", "2026-12-01T10:00:00Z"),
        ]
        summary = agent_controller.summarize_system_health_report({
            "event_logs": {"events": source, "summary": {"Critical": 1, "Error": 1}},
            "restart": {"restart_required": False, "reasons": []},
            "os": {"system_boot_time": "2026-12-01T10:00:00Z"},
            # A start needs current evidence that the service should be running.
            "services": {"services": [{"name": "wuauserv", "status": "Stopped", "healthy": False,
                                       "start_type": "automatic", "state_expectation": "should_run"}]},
        })
        response = type("Response", (), {"choices": [type("Choice", (), {
            "message": type("Message", (), {
                "content": '{"decisions": [{"issue": "Event Log", "selected_action": "no_action"}]}'
            })()
        })()]})()
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            decisions = agent_controller.decide_healing_actions(
                {"system_health_report": summary}, []
            )
        proposal = next(item for item in decisions if item.get("event_log_group"))
        context = proposal["event_log_group"]["restart_context"]
        self.assertEqual(proposal["selected_action"], "start_windows_service")
        self.assertEqual(context["status"], "unexpected_restart")
        self.assertEqual(context["restart_event_ids"], [41])

    def test_restart_context_denied_approval_does_not_start_service(self):
        group = event_log_healing.group_event_records([
            record("Service Control Manager", 7031,
                   "The wuauserv service terminated unexpectedly.")
        ])[0]
        group["restart_context"] = {
            "status": "system_crash", "restart_event_ids": [41, 1001],
            "cause": {"type": "service_failure"},
        }
        request = build_approval_request("start_windows_service", target_process="wuauserv")
        request["approved"] = False
        with patch.object(auto_repair.os_service_healing, "start_approved_service") as start:
            status, outcome = event_log_healing.dispatch_event_repair(group, {}, [request])
        self.assertEqual(status, "denied")
        self.assertEqual(outcome["status"], "awaiting_approval")
        start.assert_not_called()

    def test_approved_correlated_repair_dispatches_existing_repair(self):
        group = event_log_healing.group_event_records([
            record("Service Control Manager", 7031,
                   "The wuauserv service terminated unexpectedly.")
        ])[0]
        request = {
            **build_approval_request("start_windows_service", target_process="wuauserv"),
            "approved": True,
        }
        with patch.object(auto_repair, "execute_auto_repair", return_value={"status": "completed"}) as dispatch:
            status, outcome = event_log_healing.dispatch_event_repair(group, {}, [request])
        self.assertEqual(status, "approved")
        self.assertEqual(outcome["status"], "completed")
        dispatch.assert_called_once()

    def test_restart_cooldown_blocks_second_recovery_attempt(self):
        group = event_log_healing.group_event_records([
            record("Service Control Manager", 7031,
                   "The wuauserv service terminated unexpectedly.")
        ])[0]
        event_log_healing.record_attempt(group)
        self.assertTrue(event_log_healing.cooldown_active(group))
        with patch.object(auto_repair, "execute_auto_repair") as dispatch:
            status, outcome = event_log_healing.dispatch_event_repair(group, {}, [])
        self.assertEqual(status, "cooldown")
        self.assertEqual(outcome["status"], "cooldown")
        dispatch.assert_not_called()

    def test_failed_recovery_is_reported_with_restart_event_ids(self):
        group = event_log_healing.group_event_records([
            record("Service Control Manager", 7031,
                   "The wuauserv service terminated unexpectedly.")
        ])[0]
        group["restart_context"] = {
            "status": "unexpected_restart", "restart_event_ids": [41, 6008],
            "cause": {"type": "service_failure"},
        }
        request = {
            **build_approval_request("start_windows_service", target_process="wuauserv"),
            "approved": True,
        }
        with patch.object(auto_repair, "execute_auto_repair", side_effect=RuntimeError("mock failure")), \
             patch.object(event_log_healing, "_LOGGER") as logger:
            status, outcome = event_log_healing.dispatch_event_repair(group, {}, [request])
        self.assertEqual(status, "approved")
        self.assertEqual(outcome["status"], "failed")
        payload = logger.info.call_args.kwargs["extra"]["event_healing"]
        self.assertEqual(payload["restart_context"]["restart_event_ids"], [41, 6008])
        self.assertEqual(payload["repair_outcome"]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
