"""Plain-language summaries for healing history records."""

import unittest

from dashboard.healing_history import build_healing_history_explanation


class HealingHistoryExplanationTests(unittest.TestCase):
    def summarize(self, status, **outcome_fields):
        record = {
            "timestamp": "2026-12-02 10:00:00",
            "detected_issues": ["High CPU Usage"],
            "agent_details": {
                "healing_decision": {"root_cause": "worker.exe is using high CPU"},
                "repair_result": {"status": status, "action": "reduce_process_priority",
                                  **outcome_fields},
            },
        }
        item = {"issue": "High CPU Usage", "action": "reduce_process_priority",
                "status": status, "before_metrics": {"cpu": 90, "ram": 60},
                "after_metrics": {"cpu": 40, "ram": 61}}
        return build_healing_history_explanation(item, record)

    def test_completed_is_success_only_when_execution_and_verification_are_recorded(self):
        result = self.summarize("completed", execution_attempted=True,
                                verification_outcome="verified")
        self.assertEqual(result["final_outcome"], "Completed and verified.")
        self.assertEqual(result["execution"], "Yes, the action was attempted.")
        unverified = self.summarize("completed", execution_attempted=True,
                                    verification_outcome="not_run")
        self.assertIn("Success is not confirmed", unverified["final_outcome"])

    def test_failed_and_start_failed_are_failures(self):
        for status in ("failed", "start_failed"):
            self.assertEqual(self.summarize(status)["final_outcome"], "The repair failed.")

    def test_blocked_does_not_claim_execution_or_success(self):
        result = self.summarize("blocked", execution_attempted=False)
        self.assertEqual(result["execution"], "No, the action did not run.")
        self.assertIn("blocked", result["final_outcome"])

    def test_partial_and_verification_failed_do_not_claim_success(self):
        self.assertIn("partially", self.summarize("partial")["final_outcome"])
        self.assertIn("not pass verification",
                      self.summarize("verification_failed", execution_attempted=True)["final_outcome"])

    def test_approval_without_execution_is_not_reported_as_a_repair(self):
        result = self.summarize("awaiting_approval", execution_attempted=False,
                                approval_result="approved")
        self.assertIn("has not run", result["final_outcome"])

    def test_missing_evidence_is_explained_without_inventing_details(self):
        result = build_healing_history_explanation({"status": "unknown"}, {})
        self.assertEqual(result["problem"], "No problem details were saved.")
        self.assertEqual(result["action"], "No action details were saved.")
        self.assertEqual(result["execution"], "Not recorded.")
        self.assertEqual(result["verification"], "No verification result recorded.")
        self.assertEqual(result["measurements"], [])

    def test_recorded_measurements_are_summarized_without_raw_json(self):
        result = self.summarize("partial")
        self.assertEqual(result["measurements"], ["Before: CPU: 90%, RAM: 60%",
                                                  "After: CPU: 40%, RAM: 61%"])

    def test_service_approval_and_before_after_state_are_summarized(self):
        result = build_healing_history_explanation(
            {"issue": "BITS was stopped", "action": "start_windows_service", "status": "completed"},
            {"agent_details": {"approval_result": "approved", "repair_result": {
                "status": "completed", "action": "start_windows_service",
                "execution_attempted": True,
                "verification_outcome": "verified",
                "before_state": {"status": "stopped", "start_type": "manual"},
                "after_state": {"status": "running", "start_type": "manual"},
            }}},
        )
        self.assertEqual(result["approval"], "approved")
        self.assertEqual(result["before_state"]["status"], "stopped")
        self.assertEqual(result["after_state"]["status"], "running")

    @staticmethod
    def service_record(status, *, service="BITS", attempted=True, verified=None):
        outcome = {
            "status": status,
            "action": "start_windows_service",
            "service_name": service,
            "approval_result": "approved",
            "execution_attempted": attempted,
            "verification_outcome": verified or "not_run",
            "reason": "Service reached RUNNING state." if verified else "Service recovery did not complete.",
            "verified_status": "running" if verified else None,
            "decision": {
                "issue": "Windows Service Issue",
                "root_cause": f"Monitored service {service} is stopped.",
                "selected_action": "start_windows_service",
                "target_process": service,
                "evidence": {"status": "Stopped", "start_type": "Manual"},
            },
        }
        item = {
            "issue": "Windows Service Issue", "action": "start_windows_service",
            "status": status, "reason": outcome["reason"],
        }
        record = {
            "timestamp": "2026-12-02 07:05:51",
            "agent_details": {"approval_result": "approved", "repair_result": outcome},
        }
        return item, record

    def test_bits_success_uses_service_specific_title_action_and_states(self):
        item, record = self.service_record("completed", verified="verified")
        result = build_healing_history_explanation(item, record)
        self.assertEqual(result["title"], "BITS Service Recovery")
        self.assertEqual(result["action"], "Start BITS service")
        self.assertEqual(result["target"], "BITS")
        self.assertEqual(result["timestamp"], "2026-12-02 07:05:51")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["approval"], "approved")
        self.assertEqual(result["execution"], "Yes, the action was attempted.")
        self.assertEqual(result["verification"], "Verified (running).")
        self.assertEqual(result["before_state"]["status"], "Stopped")
        self.assertEqual(result["after_state"]["status"], "running")

    def test_service_failure_and_blocked_attempt_keep_distinct_outcomes(self):
        failed_item, failed_record = self.service_record(
            "start_failed", service="wuauserv", attempted=True
        )
        failed = build_healing_history_explanation(failed_item, failed_record)
        self.assertEqual(failed["title"], "Windows Update Service Recovery")
        self.assertEqual(failed["action"], "Start Windows Update service")
        self.assertEqual(failed["final_outcome"], "The repair failed.")
        self.assertEqual(failed["verification"], "Not run.")

        blocked_item, blocked_record = self.service_record(
            "blocked", attempted=False
        )
        blocked = build_healing_history_explanation(blocked_item, blocked_record)
        self.assertEqual(blocked["title"], "BITS Service Recovery")
        self.assertEqual(blocked["final_outcome"], "The repair was blocked; no successful repair is recorded.")
        self.assertEqual(blocked["execution"], "No, the action did not run.")
        self.assertEqual(blocked["verification"], "Not run.")

    def test_missing_service_name_keeps_generic_fallback(self):
        result = build_healing_history_explanation(
            {"issue": "Windows Service Issue", "action": "start_windows_service", "status": "blocked"},
            {},
        )
        self.assertEqual(result["title"], "Windows Service Issue")
        self.assertEqual(result["action"], "Start windows service")
        self.assertIsNone(result["target"])


if __name__ == "__main__":
    unittest.main()
