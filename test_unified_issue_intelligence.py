"""Unit tests for normalized issue records and opt-in AI explanation validation."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from diagnosis.unified_issue_intelligence import (
    _finding_bucket,
    build_unified_issues,
    summarize_unified_issues,
)
from diagnosis.os_update_diagnosis import diagnose_windows_updates
from diagnosis.ai_diagnosis import diagnose_unified_issues


class UpdateDiagnosisTests(unittest.TestCase):
    def test_pending_failure_is_unresolved_but_old_event_alone_is_historical(self):
        pending = {"pending_updates": 1, "pending_updates_status": "available",
                   "pending_update_records": [{"update_id": "u1", "title": "Update"}],
                   "recent_activity": [{"update_id": "u1", "timestamp": "2026-11-30T10:00:00Z",
                                        "result_code": 4, "error_code": "0x80070005"}]}
        result = diagnose_windows_updates(pending)
        self.assertEqual(result["findings"][0]["classification"], "unresolved")
        self.assertEqual(result["findings"][0]["error_code"], "0x80070005")
        self.assertFalse(result["findings"][0]["stuck"])
        old = {"pending_updates": 0, "pending_updates_status": "available",
               "pending_update_records": [], "recent_activity": [
                   {"event_id": 20, "timestamp": "2020-01-01T00:00:00Z", "result_code": 4, "message": "failed"}]}
        self.assertEqual(diagnose_windows_updates(old)["findings"][0]["classification"], "historical")

    def test_duplicate_history_and_pending_ids_are_deduplicated(self):
        data = {"pending_updates": 2, "pending_updates_status": "available",
                "pending_update_records": [{"update_id": "u1", "title": "Update"},
                                           {"update_id": "u1", "title": "Update"}],
                "recent_activity": []}
        result = diagnose_windows_updates(data)
        self.assertEqual(len(result["findings"]), 1)

    def test_repeat_failures_are_not_called_currently_unresolved_when_no_pending_update(self):
        data = {"pending_updates": 0, "pending_updates_status": "available",
                "pending_update_records": [], "recent_activity": [
                    {"update_id": "u1", "timestamp": "2026-11-30T10:00:00Z", "result_code": 4},
                    {"update_id": "u1", "timestamp": "2026-11-29T10:00:00Z", "result_code": 4},
                ]}
        result = diagnose_windows_updates(data)
        self.assertEqual(result["findings"][0]["classification"], "historical")
        self.assertFalse(result["findings"][0]["stuck"])


class UnifiedIssueTests(unittest.TestCase):
    def test_tpm_and_bitlocker_statuses_are_read_safely_and_classified(self):
        def bucket(status_marker=..., nested=None):
            finding = {"category": "TPM & BitLocker", "manual_reason": "Manual review required."}
            if status_marker is not ...:
                finding["status"] = status_marker
            if nested is not None:
                finding["security_diagnosis"] = {"status": nested}
            return _finding_bucket(finding, "active", None)

        self.assertEqual(bucket("Ready"), "informational")
        self.assertEqual(bucket("Not ready"), "manual_recovery")
        self.assertEqual(bucket("Protected"), "informational")
        self.assertEqual(bucket("Protection off"), "manual_recovery")
        self.assertEqual(bucket(), "monitoring_limitation")
        self.assertEqual(bucket(None), "monitoring_limitation")
        self.assertEqual(bucket({"unexpected": "type"}), "monitoring_limitation")
        self.assertEqual(bucket(None, nested="Ready"), "informational")

    def test_findings_are_bucketed_and_totals_match_records(self):
        report = {
            "activation": {"status": "activated", "license_status": 1},
            "windows_update": {"pending_updates_status": "unavailable",
                               "pending_updates": None, "errors": ["search unavailable"]},
            "errors": ["windows_update: search unavailable"],
        }
        scan = [
            {"category": "Device", "target": "Bad driver", "issue": "Code 28",
             "status": "Problem", "manual_reason": "Manual driver recovery required."},
            {"category": "Windows service", "target": "BITS", "issue": "Stopped",
             "status": "Stopped", "next_step": "Start if needed."},
            {"category": "Event log", "target": "Provider", "issue": "Old event",
             "status": "2 historical occurrence(s)", "severity": "Error"},
            {"category": "Event log", "target": "Wi-Fi provider", "issue": "Connected",
             "status": "5 historical occurrence(s)", "severity": "Information"},
        ]
        proposal = {"target_process": "BITS", "selected_action": "start_windows_service",
                    "approval_request": {"approval_id": "approval"}}
        issues = build_unified_issues(report, scan_findings=scan, proposals=[proposal])
        totals = summarize_unified_issues(issues)
        self.assertEqual(totals["repairable_active"], 1)
        self.assertEqual(totals["manual_recovery"], 1)
        self.assertEqual(totals["active_issues"], 2)
        self.assertEqual(totals["historical"], 1)
        self.assertEqual(totals["informational"], 1)
        self.assertEqual(totals["monitoring_limitation"], 1)
        self.assertEqual(totals["total"], len(issues))
        info = next(item for item in issues if item["affected_component"] == "Wi-Fi provider")
        self.assertEqual(info["finding_bucket"], "informational")
        self.assertNotEqual(info["classification"], "active")

    def test_schema_deduplicates_and_keeps_historical_unknown_distinct(self):
        report = {"issues": [{"source": "resources", "message": "CPU high", "severity": "WARNING"}],
                  "activation": {"status": "unavailable", "errors": ["permission"]},
                  "errors": ["activation: denied"]}
        scan = [{"category": "Windows Update", "target": "KB1", "issue": "old fail",
                 "status": "failed", "classification": "historical", "update_id": "u1"}]
        issues = build_unified_issues(report, scan_findings=scan + scan)
        self.assertEqual(len(issues), 3)
        self.assertEqual({item["classification"] for item in issues}, {"active", "historical", "unknown"})
        required = {"issue_id", "category", "affected_component", "current_status", "severity",
                    "supporting_evidence", "diagnosis", "confidence", "classification", "repairability",
                    "recommended_action", "approval_requirements", "execution_status", "verification_result"}
        self.assertTrue(all(required.issubset(item) for item in issues))
        self.assertTrue(all(item["execution_status"] == "not_attempted" for item in issues))

    def test_proposal_requires_exact_approval_and_is_not_claimed_as_executed(self):
        finding = {"category": "Windows service", "target": "BITS", "issue": "Stopped",
                   "status": "Stopped", "next_step": "Start it"}
        proposal = {"target_process": "BITS", "selected_action": "start_windows_service",
                    "approval_request": {"approval_id": "abc"}}
        issue = build_unified_issues({}, scan_findings=[finding], proposals=[proposal])[0]
        self.assertEqual(issue["repairability"], "repairable")
        self.assertEqual(issue["approval_requirements"]["status"], "pending")
        self.assertEqual(issue["execution_status"], "not_attempted")
        self.assertFalse(issue["execution"]["action_attempted"])

    def test_failed_attempt_reports_approval_command_and_failed_verification_separately(self):
        finding = {"category": "Windows service", "target": "BITS", "issue": "Stopped", "status": "Stopped"}
        proposal = {"target_process": "BITS", "selected_action": "start_windows_service",
                    "proposal_id": "p1", "approval_request": {"approval_id": "a1"}}
        history = [{"repair_results": [{"proposal_id": "p1", "action": "start_windows_service",
                                         "issue": "Windows Service Issue", "status": "failed",
                                         "approval_result": "approved", "execution_attempted": True,
                                         "command_succeeded": True}],
                    "agent_details": {"repair_result": {"status": "verification_failed",
                        "verification_status": "failed", "action_succeeded": True,
                        "verification_performed": True, "decision": {"target_process": "BITS"}}}}]
        issue = build_unified_issues({}, scan_findings=[finding], proposals=[proposal], history=history)[0]
        self.assertEqual(issue["execution_status"], "failed")
        self.assertTrue(issue["execution"]["approval_received"])
        self.assertTrue(issue["execution"]["action_attempted"])
        self.assertTrue(issue["execution"]["command_succeeded"])
        self.assertEqual(issue["verification_result"], "failed")
        self.assertIsNone(issue["execution"]["problem_resolved"])


class UnifiedAIDiagnosisTests(unittest.TestCase):
    @staticmethod
    def make_client(content):
        client = Mock()
        client.chat.completions.create.return_value = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=content))])
        return client

    def test_valid_response_is_bound_to_existing_issue_and_contains_no_action_dispatch(self):
        issues = [{"issue_id": "i1", "category": "Windows Update", "affected_component": "KB1",
                   "current_status": "failed", "severity": "Warning", "diagnosis": "Recent failure",
                   "classification": "historical", "supporting_evidence": {"message": "safe"},
                   "repairability": "manual_recovery", "recommended_action": "Settings"}]
        content = json.dumps({"items": [{"issue_id": "i1", "explanation": "A past update failed.",
                                         "possible_causes": ["Unknown"], "confidence": "high", "priority": "normal"}]})
        client = self.make_client(content)
        with patch("dashboard.approval_dispatch.dispatch_approved_repair") as dispatch:
            result = diagnose_unified_issues(issues, llm_client=client)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["items"][0]["issue_id"], "i1")
        dispatch.assert_not_called()

    def test_invalid_issue_ids_and_response_shapes_are_rejected(self):
        issues = [{"issue_id": "i1"}]
        client = self.make_client(json.dumps({"items": [{"issue_id": "other", "explanation": "bad",
            "possible_causes": [], "confidence": "high", "priority": "normal"}]}))
        result = diagnose_unified_issues(issues, llm_client=client)
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["items"])

    def test_sensitive_key_shapes_are_redacted_before_llm_request(self):
        key = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"
        issues = [{"issue_id": "i1", "category": "test", "diagnosis": key}]
        client = self.make_client(json.dumps({"items": [{"issue_id": "i1", "explanation": "Safe.",
            "possible_causes": [], "confidence": "low", "priority": "low"}]}))
        diagnose_unified_issues(issues, llm_client=client)
        prompt = client.chat.completions.create.call_args.kwargs["messages"][1]["content"]
        self.assertNotIn(key, prompt)

    def test_command_like_ai_output_is_rejected(self):
        issues = [{"issue_id": "i1"}]
        client = self.make_client(json.dumps({"items": [{"issue_id": "i1",
            "explanation": "Run PowerShell Start-Service BITS.", "possible_causes": [],
            "confidence": "high", "priority": "high"}]}))
        result = diagnose_unified_issues(issues, llm_client=client)
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["items"])


if __name__ == "__main__":
    unittest.main()
