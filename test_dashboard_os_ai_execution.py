"""Mocked execution and verification tests for Stage 5 OS AI approvals."""

import ast
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from agent import agent_controller
from dashboard.os_repairs import (
    execute_staged_os_ai_repair,
    prepare_os_ai_approval,
    stage_os_ai_approval,
)
from healing.repair_approval import build_approval_request


def _fixture():
    finding = {"category": "Windows service", "target": "BITS", "status": "Stopped",
               "issue": "BITS stopped unexpectedly."}
    proposal = {"proposal_id": "proposal-bits", "selected_action": "start_windows_service",
                "target_process": "BITS",
                "approval_request": build_approval_request("start_windows_service", target_process="BITS")}
    decision = {
        "issue_id": agent_controller._os_finding_id(finding),
        "diagnosis": "Service failure", "supporting_evidence": [
            {"tool": "investigate_windows_services", "path": "/services/0/service/name"}],
        "possible_causes": ["Unexpected stop"], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "target": {"service_name": "BITS"},
        "parameters": {}, "reason": "The service policy requires it to run.",
        "confidence": "high", "manual_review": {"required": False, "recommendation": ""},
        "target_process": "BITS", "target_device": None, "target_pid": None,
        "issue": "Windows service", "candidate_id": "proposal-bits",
    }
    scan = {"issues": [finding], "proposals": [proposal], "report": {
        "services": {"services": [{"name": "BITS", "status": "Stopped", "start_type": "Automatic"}]}}}
    investigation = [{"tool": "investigate_windows_services", "result": {
        "status": "completed", "tool": "investigate_windows_services", "result": {
            "services": [{"service": {"name": "BITS", "status": "Stopped",
                                         "start_type": "Automatic", "healthy": False,
                                         "state_expectation": "should_run"}}]}}}]
    with patch.object(agent_controller, "validate_os_decision", return_value=dict(decision)):
        prepared = prepare_os_ai_approval(
            scan, decision, investigation, decision["issue_id"], proposal["proposal_id"]
        )
    pending = {}
    stage_os_ai_approval(pending, prepared, token="approval-token")
    binding_id = prepared["binding"]["binding_id"]
    return finding, proposal, decision, scan, investigation, pending, binding_id


@patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
class DashboardOSAIExecutionTests(unittest.TestCase):
    def test_expired_approval_is_rejected_without_scanning_or_dispatch(self):
        finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
        pending[binding_id]["expires_at"] = 1
        scanner, dispatcher = MagicMock(), MagicMock()
        with patch("dashboard.os_repairs.time.time", return_value=2):
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token", scan_collector=scanner, dispatcher=dispatcher
            )
        self.assertEqual(result["status"], "blocked_before_execution")
        scanner.assert_not_called()
        dispatcher.assert_not_called()

    def test_execution_is_explicit_button_gated(self):
        source = (Path(__file__).parent / "dashboard" / "app.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        render = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "render_os_finding")
        # Drawn through action_button(container, label, ...) so read-only mode can
        # disable it; the label is its second argument.
        button = next(node for node in ast.walk(render) if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Name) and node.func.id == "action_button"
                      and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
                      and node.args[1].value == "Execute Approved Repair")
        parent_if = next(node for node in ast.walk(render) if isinstance(node, ast.If)
                         and button in list(ast.walk(node.test)))
        self.assertTrue(any(isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id == "execute_staged_os_ai_repair"
                            for statement in parent_if.body for node in ast.walk(statement)))

    def test_valid_token_dispatches_exact_fresh_validated_proposal_and_verifies(self):
        finding, proposal, decision, before, investigation, pending, binding_id = _fixture()
        after = {**before, "report": {"services": {"services": [
            {"name": "BITS", "status": "Running", "start_type": "Automatic"}]}}}
        validator = MagicMock(return_value=dict(decision))
        dispatcher = MagicMock(return_value={"status": "completed", "execution_attempted": True,
                                            "verification_outcome": "verified", "verified_status": "running"})
        with patch("dashboard.os_repairs.collect_os_finding_investigations", return_value=investigation):
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token",
                scan_collector=MagicMock(side_effect=[before, after]),
                evidence_collector=MagicMock(return_value=investigation),
                validator=validator, dispatcher=dispatcher,
            )
        self.assertEqual(result["status"], "completed_and_verified")
        self.assertTrue(result["execution_attempted"])
        self.assertEqual(result["verification_result"], "verified")
        self.assertEqual(result["before_state"]["service"]["status"], "Stopped")
        self.assertEqual(result["after_state"]["service"]["status"], "Running")
        validator.assert_called_once()
        dispatched = dispatcher.call_args.args[0]
        self.assertEqual(dispatched["selected_action"], "start_windows_service")
        self.assertEqual(dispatched["target_process"], "BITS")
        self.assertTrue(dispatcher.call_args.args[2]["approved"])
        self.assertTrue(pending[binding_id]["consumed"])

    def test_missing_or_tampered_approval_is_blocked_before_dispatch(self):
        for tamper in ("missing", "target"):
            finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
            if tamper == "missing":
                pending[binding_id]["approval_request"]["approved"] = False
            else:
                pending[binding_id]["approval_request"]["target_process"] = "Spooler"
            dispatcher = MagicMock()
            result = execute_staged_os_ai_repair(pending, binding_id, "approval-token",
                                                  dispatcher=dispatcher)
            self.assertEqual(result["status"], "blocked_before_execution")
            self.assertFalse(result["execution_attempted"])
            dispatcher.assert_not_called()

    def test_duplicate_execution_replay_and_stale_finding_are_rejected(self):
        finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
        resolved_scan = {**scan, "issues": [], "proposals": [], "report": {
            "services": {"services": [{"name": "BITS", "status": "Stopped"}]}}}
        dispatcher = MagicMock()
        result = execute_staged_os_ai_repair(
            pending, binding_id, "approval-token", scan_collector=lambda: resolved_scan,
            evidence_collector=lambda *_: investigation, dispatcher=dispatcher,
        )
        self.assertEqual(result["status"], "blocked_before_execution")
        dispatcher.assert_not_called()
        replay = execute_staged_os_ai_repair(pending, binding_id, "approval-token", dispatcher=dispatcher)
        self.assertEqual(replay["status"], "blocked_before_execution")

    def test_legacy_os_and_ai_routes_share_the_same_proposal_execution_token(self):
        finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
        dispatcher = MagicMock()
        executed_ids = {proposal["proposal_id"]}  # Legacy OS approval path already consumed it.
        result = execute_staged_os_ai_repair(
            pending, binding_id, "approval-token", scan_collector=lambda: scan,
            evidence_collector=lambda *_: investigation,
            validator=lambda *_: dict(decision), dispatcher=dispatcher,
            executed_ids=executed_ids,
        )
        self.assertEqual(result["status"], "blocked_before_execution")
        self.assertIn("already has an execution token", result["reason"])
        dispatcher.assert_not_called()

    def test_already_resolved_service_consumes_approval_without_dispatch(self):
        finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
        resolved_scan = {"issues": [], "proposals": [], "report": {
            "services": {"services": [{"name": "BITS", "status": "Running", "start_type": "Automatic"}]}}}
        dispatcher = MagicMock()
        result = execute_staged_os_ai_repair(
            pending, binding_id, "approval-token", scan_collector=lambda: resolved_scan,
            evidence_collector=lambda *_: investigation, dispatcher=dispatcher,
        )
        self.assertEqual(result["status"], "already_resolved_no_action")
        self.assertFalse(result["execution_attempted"])
        dispatcher.assert_not_called()

    def test_changed_proposal_and_python_validation_rejection_block_execution(self):
        for mode in ("proposal", "validation"):
            finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
            changed = {**proposal, "selected_action": "rescan_windows_device"} if mode == "proposal" else proposal
            fresh = {**scan, "proposals": [changed]}
            invalid = {**decision, "selected_action": "manual_review", "repair_required": False,
                       "manual_review": {"required": True, "recommendation": "Review manually."}}
            dispatcher = MagicMock()
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token", scan_collector=lambda: fresh,
                evidence_collector=lambda *_: investigation,
                validator=lambda *_: invalid, dispatcher=dispatcher,
            )
            self.assertEqual(result["status"], "blocked_before_execution")
            dispatcher.assert_not_called()

    def test_fresh_proposal_target_change_is_rejected_by_real_validator(self):
        finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
        changed = {**proposal, "target_process": "Spooler"}
        fresh = {**scan, "proposals": [changed]}
        dispatcher = MagicMock()
        with patch("healing.os_service_healing._is_administrator", return_value=True), \
             patch("healing.os_recovery_cooldown.active", return_value=False):
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token", scan_collector=lambda: fresh,
                evidence_collector=lambda *_: investigation,
                validator=agent_controller.validate_os_decision,
                dispatcher=dispatcher,
            )
        self.assertEqual(result["status"], "blocked_before_execution")
        dispatcher.assert_not_called()

    def test_execution_result_is_not_success_without_verification_evidence(self):
        finding, proposal, decision, before, investigation, pending, binding_id = _fixture()
        after = {**before, "report": {"services": {"services": [
            {"name": "BITS", "status": "Stopped", "start_type": "Automatic"}]}}}
        with patch("dashboard.os_repairs.collect_os_finding_investigations", return_value=investigation):
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token",
                scan_collector=MagicMock(side_effect=[before, after]),
                evidence_collector=MagicMock(return_value=investigation),
                validator=lambda *_: dict(decision),
                dispatcher=lambda *_: {"status": "completed", "execution_attempted": True},
            )
        self.assertEqual(result["status"], "attempted_failed")
        self.assertEqual(result["verification_result"], "failed")

    def test_repair_dispatch_exception_is_recorded_as_attempted_failure(self):
        finding, proposal, decision, before, investigation, pending, binding_id = _fixture()
        after = {**before, "report": {"services": {"services": [
            {"name": "BITS", "status": "Stopped", "start_type": "Automatic"}]}}}
        with patch("dashboard.os_repairs.collect_os_finding_investigations", return_value=investigation):
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token",
                scan_collector=MagicMock(side_effect=[before, after]),
                evidence_collector=MagicMock(return_value=investigation),
                validator=lambda *_: dict(decision),
                dispatcher=MagicMock(side_effect=RuntimeError("mock repair failure")),
            )
        self.assertEqual(result["status"], "attempted_failed")
        self.assertTrue(result["execution_attempted"])
        self.assertEqual(result["execution_result"]["status"], "failed")

    def test_cooldown_permission_and_feature_flag_validation_rejection_blocks_dispatch(self):
        # The executor delegates these current policy checks to the existing strict validator.
        finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
        for reason in ("Administrator permission is unavailable.", "Cooldown is active.",
                       "Required feature flag is disabled."):
            rejected = {**decision, "selected_action": "manual_review", "repair_required": False,
                        "manual_review": {"required": True, "recommendation": reason}}
            dispatcher = MagicMock()
            result = execute_staged_os_ai_repair(
                pending, binding_id, "approval-token", scan_collector=lambda: scan,
                evidence_collector=lambda *_: investigation,
                validator=lambda *_args, value=rejected: value, dispatcher=dispatcher,
            )
            self.assertEqual(result["status"], "blocked_before_execution")
            dispatcher.assert_not_called()

    def test_real_python_validator_blocks_missing_admin_and_service_cooldown(self):
        for administrator, cooldown in ((False, False), (True, True)):
            finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
            with self.subTest(administrator=administrator, cooldown=cooldown), \
                 patch("healing.os_service_healing._is_administrator", return_value=administrator), \
                 patch("healing.os_recovery_cooldown.active", return_value=cooldown):
                dispatcher = MagicMock()
                result = execute_staged_os_ai_repair(
                    pending, binding_id, "approval-token", scan_collector=lambda: scan,
                    evidence_collector=lambda *_: investigation,
                    validator=agent_controller.validate_os_decision,
                    dispatcher=dispatcher,
                )
                self.assertEqual(result["status"], "blocked_before_execution")
                dispatcher.assert_not_called()

    def test_real_python_validator_blocks_disabled_network_feature_flag(self):
        finding = {"category": "Network", "target": "Network", "status": "DNS failure",
                   "issue": "DNS resolution failed."}
        proposal = {"proposal_id": "proposal-dns", "selected_action": "flush_dns",
                    "approval_request": build_approval_request("flush_dns")}
        network = {"problems": ["dns_resolution"]}
        decision = {
            "issue_id": agent_controller._os_finding_id(finding), "diagnosis": "DNS failure",
            "supporting_evidence": [{"tool": "analyze_network", "path": "/problems/0"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "flush_dns", "target": {}, "parameters": {},
            "reason": "Current network evidence supports the existing DNS action.",
            "confidence": "high", "manual_review": {"required": False, "recommendation": ""},
            "target_pid": None, "target_process": None, "target_device": None,
            "issue": "Network", "candidate_id": "proposal-dns",
        }
        investigation = [{"tool": "analyze_network", "result": {
            "status": "completed", "tool": "analyze_network", "result": network}}]
        scan = {"issues": [finding], "proposals": [proposal], "report": {"network": network}}
        with patch.object(agent_controller, "validate_os_decision", return_value=dict(decision)):
            prepared = prepare_os_ai_approval(
                scan, decision, investigation, decision["issue_id"], proposal["proposal_id"]
            )
        pending = {}
        stage_os_ai_approval(pending, prepared, token="dns-token")
        binding_id = prepared["binding"]["binding_id"]
        dispatcher = MagicMock()
        with patch("config.AUTO_HEAL_NETWORK_ENABLED", False):
            result = execute_staged_os_ai_repair(
                pending, binding_id, "dns-token", scan_collector=lambda: scan,
                evidence_collector=lambda *_: investigation,
                validator=agent_controller.validate_os_decision,
                dispatcher=dispatcher,
            )
        self.assertEqual(result["status"], "blocked_before_execution")
        dispatcher.assert_not_called()


if __name__ == "__main__":
    unittest.main()
