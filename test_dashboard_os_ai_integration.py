"""Dashboard wiring, cache lifetime and recommendation-only OS AI tests."""

import ast
from pathlib import Path
import unittest
from unittest.mock import MagicMock, call, patch

from agent import agent_controller
from dashboard.os_repairs import (
    prepare_os_ai_approval,
    stage_os_ai_approval,
    consume_os_ai_approval,
    get_or_run_os_ai_investigation,
    investigate_os_finding,
    os_ai_cache_key,
    os_ai_presentation,
    os_finding_identity,
    os_scan_generation,
    prune_os_ai_cache,
)


def _finding(category="Windows service", target="BITS", **overrides):
    return {"category": category, "target": target, "status": "Stopped",
            "issue": f"{target} is stopped.", **overrides}


def _decision(finding, action="manual_review"):
    return {
        "issue_id": agent_controller._os_finding_id(finding),
        "diagnosis": "Diagnosis tied to this finding.", "supporting_evidence": [],
        "possible_causes": ["A supported possible cause."], "unknowns": ["Cause is unconfirmed."],
        "repair_required": False, "selected_action": action, "target": {}, "parameters": {},
        "reason": "Review the current evidence.", "confidence": "medium",
        "manual_review": {"required": True, "recommendation": "Review the service policy."},
    }


class DashboardOSAIIntegrationTests(unittest.TestCase):
    def test_ai_approval_is_an_explicit_button_with_fresh_scan_validation(self):
        source_path = Path(__file__).parent / "dashboard" / "app.py"
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        render = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "render_os_finding")
        # The button is drawn through action_button(container, label, ...) so read-only
        # mode can disable it; the label is its second argument.
        approval_button = next(node for node in ast.walk(render)
                               if isinstance(node, ast.Call)
                               and isinstance(node.func, ast.Name)
                               and node.func.id == "action_button"
                               and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
                               and node.args[1].value == "Approve Repair")
        self.assertIsNotNone(approval_button)
        render_source = ast.get_source_segment(
            source_path.read_text(encoding="utf-8"), render
        )
        self.assertIn("collect_os_repair_scan()", render_source)
        self.assertIn("prepare_os_ai_approval(", render_source)
        self.assertIn("stage_os_ai_approval(", render_source)

    def _approval_fixture(self):
        from healing.repair_approval import build_approval_request
        finding = _finding("Windows service", "BITS", status="Stopped",
                           issue="BITS is stopped.")
        proposal = {
            "proposal_id": "proposal-bits", "selected_action": "start_windows_service",
            "target_process": "BITS", "approval_request": build_approval_request(
                "start_windows_service", target_process="BITS"),
        }
        decision = {
            "issue_id": agent_controller._os_finding_id(finding),
            "diagnosis": "A required service stopped unexpectedly.",
            "supporting_evidence": [{"tool": "investigate_windows_services", "path": "/services/0/service/status"}],
            "possible_causes": ["Service failure"], "unknowns": [],
            "repair_required": True, "selected_action": "start_windows_service",
            "target": {"service_name": "BITS"}, "parameters": {},
            "reason": "Current evidence supports the existing service action.",
            "confidence": "high", "manual_review": {"required": False, "recommendation": ""},
            "target_process": "BITS", "target_device": None, "target_pid": None,
            "candidate_id": "proposal-bits",
        }
        scan = {"issues": [finding], "proposals": [proposal], "report": {"services": {}}}
        investigation = [{"tool": "investigate_windows_services", "result": {"status": "completed"}}]
        return finding, proposal, decision, scan, investigation

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_valid_ai_recommendation_is_revalidated_and_staged_once(self):
        finding, proposal, decision, scan, investigation = self._approval_fixture()
        validated = dict(decision)
        with patch.object(agent_controller, "validate_os_decision", return_value=validated) as validate:
            prepared = prepare_os_ai_approval(
                scan, decision, investigation, decision["issue_id"], proposal["proposal_id"]
            )
        validate.assert_called_once()
        self.assertEqual(validate.call_args.args[1]["os_findings"], [finding])
        self.assertEqual(prepared["status"], "ready")
        self.assertEqual(prepared["approval_request"]["action"], "start_windows_service")
        self.assertEqual(prepared["approval_request"]["target_process"], "BITS")
        self.assertFalse(prepared["approval_request"]["approved"])

        pending = {}
        with patch("dashboard.approval_dispatch.dispatch_approved_repair") as dispatch, \
             patch.object(agent_controller, "execute_auto_repair") as execute:
            staged = stage_os_ai_approval(pending, prepared, token="one-use")
            replay = stage_os_ai_approval(pending, prepared, token="replayed")
        self.assertEqual(staged["status"], "staged")
        self.assertEqual(staged["entry"]["status"], "approved_pending_execution")
        self.assertTrue(staged["entry"]["approval_request"]["approved"])
        self.assertFalse(staged["entry"]["consumed"])
        self.assertEqual(staged["entry"]["one_use_token"], "one-use")
        self.assertEqual(replay["status"], "rejected")
        self.assertEqual(len(pending), 1)
        binding_id = staged["entry"]["binding"]["binding_id"]
        self.assertIsNone(consume_os_ai_approval(pending, binding_id, "wrong-token"))
        claimed = consume_os_ai_approval(pending, binding_id, "one-use")
        self.assertEqual(claimed["status"], "consumed")
        self.assertTrue(claimed["consumed"])
        self.assertIsNone(consume_os_ai_approval(pending, binding_id, "one-use"))
        self.assertEqual(stage_os_ai_approval(pending, prepared)["status"], "rejected")
        dispatch.assert_not_called()
        execute.assert_not_called()

    def test_stale_findings_and_proposals_cannot_be_staged(self):
        _finding, proposal, decision, scan, investigation = self._approval_fixture()
        stale_scan = {**scan, "issues": []}
        result = prepare_os_ai_approval(
            stale_scan, decision, investigation, decision["issue_id"], proposal["proposal_id"]
        )
        self.assertEqual(result["status"], "rejected")
        no_proposal_scan = {**scan, "proposals": []}
        result = prepare_os_ai_approval(
            no_proposal_scan, decision, investigation, decision["issue_id"], proposal["proposal_id"]
        )
        self.assertEqual(result["status"], "rejected")

    def test_manual_unsupported_or_target_changed_decisions_cannot_be_staged(self):
        finding, proposal, decision, scan, investigation = self._approval_fixture()
        for altered, validated in (
            ({**decision, "selected_action": "manual_review", "repair_required": False}, decision),
            (decision, {**decision, "selected_action": "shell_command"}),
            (decision, {**decision, "target": {"service_name": "Spooler"}}),
        ):
            with self.subTest(action=altered.get("selected_action"), target=altered.get("target")), \
                 patch.object(agent_controller, "validate_os_decision", return_value=validated):
                result = prepare_os_ai_approval(
                    scan, altered, investigation, decision["issue_id"], proposal["proposal_id"]
                )
                self.assertEqual(result["status"], "rejected")

    def test_target_or_action_tampering_against_python_proposal_is_rejected(self):
        finding, proposal, decision, scan, investigation = self._approval_fixture()
        mismatched = {**proposal, "selected_action": "rescan_windows_device"}
        scan = {**scan, "proposals": [mismatched]}
        with patch.object(agent_controller, "validate_os_decision", return_value=decision):
            result = prepare_os_ai_approval(
                scan, decision, investigation, decision["issue_id"], proposal["proposal_id"]
            )
        self.assertEqual(result["status"], "rejected")

    def test_dashboard_parses_and_ai_action_is_explicitly_guarded(self):
        source_path = Path(__file__).parent / "dashboard" / "app.py"
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        render = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "render_os_finding")
        button_if = next(node for node in ast.walk(render) if isinstance(node, ast.If)
                         and any(isinstance(call, ast.Call)
                                 and isinstance(call.func, ast.Attribute)
                                 and call.func.attr == "button"
                                 and call.args and isinstance(call.args[0], ast.Constant)
                                 and call.args[0].value == "Ask AI to Investigate"
                                 for call in ast.walk(node.test)))
        self.assertTrue(any(isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id == "get_or_run_os_ai_investigation"
                            for statement in button_if.body for node in ast.walk(statement)))

    def test_cache_helper_does_not_investigate_until_explicit_request_and_reuses_result(self):
        scan = {"report": {"collected_at": "scan-1"}, "issues": [], "proposals": []}
        finding = _finding()
        cache, investigator = {}, MagicMock(return_value={"decision": _decision(finding),
                                                            "investigations": [], "status": "completed"})
        self.assertIsNone(get_or_run_os_ai_investigation(
            cache, scan, finding, requested=False, investigator=investigator
        ))
        investigator.assert_not_called()
        first = get_or_run_os_ai_investigation(
            cache, scan, finding, requested=True, investigator=investigator
        )
        second = get_or_run_os_ai_investigation(
            cache, scan, finding, requested=True, investigator=investigator
        )
        investigator.assert_called_once_with(scan, finding, None)
        self.assertIs(first, second)

    def test_finding_tool_mapping_reuses_report_and_keeps_one_finding_per_decision(self):
        expected = {
            "Windows service": ("investigate_windows_services",),
            "Windows Update": ("investigate_windows_updates",),
            "Disk & Restore Health": ("investigate_disk_restore_health",),
            "Device": ("investigate_hardware_devices",),
            # Shared mapping: event-log findings also collect current service
            # state, which the validator already required for service starts.
            "Event log": ("investigate_os_event_logs", "investigate_windows_services"),
        }
        for category, tool_names in expected.items():
            tool_name = tool_names[0]
            with self.subTest(category=category):
                issue = _finding(category, "target-" + category)
                scan = {"report": {"marker": category}, "issues": [issue], "proposals": []}
                tool_result = {"status": "completed", "tool": tool_name, "result": {}}
                output = _decision(issue)
                with patch.object(agent_controller, "execute_investigation",
                                  return_value=tool_result) as execute, \
                     patch.object(agent_controller, "decide_os_healing_actions",
                                  return_value=[output]) as decide, \
                     patch.object(agent_controller, "validate_os_decision",
                                  return_value=output) as validate:
                    result = investigate_os_finding(scan, issue)
                self.assertEqual(execute.call_args_list, [
                    call(name, arguments={}, health_report=scan["report"])
                    for name in tool_names])
                submitted = decide.call_args.args[0]["os_findings"]
                self.assertEqual(len(submitted), 1)
                self.assertEqual(submitted[0]["target"], issue["target"])
                self.assertEqual(decide.call_args.args[1][0]["tool"], tool_name)
                validate.assert_called_once()
                self.assertEqual(result["decision"]["issue_id"], output["issue_id"])

    def test_wuauserv_gets_update_evidence_while_bits_keeps_service_only(self):
        scan = {"report": {"services": {}, "windows_update": {"pending_updates": 2}},
                "issues": [], "proposals": []}
        for target, expected_tools in (
            ("wuauserv", ["investigate_windows_services", "investigate_windows_updates"]),
            ("BITS", ["investigate_windows_services"]),
        ):
            with self.subTest(target=target):
                issue = _finding("Windows service", target)
                with patch.object(agent_controller, "execute_investigation",
                                  side_effect=lambda tool, **kwargs: {
                                      "status": "completed", "tool": tool,
                                      "result": {"marker": tool},
                                  }) as execute, \
                     patch.object(agent_controller, "decide_os_healing_actions",
                                  return_value=[_decision(issue)]) as decide, \
                     patch.object(agent_controller, "validate_os_decision",
                                  return_value=_decision(issue)), \
                     patch.object(agent_controller, "execute_auto_repair") as repair:
                    result = investigate_os_finding(scan, issue)
                self.assertEqual([item["tool"] for item in result["investigations"]], expected_tools)
                self.assertEqual([call.args[0] for call in execute.call_args_list], expected_tools)
                self.assertEqual([item["tool"] for item in decide.call_args.args[1]], expected_tools)
                self.assertNotIn("system_health_report", decide.call_args.args[0])
                repair.assert_not_called()

    def test_cleanup_preview_is_reused_from_existing_proposal(self):
        issue = _finding("Disk cleanup", "Eligible temporary files")
        proposal = {"selected_action": "temp_cleanup", "evidence": {"file_count": 3}}
        with patch.object(agent_controller, "execute_investigation") as execute, \
             patch.object(agent_controller, "decide_os_healing_actions",
                          return_value=[_decision(issue)]) as decide, \
             patch.object(agent_controller, "validate_os_decision",
                          return_value=_decision(issue)):
            result = investigate_os_finding({"report": {}}, issue, proposal)
        execute.assert_not_called()
        self.assertEqual(result["investigations"][0]["result"]["result"], {"file_count": 3})
        self.assertEqual(decide.call_args.args[0]["os_proposals"], [proposal])

    def test_presentation_contains_validated_diagnosis_evidence_action_and_manual_guidance(self):
        result = {
            "status": "completed",
            "decision_source": "ai",  # a validated AI reply (labelled by investigate_os_finding)
            "decision": {
                **_decision(_finding(), "start_windows_service"),
                "repair_required": True, "target_process": "BITS",
                "reason": "The current policy expects BITS to run.",
                "manual_review": {"required": False, "recommendation": ""},
                "supporting_evidence": [{"tool": "investigate_windows_services",
                                         "path": "/services/0/service/status"}],
            },
            "investigations": [{"tool": "investigate_windows_services",
                                "result": {"status": "completed", "tool": "investigate_windows_services",
                                           "result": {"services": [{"service": {"status": "Stopped"}}]}}}],
        }
        view = os_ai_presentation(result)
        self.assertEqual(view["diagnosis"], "Diagnosis tied to this finding.")
        self.assertEqual(view["supporting_evidence"][0]["value"], "Stopped")
        self.assertEqual(view["recommended_action"], "Start BITS Service")
        self.assertEqual(view["confidence"], "medium")

    def test_invalid_recommendation_is_rendered_as_manual_review(self):
        issue = _finding()
        scan = {"report": {}, "issues": [issue], "proposals": []}
        malformed = {"issue_id": "wrong-id", "selected_action": "start_windows_service"}
        with patch.object(agent_controller, "execute_investigation",
                          return_value={"status": "failed", "tool": "investigate_windows_services"}), \
             patch.object(agent_controller, "decide_os_healing_actions", return_value=[malformed]):
            result = investigate_os_finding(scan, issue)
        self.assertEqual(result["decision"]["selected_action"], "manual_review")
        self.assertFalse(result["decision"]["repair_required"])
        self.assertTrue(os_ai_presentation(result)["manual_review"]["required"])

    def test_cache_invalidation_removes_changed_scan_and_removed_findings(self):
        finding = _finding()
        changed = {**finding, "issue": "The service is now running."}
        scan1 = {"report": {"collected_at": "1"}, "issues": [finding], "proposals": []}
        scan2 = {"report": {"collected_at": "2"}, "issues": [changed], "proposals": []}
        key = os_ai_cache_key(scan1, finding)
        cache = {key: {"scan_generation": os_scan_generation(scan1),
                       "finding_id": os_finding_identity(finding), "decision": _decision(finding)}}
        prune_os_ai_cache(cache, scan2, [changed])
        self.assertEqual(cache, {})

        cache[key] = {"scan_generation": os_scan_generation(scan2),
                      "finding_id": os_finding_identity(finding)}
        prune_os_ai_cache(cache, scan2, [])
        self.assertEqual(cache, {})

    def test_multiple_findings_have_separate_ids_evidence_and_cached_results(self):
        scan = {"report": {"collected_at": "one-scan"}, "issues": [], "proposals": []}
        first, second = _finding(target="BITS"), _finding(target="Audiosrv")
        cache = {}

        def responder(_scan, finding, _proposal):
            decision = _decision(finding)
            return {"decision": decision, "investigations": [
                {"tool": "fixture", "result": finding["target"]}], "status": "completed"}

        a = get_or_run_os_ai_investigation(cache, scan, first, requested=True, investigator=responder)
        b = get_or_run_os_ai_investigation(cache, scan, second, requested=True, investigator=responder)
        self.assertNotEqual(a["decision"]["issue_id"], b["decision"]["issue_id"])
        self.assertEqual(a["investigations"][0]["result"], "BITS")
        self.assertEqual(b["investigations"][0]["result"], "Audiosrv")
        self.assertEqual(len(cache), 2)

    def test_api_or_investigation_failure_falls_back_without_dispatch(self):
        issue = _finding()
        scan = {"report": {}, "issues": [issue], "proposals": []}
        cache = {}
        with patch.object(agent_controller, "execute_investigation", side_effect=RuntimeError("offline")), \
             patch.object(agent_controller, "execute_auto_repair") as execute:
            result = get_or_run_os_ai_investigation(
                cache, scan, issue, requested=True, investigator=investigate_os_finding,
            )
        self.assertEqual(result["decision"]["selected_action"], "manual_review")
        execute.assert_not_called()

    def test_llm_api_failure_falls_back_to_manual_review(self):
        issue = _finding()
        scan = {"report": {}, "issues": [issue], "proposals": []}
        with patch.object(agent_controller, "execute_investigation",
                          return_value={"status": "completed", "tool": "investigate_windows_services",
                                        "result": {}}), \
             patch.object(agent_controller, "decide_os_healing_actions",
                          side_effect=RuntimeError("mock API failure")), \
             patch.object(agent_controller, "execute_auto_repair") as execute:
            result = investigate_os_finding(scan, issue)
        self.assertEqual(result["decision"]["selected_action"], "manual_review")
        self.assertIn("failed safely", result["decision"]["reason"])
        execute.assert_not_called()

    def test_missing_ai_client_returns_manual_review_without_request(self):
        issue = _finding()
        scan = {"report": {}, "issues": [issue], "proposals": []}
        with patch.object(agent_controller, "client", None), \
             patch.object(agent_controller, "execute_investigation",
                          return_value={"status": "completed", "tool": "investigate_windows_services",
                                        "result": {}}), \
             patch.object(agent_controller, "execute_auto_repair") as execute:
            result = investigate_os_finding(scan, issue)
        self.assertEqual(result["decision"]["selected_action"], "manual_review")
        self.assertIn("unavailable", result["decision"]["reason"])
        execute.assert_not_called()

    def test_decision_pipeline_has_no_approval_or_execution_dispatch(self):
        issue = _finding()
        scan = {"report": {}, "issues": [issue], "proposals": []}
        with patch.object(agent_controller, "execute_investigation",
                          return_value={"status": "completed", "tool": "investigate_windows_services",
                                        "result": {}}), \
             patch.object(agent_controller, "decide_os_healing_actions",
                          return_value=[_decision(issue)]), \
             patch.object(agent_controller, "validate_os_decision",
                          return_value=_decision(issue)), \
             patch.object(agent_controller, "execute_auto_repair") as execute, \
             patch("dashboard.approval_dispatch.dispatch_approved_repair") as dispatch:
            investigate_os_finding(scan, issue)
        execute.assert_not_called()
        dispatch.assert_not_called()


class DashboardOSCandidateChoiceTests(unittest.TestCase):
    """The dashboard hands the AI every candidate and binds approval to its choice."""

    def _fixture(self):
        return DashboardOSAIIntegrationTests(
            "test_valid_ai_recommendation_is_revalidated_and_staged_once")._approval_fixture()

    def test_investigation_receives_every_candidate_for_the_finding_only(self):
        finding, proposal, _decision, scan, _ = self._fixture()
        restore = {"proposal_id": "proposal-restore-bits", "selected_action": "restore_service_startup_type",
                   "target_process": "BITS", "finding_category": "Windows service", "finding_target": "BITS"}
        other = {"proposal_id": "proposal-w32time", "selected_action": "start_windows_service",
                 "issue": "Windows Service Issue", "target_process": "W32Time"}
        scan = {**scan, "proposals": [proposal, restore, other]}
        captured = {}

        def fake_decide(domain, system_data, investigations, **kwargs):
            captured.update(system_data)
            return {"decisions": []}

        with patch.object(agent_controller, "execute_investigation",
                          return_value={"status": "completed", "result": {}}), \
             patch("agent.decision_engine.decide", side_effect=fake_decide), \
             patch.object(agent_controller, "execute_auto_repair") as execute:
            investigate_os_finding(scan, finding, proposal)
        execute.assert_not_called()
        self.assertEqual([item["proposal_id"] for item in captured["os_proposals"]],
                         ["proposal-bits", "proposal-restore-bits"])

    @patch("healing.safety_gate._is_admin", new=lambda: True)
    def test_staging_rejects_a_candidate_other_than_the_bound_proposal(self):
        finding, proposal, decision, scan, investigation = self._fixture()
        validated = {**decision, "candidate_id": "proposal-restore-bits"}
        with patch.object(agent_controller, "validate_os_decision", return_value=validated):
            prepared = prepare_os_ai_approval(
                scan, decision, investigation, decision["issue_id"], proposal["proposal_id"])
        self.assertEqual(prepared["status"], "rejected")
        self.assertNotIn("approval_request", prepared)

    def test_dashboard_binds_approval_to_the_ai_chosen_candidate(self):
        source = Path(__file__).with_name("dashboard").joinpath("app.py").read_text(encoding="utf-8")
        self.assertIn('item.get("proposal_id") == decision.get("candidate_id")', source)
        self.assertIn('decision.get("issue_id"), chosen_proposal.get("proposal_id"),', source)


if __name__ == "__main__":
    unittest.main()
