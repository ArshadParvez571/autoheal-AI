"""Phase 0 (honest AI/fallback labels) and Phase 2 (missing-repair discovery) tests.

Everything is mocked: no real AI request, no Windows command and no repair runs.
The conftest safety net already sets ``agent_controller.client`` to None and
points the discovery store at a temporary file for every test.
"""

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from agent import agent_controller, decision_engine, repair_discovery
from dashboard import os_repairs
from dashboard.os_repairs import (
    DECISION_SOURCE_LABELS, DISCOVERY_LABEL, discover_missing_os_repair,
    investigate_os_finding, os_ai_presentation, os_ai_source_kind,
)
from healing import auto_repair, safety_gate
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability, is_registered_repair


# ---------------------------------------------------------------------------
# Shared synthetic evidence
# ---------------------------------------------------------------------------

def _finding(name="Spooler"):
    return {"category": "Windows service", "target": name, "status": "Stopped",
            "issue": f"{name} is Stopped", "rule_based_explanation": "Rule-based monitor text."}


def _investigations(name="Spooler"):
    return [{"tool": "investigate_windows_services", "result": {
        "status": "completed", "tool": "investigate_windows_services",
        "result": {"services": [{"service": {"name": name, "status": "Stopped",
                                             "start_type": "Automatic", "healthy": False,
                                             "state_expectation": "should_run"}}]}}}]


def _ai_reply(finding, **overrides):
    reply = {
        "issue_id": agent_controller._os_finding_id(finding),
        "diagnosis": "AI: the print spooler is stopped and no implemented repair applies.",
        "supporting_evidence": [{"tool": "investigate_windows_services",
                                 "path": "/services/0/service/name"}],
        "possible_causes": ["Spooler crashed"], "unknowns": [],
        "repair_required": False, "selected_action": "manual_review", "candidate_id": None,
        "target": {}, "parameters": {}, "reason": "No implemented repair fits.",
        "confidence": "medium",
        "manual_review": {"required": True, "recommendation": "Check the spooler service."},
    }
    reply.update(overrides)
    return reply


def _client(payload):
    client = MagicMock()
    client.chat.completions.create.return_value = SimpleNamespace(choices=[SimpleNamespace(
        message=SimpleNamespace(content=json.dumps(payload)))])
    return client


def _scan(finding, proposals=()):
    return {"report": {}, "issues": [finding], "proposals": list(proposals)}


def _investigate(finding, ai_payload, *, proposals=(), discovery_payload=None, admin=True):
    """Run investigate_os_finding with a fake AI that answers decision then discovery."""
    client = MagicMock()
    replies = [SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content=json.dumps(ai_payload)))])]
    if discovery_payload is not None:
        replies.append(SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
            content=json.dumps(discovery_payload)))]))
    client.chat.completions.create.side_effect = replies
    with patch.object(agent_controller, "client", client), \
         patch.object(os_repairs, "collect_os_finding_investigations",
                      return_value=_investigations(finding["target"])), \
         patch.object(os_repairs, "plan_os_finding_investigations",
                      side_effect=lambda scan, finding, baseline: (baseline, {"source": "fixed_map"})), \
         patch("healing.os_service_healing._is_administrator", return_value=admin), \
         patch.object(agent_controller.os_recovery_cooldown, "active", return_value=False), \
         patch.object(agent_controller, "execute_auto_repair") as execute, \
         patch("healing.os_service_healing.start_approved_service") as start:
        result = investigate_os_finding(_scan(finding, proposals), finding)
    execute.assert_not_called()
    start.assert_not_called()
    return result, client


IDEA = {"domain": "os", "title": "Clear stuck print queue",
        "rationale": "Stuck jobs keep the spooler stopping.", "evidence": "Spooler stopped.",
        "risk": "medium"}


# ---------------------------------------------------------------------------
# Phase 0: honest labels
# ---------------------------------------------------------------------------

def test_genuine_ai_decision_is_labelled_ai():
    finding = _finding()
    result, _ = _investigate(finding, {"decisions": [_ai_reply(finding)]},
                             discovery_payload={"ideas": []})
    view = os_ai_presentation(result)
    assert result["decision_source"] == "ai" and os_ai_source_kind(result) == "ai"
    assert view["source_label"] == DECISION_SOURCE_LABELS["ai"]
    assert view["diagnosis_label"] == "AI diagnosis"
    assert view["evidence_label"].startswith("Evidence cited by the AI")
    assert view["confidence"] == "medium" and view["fallback_notice"] is None


def test_validator_rejection_is_marked_and_keeps_the_reason():
    finding = _finding("BITS")
    bad = _ai_reply(finding, selected_action="start_windows_service", repair_required=True,
                    target={"service_name": "BITS"}, supporting_evidence=[])
    result = agent_controller.validate_os_decision(
        bad, {"os_findings": [finding], "os_proposals": []}, _investigations("BITS"))
    assert result["selected_action"] == "manual_review"
    assert result["decision_source"] == "ai_rejected" and result["validation_rejected"] is True
    assert result["ai_proposed_action"] == "start_windows_service"
    assert result["rejection_reason"] == result["reason"]


def test_rejected_ai_reply_is_never_shown_as_an_ai_recommendation():
    finding = _finding("BITS")
    bad = _ai_reply(finding, selected_action="start_windows_service", repair_required=True,
                    target={"service_name": "BITS"}, supporting_evidence=[],
                    manual_review={"required": False, "recommendation": ""})
    result, _ = _investigate(finding, {"decisions": [bad]})
    view = os_ai_presentation(result)
    assert result["decision_source"] == "ai_rejected"
    assert os_ai_source_kind(result) == "ai_rejected"
    assert view["source_label"] == DECISION_SOURCE_LABELS["ai_rejected"]
    assert view["source_label"] != DECISION_SOURCE_LABELS["ai"]
    assert view["recommended_action"] is None
    assert view["confidence"].startswith("not applicable")
    assert view["diagnosis_label"].startswith("Rule-based")
    assert "start_windows_service" in view["fallback_notice"]
    assert result["decision"]["rejection_reason"] in view["fallback_notice"]
    # A rejected reply is never sent to discovery either.
    assert result["repair_discovery"]["status"] == "skipped"


def test_rejected_notice_keeps_the_rule_based_proposal_available():
    result = {"decision_source": "ai_rejected", "decision": {
        "selected_action": "manual_review", "validation_rejected": True,
        "rejection_reason": "Evidence missing.", "ai_proposed_action": "start_windows_service"}}
    notice = os_repairs.os_ai_fallback_notice(result, {"selected_action": "start_windows_service"})
    assert "Evidence missing." in notice and "rule-based proposal" in notice


def test_rule_based_proposal_keeps_its_rule_label():
    assert os_ai_source_kind({"decision_source": "deterministic_rule", "decision": {}}) == "deterministic_rule"
    assert "rule-based" in DECISION_SOURCE_LABELS["deterministic_rule"]
    assert "no AI" in DECISION_SOURCE_LABELS["deterministic_rule"]


def test_ai_omitting_the_finding_is_a_python_fallback():
    finding = _finding()
    result, _ = _investigate(finding, {"decisions": []})
    view = os_ai_presentation(result)
    assert result["decision_source"] == "manual" and os_ai_source_kind(result) == "manual"
    assert view["source_label"] == DECISION_SOURCE_LABELS["manual"]
    assert view["recommended_action"] is None


def test_ai_unavailable_and_failed_investigation_are_labelled_unavailable():
    finding = _finding()
    with patch.object(os_repairs, "collect_os_finding_investigations",
                      return_value=_investigations()), \
         patch.object(os_repairs, "plan_os_finding_investigations",
                      side_effect=lambda scan, finding, baseline: (baseline, {"source": "fixed_map"})):
        unavailable = investigate_os_finding(_scan(finding), finding)       # client is None
        with patch.object(decision_engine, "decide", side_effect=RuntimeError("down")):
            failed = investigate_os_finding(_scan(finding), finding)
    for result in (unavailable, failed):
        view = os_ai_presentation(result)
        assert os_ai_source_kind(result) == "ai_unavailable"
        assert view["source_label"] == DECISION_SOURCE_LABELS["ai_unavailable"]
        assert view["recommended_action"] is None
        assert view["confidence"].startswith("not applicable")


def test_unlabelled_result_with_ai_evidence_is_not_presented_as_ai():
    finding = _finding()
    result = {"decision": {**_ai_reply(finding)}, "investigations": _investigations()}
    view = os_ai_presentation(result)
    assert view["source_kind"] == "manual"
    assert view["evidence_label"].startswith("Rule-based")


# Dashboard rendering: the card shows the honest label and never offers approval
# for a rejected reply.

PROJECT = Path(__file__).resolve().parent


def _render_card(ai_result, proposal=None):
    from streamlit.testing.v1 import AppTest

    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    func = next(node for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == "render_os_finding")
    script = f'''
import sys, json, threading
sys.path.insert(0, {str(PROJECT)!r})
from datetime import datetime
import streamlit as st
from dashboard.os_repairs import (DECISION_SOURCE_LABELS, os_ai_cache_key, os_ai_presentation,
    os_scan_generation, os_finding_render_identity, os_repair_action_label, os_repair_button_keys,
    service_evaluation_view, service_failure_memory_view, service_start_outcome_lines, service_start_path)
_REPAIR_LOCK = threading.Lock()
def _fail(*a, **k): raise AssertionError("backend call during render")
get_or_run_os_ai_investigation = explain_os_issue = execute_pending = reject_pending = _fail
collect_os_repair_scan = prepare_os_ai_approval = stage_os_ai_approval = _fail
execute_staged_os_ai_repair = collect_os_finding_investigations = prune_os_ai_cache = _fail
{ast.get_source_segment(source, func)}
issue = json.loads({json.dumps(json.dumps(_finding("BITS")))})
proposal = json.loads({json.dumps(json.dumps(proposal))})
scan = {{"report": {{}}, "issues": [issue], "proposals": [proposal] if proposal else []}}
st.session_state["os_repair_scan"] = scan
st.session_state["snapshot"] = {{}}
st.session_state["os_ai_investigation_cache"] = {{
    os_ai_cache_key(scan, issue, proposal): json.loads({json.dumps(json.dumps(ai_result))})}}
render_os_finding(issue, proposal, render_id="t")
'''
    app = AppTest.from_string(script, default_timeout=60).run()
    assert not app.exception, app.exception
    text = " | ".join([m.value for m in app.markdown] + [c.value for c in app.caption]
                      + [w.value for w in app.warning] + [i.value for i in app.info])
    return text, [button.label for button in app.button]


def test_dashboard_card_labels_a_rejected_reply_honestly():
    result = {"decision_source": "ai_rejected", "status": "manual_review", "investigations": [],
              "decision": {"issue_id": "x", "selected_action": "manual_review", "repair_required": False,
                           "diagnosis": "Rule-based monitor text.", "reason": "Evidence missing.",
                           "confidence": "low", "validation_rejected": True,
                           "rejection_reason": "Evidence missing.",
                           "ai_proposed_action": "start_windows_service",
                           "manual_review": {"required": True, "recommendation": "Evidence missing."}}}
    text, buttons = _render_card(result)
    assert DECISION_SOURCE_LABELS["ai_rejected"] in text
    assert DECISION_SOURCE_LABELS["ai"] not in text
    assert "Python validation rejected the AI's response" in text
    assert "Rule-based finding text (no validated AI diagnosis)" in text
    assert "Approve Repair" not in buttons and "Execute Approved Repair" not in buttons


def test_dashboard_card_labels_a_genuine_ai_reply_as_ai():
    result = {"decision_source": "ai", "status": "manual_review", "investigations": [],
              "decision": {"issue_id": "x", "selected_action": "manual_review", "repair_required": False,
                           "diagnosis": "AI diagnosis text.", "reason": "No repair fits.",
                           "confidence": "medium",
                           "manual_review": {"required": True, "recommendation": "Check it."}}}
    text, _ = _render_card(result)
    assert DECISION_SOURCE_LABELS["ai"] in text and "**AI diagnosis**" in text


# ---------------------------------------------------------------------------
# Phase 2: missing repair capability discovery
# ---------------------------------------------------------------------------

def test_discovery_runs_when_no_eligible_repair_exists():
    finding = _finding()
    result, client = _investigate(finding, {"decisions": [_ai_reply(finding)]},
                                  discovery_payload={"ideas": [IDEA]})
    discovery = result["repair_discovery"]
    assert discovery["status"] == "recorded" and discovery["executable"] is False
    assert discovery["label"] == DISCOVERY_LABEL == "Not Implemented – Not Executable"
    stored = repair_discovery.load_discoveries()
    assert len(stored) == 1 and stored[0]["executable"] is False
    assert stored[0]["implementation_status"] == "not_implemented"
    assert stored[0]["issues"][0]["issue_id"] == agent_controller._os_finding_id(finding)
    assert stored[0]["evidence_refs"] == [{"tool": "investigate_windows_services",
                                           "path": "/services/0/service/name"}]
    assert client.chat.completions.create.call_count == 2   # decision + discovery


def test_no_discovery_when_an_eligible_candidate_exists():
    finding = _finding("BITS")
    candidate = {"issue": "Windows Service Issue", "selected_action": "start_windows_service",
                 "target_process": "BITS", "proposal_id": "candidate-bits"}
    result, client = _investigate(finding, {"decisions": [_ai_reply(finding)]}, proposals=[candidate])
    assert result["repair_discovery"]["status"] == "not_applicable"
    assert client.chat.completions.create.call_count == 1
    assert repair_discovery.load_discoveries() == []


@pytest.mark.parametrize("overrides", [
    {"supporting_evidence": []},                                     # nothing cited
    {"supporting_evidence": [], "confidence": "low"},
])
def test_insufficient_evidence_keeps_manual_review_without_inventing(overrides):
    finding = _finding()
    result, client = _investigate(finding, {"decisions": [_ai_reply(finding, **overrides)]})
    assert result["decision"]["selected_action"] == "manual_review"
    assert result["repair_discovery"]["status"] == "insufficient_evidence"
    assert client.chat.completions.create.call_count == 1
    assert repair_discovery.load_discoveries() == []


def test_unavailable_ai_never_requests_discovery():
    decision = _ai_reply(_finding())
    outcome = discover_missing_os_repair(_finding(), decision, _investigations(),
                                         source_kind="ai_unavailable", candidates=[])
    assert outcome["status"] == "skipped" and outcome["recorded"] == []
    outcome = discover_missing_os_repair(_finding(), decision, _investigations(),
                                         source_kind="ai", candidates=[])          # client None
    assert outcome["status"] == "skipped"
    assert repair_discovery.load_discoveries() == []


def test_discovery_failure_is_safe():
    client = MagicMock()
    client.chat.completions.create.side_effect = OSError("network")
    outcome = discover_missing_os_repair(_finding(), _ai_reply(_finding()), _investigations(),
                                         source_kind="ai", candidates=[], llm_client=client)
    assert outcome["status"] == "no_ideas" and repair_discovery.load_discoveries() == []


def test_same_finding_is_not_recorded_or_asked_twice():
    finding = _finding()
    first = discover_missing_os_repair(finding, _ai_reply(finding), _investigations(),
                                       source_kind="ai", candidates=[],
                                       llm_client=_client({"ideas": [IDEA]}))
    second_client = _client({"ideas": [IDEA]})
    second = discover_missing_os_repair(finding, _ai_reply(finding), _investigations(),
                                        source_kind="ai", candidates=[], llm_client=second_client)
    assert first["status"] == "recorded" and second["status"] == "already_recorded"
    second_client.chat.completions.create.assert_not_called()
    stored = repair_discovery.load_discoveries()
    assert len(stored) == 1 and stored[0]["occurrences"] == 1


def test_store_level_duplicate_for_same_issue_is_not_counted_again(tmp_path):
    path = tmp_path / "d.json"
    issue = {"issue_id": "issue-1", "category": "Windows service", "target": "Spooler", "issue": "x"}
    repair_discovery.record_discoveries([IDEA], "os", path, issue=issue)
    again = repair_discovery.record_discoveries([IDEA], "os", path, issue=issue)
    other = repair_discovery.record_discoveries([IDEA], "os", path, issue={**issue, "issue_id": "issue-2"})
    stored = repair_discovery.load_discoveries(path)
    assert again["recorded"] == [] and len(again["duplicates"]) == 1
    assert len(other["recorded"]) == 1
    assert len(stored) == 1 and stored[0]["occurrences"] == 2
    assert [record["issue_id"] for record in stored[0]["issues"]] == ["issue-1", "issue-2"]


def test_command_like_ideas_are_rejected_and_not_stored():
    finding = _finding()
    outcome = discover_missing_os_repair(
        finding, _ai_reply(finding), _investigations(), source_kind="ai", candidates=[],
        llm_client=_client({"ideas": [{**IDEA, "command": "net stop spooler"},
                                      {**IDEA, "title": "flush dns"}]}))
    assert outcome["status"] == "rejected" and len(outcome["rejected"]) == 2
    assert repair_discovery.load_discoveries() == []


def test_discovered_idea_never_enters_the_registry_or_execution_paths():
    finding = _finding()
    discover_missing_os_repair(finding, _ai_reply(finding), _investigations(), source_kind="ai",
                               candidates=[], llm_client=_client({"ideas": [IDEA]}))
    slug = repair_discovery.load_discoveries()[0]["slug"]
    assert not is_registered_repair(slug) and get_capability(slug) is None
    assert repair_discovery.is_executable(slug) is False
    # Cannot be approved, validated, gated through or dispatched.
    assert build_approval_request(slug) is None
    gate = safety_gate.evaluate({"selected_action": slug}, domain="os", validated=True, admin=True)
    assert gate["passed"] is False
    validated = agent_controller.validate_os_decision(
        _ai_reply(finding, selected_action=slug, repair_required=True, candidate_id=slug),
        {"os_findings": [finding], "os_proposals": [{"selected_action": slug, "proposal_id": slug,
                                                     "target_process": finding["target"]}]},
        _investigations())
    assert validated["selected_action"] == "manual_review"
    with patch("healing.os_service_healing.start_approved_service") as start:
        outcome = auto_repair.execute_auto_repair(slug, {}, approval={"approved": True, "action": slug})
    start.assert_not_called()
    assert outcome.get("status") != "completed"
    from dashboard.approval_dispatch import dispatch_approved_repair
    with patch("healing.auto_repair.execute_auto_repair") as execute:
        dispatched = dispatch_approved_repair({"selected_action": slug, "target_process": None},
                                              {}, {"approved": True, "action": slug}, "OS")
    execute.assert_not_called()
    assert dispatched.get("status") != "completed"


def test_dashboard_discovery_section_is_read_only():
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    start = source.index("# ---- Read-only AI repair ideas")
    section = source[start:source.index("Complete raw finding list", start)]
    assert "Not Implemented – Not Executable" in section
    assert "st.button" not in section and "approval" not in section.lower().replace(
        "cannot be approved", "")


# ---------------------------------------------------------------------------
# Phase 1 and the rule-based path still work
# ---------------------------------------------------------------------------

def test_phase1_candidate_selection_still_validates_and_skips_discovery():
    finding = _finding("BITS")
    candidate = {"issue": "Windows Service Issue", "selected_action": "start_windows_service",
                 "target_process": "BITS", "target_device": None, "proposal_id": "candidate-bits"}
    reply = _ai_reply(finding, selected_action="start_windows_service", repair_required=True,
                      candidate_id="candidate-bits", target={"service_name": "BITS"},
                      manual_review={"required": False, "recommendation": ""})
    result, _ = _investigate(finding, {"decisions": [reply]}, proposals=[candidate])
    assert result["decision"]["selected_action"] == "start_windows_service"
    assert result["decision"]["candidate_id"] == "candidate-bits"
    assert result["decision_source"] == "ai"
    assert result["repair_discovery"]["status"] == "not_applicable"
    view = os_ai_presentation(result)
    assert view["recommended_action"] == "Start BITS Service"


def test_rule_based_repair_approval_path_is_unchanged():
    from dashboard.approval_dispatch import dispatch_approved_repair
    decision = {"selected_action": "start_windows_service", "target_process": "BITS",
                "target_pid": None, "target_device": None}
    approval = {**build_approval_request("start_windows_service", target_process="BITS"),
                "approved": True}
    with patch("healing.auto_repair.execute_auto_repair",
               return_value={"status": "completed", "verification_outcome": "verified"}) as execute, \
         patch("healing.safety_gate._is_admin", return_value=True):
        outcome = dispatch_approved_repair(decision, {}, approval, "OS")
    execute.assert_called_once()
    assert outcome["status"] == "completed"
    # Without approval nothing runs.
    with patch("healing.auto_repair.execute_auto_repair") as execute:
        blocked = dispatch_approved_repair(decision, {}, {**approval, "approved": False}, "OS")
    execute.assert_not_called()
    assert blocked.get("status") != "completed"
