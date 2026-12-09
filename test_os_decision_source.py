"""Stage 1: OS results say whether they came from AI, rules or manual review.

Labels and messages only. Nothing here changes approval, validation or
execution; the LLM client, evidence collection and validation are mocked.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent import agent_controller
from dashboard import os_repairs
from dashboard.os_repairs import (
    DECISION_SOURCE_LABELS,
    get_or_run_os_ai_investigation,
    investigate_os_finding,
    os_ai_fallback_notice,
    os_ai_presentation,
)


def _finding():
    return {"category": "Windows service", "target": "BITS", "status": "Stopped",
            "issue": "BITS is stopped.", "rule_based_explanation": "BITS is stopped."}


def _proposal():
    return {"proposal_id": "p-bits", "selected_action": "start_windows_service",
            "target_process": "BITS", "decision_source": "deterministic_rule"}


def _ai_decision(finding, action="manual_review"):
    return {"issue_id": agent_controller._os_finding_id(finding), "selected_action": action,
            "diagnosis": "From the model.", "repair_required": action != "manual_review",
            "manual_review": {"required": action == "manual_review", "recommendation": ""}}


def _investigate(recommendations=None, error=None):
    """Run investigate_os_finding with mocked evidence, AI and validation."""
    decide = MagicMock(return_value=recommendations, side_effect=error)
    with patch.object(os_repairs, "collect_os_finding_investigations", return_value=[]), \
         patch.object(agent_controller, "decide_os_healing_actions", decide), \
         patch.object(agent_controller, "validate_os_decision", side_effect=lambda d, *_: d):
        return investigate_os_finding({"report": {}}, _finding(), _proposal())


# ---------------------------------------------------------------------------
# Source marked where the decision is made
# ---------------------------------------------------------------------------

def test_no_api_key_marks_every_os_decision_as_ai_unavailable():
    with patch.object(agent_controller, "client", None):
        decisions = agent_controller.decide_os_healing_actions({"os_findings": [_finding()]}, [])
    assert decisions[0]["selected_action"] == "manual_review"
    assert decisions[0]["ai_unavailable"] is True


def test_failed_ai_call_marks_os_decisions_as_ai_unavailable():
    client = MagicMock()
    client.chat.completions.create.side_effect = RuntimeError("offline")
    with patch.object(agent_controller, "client", client):
        decisions = agent_controller.decide_os_healing_actions({"os_findings": [_finding()]}, [])
    assert decisions[0]["ai_unavailable"] is True


def test_real_ai_answer_is_not_marked_unavailable():
    finding = _finding()
    reply = json.dumps({"decisions": [_ai_decision(finding)]})
    client = MagicMock()
    client.chat.completions.create.return_value.choices = [
        MagicMock(message=MagicMock(content=reply))]
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "validate_os_decision", side_effect=lambda d, *_: d):
        decisions = agent_controller.decide_os_healing_actions({"os_findings": [finding]}, [])
    assert "ai_unavailable" not in decisions[0]


# ---------------------------------------------------------------------------
# Dashboard result labels
# ---------------------------------------------------------------------------

def test_ai_decision_is_labelled_ai():
    finding = _finding()
    result = _investigate([_ai_decision(finding, "start_windows_service")])
    assert result["decision_source"] == "ai"
    assert result["ai_unavailable"] is False


def test_ai_manual_review_is_still_an_ai_decision():
    # The model itself chose manual_review: that is an AI decision, not an outage.
    result = _investigate([_ai_decision(_finding())])
    assert result["decision_source"] == "ai"
    assert result["ai_unavailable"] is False


def test_ai_unavailable_is_labelled_manual_not_ai():
    unavailable = {**_ai_decision(_finding()), "ai_unavailable": True}
    result = _investigate([unavailable])
    assert result["decision_source"] == "manual"
    assert result["ai_unavailable"] is True
    assert result["decision"]["selected_action"] == "manual_review"


def test_investigation_exception_is_labelled_manual():
    result = _investigate(error=RuntimeError("boom"))
    assert result["decision_source"] == "manual"
    assert result["ai_unavailable"] is True


@pytest.mark.parametrize("investigator", [
    MagicMock(side_effect=RuntimeError("boom")),
    MagicMock(return_value="not a dict"),
])
def test_cached_failures_are_labelled_manual(investigator):
    result = get_or_run_os_ai_investigation(
        {}, {"report": {}}, _finding(), _proposal(), requested=True, investigator=investigator)
    assert result["decision_source"] == "manual"
    assert result["ai_unavailable"] is True
    assert result["decision"]["selected_action"] == "manual_review"


def test_render_alone_never_calls_ai():
    investigator = MagicMock()
    assert get_or_run_os_ai_investigation(
        {}, {"report": {}}, _finding(), _proposal(), investigator=investigator) is None
    investigator.assert_not_called()


# ---------------------------------------------------------------------------
# Fallback message
# ---------------------------------------------------------------------------

def test_ai_outage_with_rule_proposal_points_to_the_rule_based_proposal():
    notice = os_ai_fallback_notice({"ai_unavailable": True}, _proposal())
    assert "rule-based proposal" in notice
    assert "exact approval" in notice


def test_ai_outage_without_proposal_stays_manual_review():
    notice = os_ai_fallback_notice({"ai_unavailable": True}, None)
    assert "manual review" in notice


def test_no_fallback_message_when_ai_answered():
    assert os_ai_fallback_notice({"ai_unavailable": False}, _proposal()) is None


def test_presentation_shows_source_without_changing_the_decision():
    decision = {**_ai_decision(_finding()), "ai_unavailable": True}
    result = {"decision": decision, "decision_source": "manual", "ai_unavailable": True}
    view = os_ai_presentation(result, _proposal())
    # An outage gets its own "AI unavailable" label, never the AI label.
    assert view["source_label"] == DECISION_SOURCE_LABELS["ai_unavailable"]
    assert view["source_label"] != DECISION_SOURCE_LABELS["ai"]
    assert view["fallback_notice"]
    assert view["decision"]["selected_action"] == "manual_review"
    assert view["recommended_action"] is None   # an outage never becomes a recommendation


def test_unlabelled_old_results_default_to_manual():
    view = os_ai_presentation({"decision": {"selected_action": "manual_review"}})
    assert view["decision_source"] == "manual"


# ---------------------------------------------------------------------------
# Rule-based proposals and history
# ---------------------------------------------------------------------------

def test_rule_based_proposals_are_labelled_and_keep_their_approval():
    from healing.repair_approval import build_approval_request
    report = {"disk_health": {"volumes": [{"drive_letter": "C:", "free_percent": 5}]}}
    preview = {"file_count": 3, "potential_space_mb": 1, "errors": []}
    with patch.object(os_repairs, "_temporary_volume", return_value="C:"), \
         patch.object(os_repairs.auto_repair, "preview_temp_cleanup", return_value=preview):
        scan = os_repairs.collect_os_repair_scan(report=report)
    cleanup = [p for p in scan["proposals"] if p["selected_action"] == "temp_cleanup"]
    assert cleanup, "fixture must produce a rule-based cleanup proposal"
    for proposal in cleanup:
        assert proposal["decision_source"] == "deterministic_rule"
        assert proposal["approval_request"] == build_approval_request("temp_cleanup")
    assert all(p.get("decision_source") == "deterministic_rule" for p in scan["proposals"])


def test_dashboard_records_the_decision_source_in_history():
    source = (Path(__file__).parent / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert '"decision_source": "ai"' in source                       # staged AI path
    assert 'record["decision_source"] = "deterministic_rule"' in source  # rule-based OS path
    assert 'view["fallback_notice"]' in source
