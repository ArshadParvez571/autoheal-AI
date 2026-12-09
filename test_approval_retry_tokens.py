"""Fix 2: a stale or invalid approval attempt must not block a new, explicit approval,
while no approval token can ever execute twice.

Every repair is faked: the dispatcher is a recorder and no Windows command runs.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard import approval_dispatch as ad
from dashboard import os_repairs
from diagnosis import os_integrity_diagnosis as diag
from healing import os_recovery_cooldown

PROJECT = Path(__file__).parent


@pytest.fixture(autouse=True)
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


# ------------------------------------------------- rule-based path helpers
def pending(token, proposal_id="proposal-A"):
    return {"subsystem": "OS", "proposal_id": proposal_id, "attempt_token": token,
            "approval_request": {"approval_id": "x"}}


def test_each_click_token_is_one_use():
    used, executed = set(), set()
    click = pending(ad.new_attempt_token())
    assert ad.begin_approval_attempt(click, used, executed)[0] is True
    ok, reason = ad.begin_approval_attempt(click, used, executed)      # replay / rerun
    assert ok is False and "already used" in reason


@pytest.mark.parametrize("token", [None, "", "   "])
def test_missing_token_never_starts_an_attempt(token):
    assert ad.begin_approval_attempt(pending(token), set(), set())[0] is False


def test_new_click_tokens_are_unique():
    assert len({ad.new_attempt_token() for _ in range(50)}) == 50


def test_attempt_stopped_before_dispatch_allows_a_new_explicit_approval():
    used, executed = set(), set()
    # Attempt 1 is rejected as stale before dispatch: the proposal is never reserved.
    assert ad.begin_approval_attempt(pending(ad.new_attempt_token()), used, executed)[0] is True
    assert "proposal-A" not in executed
    # A fresh click (new token) for the same exact proposal may try again.
    assert ad.begin_approval_attempt(pending(ad.new_attempt_token()), used, executed)[0] is True
    # This one reaches dispatch and reserves the proposal exactly once.
    assert ad.consume_execution_token("proposal-A", executed) is True
    assert ad.consume_execution_token("proposal-A", executed) is False


def test_dispatched_proposal_stays_blocked_for_new_clicks():
    used, executed = set(), {"proposal-A"}
    ok, reason = ad.begin_approval_attempt(pending(ad.new_attempt_token()), used, executed)
    assert ok is False and "already run" in reason
    assert ad.begin_approval_attempt(pending(ad.new_attempt_token(), "proposal-B"), used, executed)[0] is True


def test_missing_proposal_id_is_refused():
    assert ad.begin_approval_attempt(pending(ad.new_attempt_token(), None), set(), set())[0] is False


def test_execute_pending_claims_the_click_first_and_reserves_only_before_dispatch():
    import ast
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    func = next(node for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == "execute_pending")
    body = ast.get_source_segment(source, func)
    begin = body.index("begin_approval_attempt(pending, used_attempt_tokens, executed_ids)")
    assert begin < body.index("collect_snapshot")                     # before any backend call
    assert "consume_execution_token(confirmation_id, executed_ids):" not in body[:begin]
    dispatches = [i for i in range(len(body)) if body.startswith("dispatch_approved_repair(", i)]
    reserves = [i for i in range(len(body)) if body.startswith("consume_execution_token(confirmation_id, executed_ids)", i)]
    assert len(dispatches) == 2 and len(reserves) == 2
    assert all(reserve < dispatch for reserve, dispatch in zip(reserves, dispatches))


def test_every_approve_click_gets_a_new_attempt_token():
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert source.count('"attempt_token": new_attempt_token()') == 2


# ---------------------------------------------------------- AI staged path
def scan_with(status):
    report = {"services": {"services": []}, "event_logs": {"events": []},
              "integrity": {"status": status, "reason": "r"}}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return os_repairs.collect_os_repair_scan(report=report)


def finding_of(scan):
    return next(item for item in scan["issues"] if item["category"] == diag.CATEGORY)


def ai_decision(finding, proposal):
    return {"issue_id": agent_controller._os_finding_id(finding), "diagnosis": "Component store repairable.",
            "supporting_evidence": [{"tool": "investigate_system_integrity", "path": "/component_store/status"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "repair_component_store", "candidate_id": proposal["proposal_id"],
            "target": {}, "parameters": {}, "reason": "DISM reports repairable.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""}}


def evidence(scan, *_):
    return [{"tool": "investigate_system_integrity",
             "result": agent_controller.execute_investigation("investigate_system_integrity", {}, scan["report"])}]


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, decision, system_data, approval, subsystem):
        self.calls.append(decision["selected_action"])
        return {"status": "completed", "execution_attempted": True, "verification_outcome": "verified"}


@pytest.fixture
def admin():
    with patch("healing.os_command.is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        yield


def approve(pending_approvals, scan, token):
    finding, proposal = finding_of(scan), scan["proposals"][0]
    prepared = os_repairs.prepare_os_ai_approval(
        scan, ai_decision(finding, proposal), evidence(scan),
        agent_controller._os_finding_id(finding), proposal["proposal_id"])
    assert prepared["status"] == "ready", prepared
    return prepared, os_repairs.stage_os_ai_approval(pending_approvals, prepared, token=token)


def execute(pending_approvals, binding_id, token, scan, dispatcher, executed):
    return os_repairs.execute_staged_os_ai_repair(
        pending_approvals, binding_id, token, scan_collector=lambda: scan,
        evidence_collector=evidence, dispatcher=dispatcher, executed_ids=executed)


def test_stale_ai_attempt_can_be_approved_again_with_a_new_token(admin):
    scan, executed, dispatcher, approvals = scan_with("repairable"), set(), Recorder(), {}
    prepared, staged = approve(approvals, scan, "old-token")
    binding_id = prepared["binding"]["binding_id"]
    # Attempt 1: the fresh scan no longer has the finding -> stale, nothing dispatched.
    first = execute(approvals, binding_id, "old-token", scan_with("healthy"), dispatcher, executed)
    assert first["status"] == "blocked_before_execution" and dispatcher.calls == []
    assert approvals[binding_id]["status"] == "stale" and executed == set()
    assert os_repairs.os_ai_approval_can_be_renewed(approvals[binding_id]) is True
    # A new explicit approval for the same exact binding gets a new token.
    _, restaged = approve(approvals, scan, "new-token")
    assert restaged["status"] == "staged" and approvals[binding_id]["one_use_token"] == "new-token"
    # The old token can never run.
    assert execute(approvals, binding_id, "old-token", scan, dispatcher, executed)["execution_attempted"] is False
    assert dispatcher.calls == []
    # The new token runs exactly once ...
    second = execute(approvals, binding_id, "new-token", scan, dispatcher, executed)
    assert dispatcher.calls == ["repair_component_store"] and second["execution_attempted"] is True
    # ... and never again, and the executed approval cannot be renewed.
    third = execute(approvals, binding_id, "new-token", scan, dispatcher, executed)
    assert third["execution_attempted"] is False and dispatcher.calls == ["repair_component_store"]
    assert os_repairs.os_ai_approval_can_be_renewed(approvals[binding_id]) is False
    assert approve(approvals, scan, "third-token")[1]["status"] == "rejected"


def test_expired_ai_approval_can_be_renewed_but_never_runs(admin):
    scan, executed, dispatcher, approvals = scan_with("repairable"), set(), Recorder(), {}
    prepared, _ = approve(approvals, scan, "tok")
    binding_id = prepared["binding"]["binding_id"]
    approvals[binding_id]["expires_at"] = 0
    assert execute(approvals, binding_id, "tok", scan, dispatcher, executed)["reason"] == "Approval has expired."
    assert dispatcher.calls == [] and approvals[binding_id]["status"] == "expired"
    assert approve(approvals, scan, "tok2")[1]["status"] == "staged"


def test_live_pending_ai_approval_cannot_be_staged_twice(admin):
    scan, approvals = scan_with("repairable"), {}
    approve(approvals, scan, "tok")
    assert approve(approvals, scan, "tok2")[1]["status"] == "rejected"


def test_rule_based_dispatch_blocks_the_ai_path_for_the_same_proposal(admin):
    scan, dispatcher, approvals = scan_with("repairable"), Recorder(), {}
    executed = {scan["proposals"][0]["proposal_id"]}                   # already dispatched elsewhere
    prepared, _ = approve(approvals, scan, "tok")
    result = execute(approvals, prepared["binding"]["binding_id"], "tok", scan, dispatcher, executed)
    assert result["execution_attempted"] is False and dispatcher.calls == []
    assert os_repairs.os_ai_approval_can_be_renewed(approvals[prepared["binding"]["binding_id"]]) is False


@pytest.mark.parametrize("entry", [
    {"consumed": False, "status": "approved_pending_execution"},
    {"consumed": True, "status": "consumed"},
    {"consumed": True, "status": "duplicate_execution"},
    {"consumed": True, "status": "stale", "execution_result": {"execution_attempted": True}},
    None, "stale",
])
def test_only_closed_unexecuted_approvals_are_renewable(entry):
    assert os_repairs.os_ai_approval_can_be_renewed(entry) is False


def test_without_admin_a_renewed_approval_still_cannot_be_prepared():
    scan = scan_with("repairable")
    finding, proposal = finding_of(scan), scan["proposals"][0]
    with patch("healing.os_command.is_administrator", return_value=False):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, ai_decision(finding, proposal), evidence(scan),
            agent_controller._os_finding_id(finding), proposal["proposal_id"])
    assert prepared["status"] != "ready"
