"""Phase C: the AI evaluates each gated service; Python validates the decision.

Mocked AI client and synthetic reports only: nothing queries Windows, runs
sc.exe or starts a service.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import service_state_classifier as clf
from healing import os_recovery_cooldown

SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"


def rec(name, status="stopped", start_type="automatic", *, trigger=False, exit_code=0,
        dependencies=(), **extra):
    record = {
        "name": name, "display_name": name, "status": status, "start_type": start_type,
        "start_type_detail": start_type, "trigger_start": trigger, "delayed_start": False,
        "win32_exit_code": exit_code, "service_specific_exit_code": 0, "exit_code_meaning": "meaning.",
        "binary_path": SVCHOST, "service_type": "Share Process", "dependencies": list(dependencies),
        "dependency_groups": [], "dependents": [], "service_account": "LocalSystem",
        "last_exit_code_nonzero": (exit_code not in (0, 1077)) if status == "stopped" else None,
        "monitored_by_autoheal": False, "access_denied": False, "errors": [],
    }
    record.update(extra)
    return record


@pytest.fixture(autouse=True)
def clean_state():
    os_recovery_cooldown.clear()
    os_repairs.clear_service_running_history()
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):
        yield
    os_recovery_cooldown.clear()


def scan_of(services, events=()):
    return os_repairs.collect_os_repair_scan(report={
        "services": {"services": []}, "event_logs": {"events": list(events)},
        "service_inventory": {"read_only": True, "services": list(services), "errors": []}})


def context(services=None, *, events=(), with_dependency=True):
    services = services or [rec("RpcSs", "running"),
                            rec("Themes", dependencies=["RpcSs"] if with_dependency else [])]
    scan = scan_of(services, events)
    finding = next(item for item in scan["issues"]
                   if item["category"] == clf.INVENTORY_FINDING_CATEGORY and item["target"] == "Themes")
    candidate = next(item for item in scan["ai_gated_candidates"] if item["target_process"] == "Themes")
    investigation = agent_controller.execute_investigation(
        "investigate_service_inventory", {}, scan["report"])
    rows = investigation["result"]["services"]
    index = next(i for i, row in enumerate(rows) if row["service"]["name"] == "Themes")
    return scan, finding, candidate, investigation, index


def evaluation(**changes):
    value = {
        "purpose": "Provides desktop theme management.", "role": "User experience; not a system dependency.",
        "core_or_security_critical": False, "expected_state": "running",
        "trigger_start_assessment": "Not trigger-started, so it should run.",
        "dependency_assessment": "Its dependency RpcSs is running.",
        "failure_evidence_assessment": "Clean stop; no failure events.",
        "recommendation": "start",
    }
    value.update(changes)
    return value


def decision_for(finding, candidate, index, *, refs=None, service_evaluation=None, **changes):
    base = f"/services/{index}"
    refs = refs if refs is not None else [
        {"tool": "investigate_service_inventory", "path": f"{base}/service/{field}"}
        for field in ("name", "status", "start_type", "trigger_start")
    ] + [{"tool": "investigate_service_inventory", "path": f"{base}/dependency_states"}]
    decision = {
        "issue_id": agent_controller._os_finding_id(finding),
        "diagnosis": "Themes is an automatic Windows service that is stopped.",
        "supporting_evidence": refs, "possible_causes": ["Stopped manually"], "unknowns": [],
        "repair_required": True, "selected_action": "start_windows_service",
        "candidate_id": candidate["proposal_id"], "target": {"service_name": "Themes"},
        "parameters": {}, "reason": "Not core; should be running.", "confidence": "medium",
        "manual_review": {"required": False, "recommendation": ""},
        "service_evaluation": service_evaluation if service_evaluation is not None else evaluation(),
    }
    decision.update(changes)
    return decision


def validate(decision, finding, scan, investigation, *, admin=True):
    system_data = {"os_findings": [finding],
                   "os_proposals": scan["proposals"] + scan["ai_gated_candidates"]}
    with patch("healing.os_service_healing._is_administrator", return_value=admin):
        return agent_controller.validate_os_decision(
            decision, system_data, [{"tool": "investigate_service_inventory", "result": investigation}])


# ---------------------------------------------------------------- positive
def test_ai_evaluated_start_passes_python_validation():
    scan, finding, candidate, investigation, index = context()
    result = validate(decision_for(finding, candidate, index), finding, scan, investigation)
    assert result["selected_action"] == "start_windows_service"
    assert result["target_process"] == "Themes"
    assert result["ai_evaluated_service_start"] is True
    assert result["service_evaluation"]["core_or_security_critical"] is False
    assert "requires_ai_decision" not in result


def test_service_without_dependencies_needs_no_dependency_citation():
    scan, finding, candidate, investigation, index = context(with_dependency=False)
    refs = [{"tool": "investigate_service_inventory", "path": f"/services/{index}/service/{field}"}
            for field in ("name", "status", "start_type", "trigger_start")]
    result = validate(decision_for(finding, candidate, index, refs=refs), finding, scan, investigation)
    assert result["selected_action"] == "start_windows_service"


# ----------------------------------------------------- the AI cannot force it
@pytest.mark.parametrize("changes, text", [
    ({"core_or_security_critical": True}, "core or security-critical"),
    ({"recommendation": "leave_alone"}, "should be running"),
    ({"expected_state": "stopped_when_idle"}, "should be running"),
    ({"expected_state": "unknown"}, "should be running"),
])
def test_ai_evaluation_must_support_the_start(changes, text):
    scan, finding, candidate, investigation, index = context()
    decision = decision_for(finding, candidate, index, service_evaluation=evaluation(**changes))
    result = validate(decision, finding, scan, investigation)
    assert result["selected_action"] == "manual_review" and text in result["reason"]


@pytest.mark.parametrize("bad", [None, {}, "start", evaluation(purpose=""),
                                 evaluation(core_or_security_critical="no"),
                                 evaluation(recommendation="force")])
def test_missing_or_malformed_evaluation_is_rejected(bad):
    scan, finding, candidate, investigation, index = context()
    decision = decision_for(finding, candidate, index)
    decision["service_evaluation"] = bad
    result = validate(decision, finding, scan, investigation)
    assert result["selected_action"] == "manual_review"
    assert "service_evaluation" in result["reason"]


@pytest.mark.parametrize("drop", ["status", "start_type", "trigger_start", "name"])
def test_each_required_citation_is_enforced(drop):
    scan, finding, candidate, investigation, index = context()
    refs = [{"tool": "investigate_service_inventory", "path": f"/services/{index}/service/{field}"}
            for field in ("name", "status", "start_type", "trigger_start") if field != drop]
    refs.append({"tool": "investigate_service_inventory", "path": f"/services/{index}/dependency_states"})
    result = validate(decision_for(finding, candidate, index, refs=refs), finding, scan, investigation)
    assert result["selected_action"] == "manual_review"
    assert f"/service/{drop}" in result["reason"]


def test_dependency_citation_is_enforced_when_there_are_dependencies():
    scan, finding, candidate, investigation, index = context()
    refs = [{"tool": "investigate_service_inventory", "path": f"/services/{index}/service/{field}"}
            for field in ("name", "status", "start_type", "trigger_start")]
    result = validate(decision_for(finding, candidate, index, refs=refs), finding, scan, investigation)
    assert "dependency_states" in result["reason"]


def test_low_confidence_is_rejected():
    scan, finding, candidate, investigation, index = context()
    result = validate(decision_for(finding, candidate, index, confidence="low"), finding, scan, investigation)
    assert result["selected_action"] == "manual_review"


def test_python_floor_is_recomputed_from_evidence_not_from_the_ai():
    scan, finding, candidate, investigation, index = context()
    row = investigation["result"]["services"][index]
    row["dependency_states"][0]["status"] = "stopped"          # dependency stopped since the scan
    result = validate(decision_for(finding, candidate, index), finding, scan, investigation)
    assert result["selected_action"] == "manual_review"
    assert "RpcSs is not running" in result["reason"]


def test_protected_service_is_never_started_whatever_the_ai_says():
    scan, finding, candidate, investigation, index = context()
    with patch.object(config, "SERVICE_START_DENYLIST", ("Themes",)):     # becomes protected
        result = validate(decision_for(finding, candidate, index), finding, scan, investigation)
    assert result["selected_action"] == "manual_review"
    assert "Protected service" in result["reason"]


def test_recent_start_type_change_blocks():
    event = {"source": "Service Control Manager", "event_id": 7040, "severity": "Information",
             "timestamp": "unknown",
             "message": "The start type of the Themes service was changed from auto start to demand start."}
    scan, finding, candidate, investigation, index = context()
    # The validator re-checks the change events in the investigation evidence itself.
    investigation["result"]["services"][index]["start_type_change_events"] = [event]
    result = validate(decision_for(finding, candidate, index), finding, scan, investigation)
    assert result["selected_action"] == "manual_review"
    assert "startup type was changed recently" in result["reason"]
    services = [rec("RpcSs", "running"), rec("Themes", dependencies=["RpcSs"])]
    # The scan itself already refuses a candidate when the change event is present.
    scan = scan_of(services, [event])
    assert not any(item["target_process"] == "Themes" for item in scan["ai_gated_candidates"])


def test_cooldown_and_admin_are_enforced():
    scan, finding, candidate, investigation, index = context()
    decision = decision_for(finding, candidate, index)
    assert "Administrator" in validate(decision, finding, scan, investigation, admin=False)["reason"]
    os_recovery_cooldown.record("start_windows_service", "Themes")
    assert "cooldown" in validate(decision, finding, scan, investigation)["reason"]


def test_ai_cannot_target_another_service_or_invent_a_candidate():
    scan, finding, candidate, investigation, index = context()
    wrong_target = decision_for(finding, candidate, index, target={"service_name": "RpcSs"})
    assert validate(wrong_target, finding, scan, investigation)["selected_action"] == "manual_review"
    invented = decision_for(finding, candidate, index, candidate_id="invented")
    assert "candidate" in validate(invented, finding, scan, investigation)["reason"]


def test_without_the_gated_candidate_the_start_is_rejected():
    scan, finding, candidate, investigation, index = context()
    system_data = {"os_findings": [finding], "os_proposals": scan["proposals"]}   # no gated list
    with patch("healing.os_service_healing._is_administrator", return_value=True):
        result = agent_controller.validate_os_decision(
            decision_for(finding, candidate, index), system_data,
            [{"tool": "investigate_service_inventory", "result": investigation}])
    assert result["selected_action"] == "manual_review"


# --------------------------------------------- leave alone / manual review
def test_leave_alone_and_manual_review_keep_the_evaluation():
    scan, finding, candidate, investigation, index = context()
    leave = decision_for(finding, candidate, index, selected_action="no_action", candidate_id=None,
                         repair_required=False, target={},
                         service_evaluation=evaluation(recommendation="leave_alone",
                                                       expected_state="stopped_when_idle"))
    result = validate(leave, finding, scan, investigation)
    assert result["selected_action"] == "no_action"
    assert result["service_evaluation"]["recommendation"] == "leave_alone"
    manual = decision_for(finding, candidate, index, selected_action="manual_review", candidate_id=None,
                          repair_required=False, target={},
                          manual_review={"required": True, "recommendation": "Check it."},
                          service_evaluation=evaluation(recommendation="manual_review",
                                                        core_or_security_critical=True))
    result = validate(manual, finding, scan, investigation)
    assert result["selected_action"] == "manual_review"
    assert result["service_evaluation"]["core_or_security_critical"] is True


# ------------------------------------------------------- tool and prompt
def test_inventory_tool_gives_the_ai_python_limits_and_change_events():
    _, _, _, investigation, index = context()
    row = investigation["result"]["services"][index]
    assert row["python_start_policy"]["eligible_for_ai_start"] is True
    assert row["start_type_change_events"] == []
    assert row["dependency_states"] == [{"name": "RpcSs", "status": "running", "start_type": "automatic"}]


def _ai_reply(decision):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(
        {"decisions": [decision]})))])


def test_prompt_asks_for_a_per_service_evaluation_and_marks_gated_candidates():
    scan, finding, candidate, investigation, index = context()
    fake = MagicMock()
    fake.chat.completions.create.return_value = _ai_reply(decision_for(finding, candidate, index))
    system_data = {"os_findings": [finding], "os_proposals": scan["proposals"] + scan["ai_gated_candidates"]}
    with patch.object(agent_controller, "client", fake), \
            patch("healing.os_service_healing._is_administrator", return_value=True), \
            patch("healing.os_service_healing.start_approved_service") as start:
        results = agent_controller.decide_os_healing_actions(
            system_data, [{"tool": "investigate_service_inventory", "result": investigation}])
    start.assert_not_called()
    prompt = fake.chat.completions.create.call_args.kwargs["messages"][-1]["content"]
    assert "service_evaluation" in prompt and "core_or_security_critical" in prompt
    assert '"requires_your_service_evaluation": true' in prompt
    assert results[0]["selected_action"] == "start_windows_service"


def test_ai_outage_means_manual_review():
    scan, finding, _, _, _ = context()
    with patch.object(agent_controller, "client", None):
        results = agent_controller.decide_os_healing_actions(
            {"os_findings": [finding], "os_proposals": scan["ai_gated_candidates"]}, [])
    assert results[0]["selected_action"] == "manual_review" and results[0]["ai_unavailable"] is True


def test_dashboard_investigation_passes_gated_candidates_to_the_ai():
    scan, finding, candidate, investigation, index = context()
    seen = {}

    def fake_decide(domain, system_data, investigations, on_ai_failure):
        seen["candidates"] = system_data["os_proposals"]
        return {"decisions": []}

    with patch("agent.decision_engine.decide", side_effect=fake_decide):
        os_repairs.investigate_os_finding(scan, finding)
    assert [item["proposal_id"] for item in seen["candidates"]] == [candidate["proposal_id"]]


def test_validated_ai_start_can_be_prepared_for_approval():
    scan, finding, candidate, investigation, index = context()
    decision = decision_for(finding, candidate, index)
    with patch("healing.os_service_healing._is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, decision, [{"tool": "investigate_service_inventory", "result": investigation}],
            agent_controller._os_finding_id(finding), candidate["proposal_id"])
    assert prepared["status"] == "ready"
    assert prepared["approval_request"]["target_process"] == "Themes"
    assert prepared["approval_request"].get("approved") is not True      # you still approve
