"""Phase B: Python-built start candidates that only an AI decision can turn into a repair.

Synthetic reports only: nothing queries Windows, runs sc.exe or starts a service.
"""

from unittest.mock import patch

import pytest

import config
from dashboard import approval_dispatch, os_repairs
from diagnosis import service_state_classifier as clf
from healing import os_recovery_cooldown, os_service_healing

SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
VENDOR = '"C:\\Program Files\\Vendor\\svc.exe"'


def rec(name, status="stopped", start_type="automatic", *, trigger=False, exit_code=0, path=SVCHOST,
        dependencies=(), dependents=(), monitored=False, **extra):
    record = {
        "name": name, "display_name": name, "status": status, "start_type": start_type,
        "start_type_detail": start_type, "trigger_start": trigger, "delayed_start": False,
        "win32_exit_code": exit_code, "exit_code_meaning": "meaning.", "binary_path": path,
        "service_type": "Share Process", "dependencies": list(dependencies), "dependency_groups": [],
        "dependents": list(dependents),
        "last_exit_code_nonzero": (exit_code not in (0, 1077)) if status == "stopped" else None,
        "monitored_by_autoheal": monitored, "access_denied": False, "errors": [],
    }
    record.update(extra)
    return record


def scan_of(services):
    return os_repairs.collect_os_repair_scan(report={
        "services": {"services": []}, "event_logs": {"events": []},
        "service_inventory": {"read_only": True, "services": list(services), "errors": []}})


def gated(scan):
    return {item["target_process"]: item for item in scan["ai_gated_candidates"]}


def finding(scan, name):
    return next(item for item in scan["issues"]
                if item["category"] == clf.INVENTORY_FINDING_CATEGORY and item["target"] == name)


@pytest.fixture(autouse=True)
def clean_state():
    os_recovery_cooldown.clear()
    os_repairs.clear_service_running_history()
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):
        yield
    os_recovery_cooldown.clear()


PC = [
    rec("RpcSs", "running"),
    rec("Themes", dependencies=["RpcSs"]),                              # stopped, no history -> gated
    rec("MapsBroker", exit_code=50),                                    # unexpectedly stopped -> gated
    rec("Dhcp", exit_code=1067),                                        # protected
    rec("VendorSvc", exit_code=1067, path=VENDOR),                      # third-party
    rec("Spooler", start_type="manual"),                                # idle demand start
    rec("StiSvc", trigger=True),                                        # trigger start
    rec("Child", dependencies=["Base"]), rec("Base", start_type="manual"),   # dependency stopped
    rec("CDPUserSvc_4243d"),                                            # per-user copy
    rec("Locked", status=None, start_type=None, trigger=None, access_denied=True),
]


# -------------------------------------------------------------- candidates
def test_only_floor_eligible_services_become_ai_gated_candidates():
    assert set(gated(scan_of(PC))) == {"Themes", "MapsBroker"}


def test_gated_candidates_are_never_rule_based_proposals():
    scan = scan_of(PC)
    assert scan["proposals"] == []
    for candidate in scan["ai_gated_candidates"]:
        assert candidate["requires_ai_decision"] is True
        assert candidate["candidate_source"] == "python_policy"
        assert candidate["selected_action"] == "start_windows_service"
        assert candidate["proposal_id"] == os_service_healing.build_service_approval(
            candidate["target_process"])["approval_id"]
        assert candidate["approval_request"].get("approved") is not True   # never pre-approved


def test_gated_findings_show_needs_ai_evaluation():
    scan = scan_of(PC)
    themes = finding(scan, "Themes")
    assert themes["decision_state"] == "needs_ai_evaluation"
    assert themes["start_policy"]["eligible"] is True
    register = os_repairs.build_unified_issue_register(scan)
    bucket = next(item["finding_bucket"] for item in register if item["affected_component"] == "Themes")
    assert bucket == "manual_recovery"            # not repairable until the AI decides


@pytest.mark.parametrize("name, text", [
    ("Dhcp", "Protected service"),
    ("VendorSvc", "Third-party"),
    ("Child", "Base is not running"),
    ("CDPUserSvc_4243d", "Per-user"),
    ("Locked", "Access was denied"),
])
def test_blocked_services_explain_why(name, text):
    item = finding(scan_of(PC), name)
    assert item.get("decision_state") != "needs_ai_evaluation"
    assert item["start_policy"]["eligible"] is False
    assert text in " ".join(item["start_policy"]["blocked_reasons"])


def test_idle_and_trigger_services_get_no_finding_or_candidate():
    scan = scan_of(PC)
    names = {item["target"] for item in scan["issues"] if item["category"] == clf.INVENTORY_FINDING_CATEGORY}
    assert not {"Spooler", "StiSvc", "RpcSs", "Base"} & names
    assert not {"Spooler", "StiSvc", "Base"} & set(gated(scan))


def test_cooldown_blocks_a_gated_candidate():
    os_recovery_cooldown.record("start_windows_service", "Themes")
    scan = scan_of(PC)
    assert "Themes" not in gated(scan)
    assert "cooldown" in finding(scan, "Themes")["manual_reason"]


def test_monitored_services_never_become_gated_candidates():
    assert gated(scan_of([rec("Audiosrv", monitored=True)])) == {}


def test_extra_list_keeps_its_rule_based_proposal_and_is_not_gated():
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ("Themes",)):
        scan_of([rec("Themes", "running")])
        scan = scan_of([rec("Themes")])
    assert [item["target_process"] for item in scan["proposals"]] == ["Themes"]
    assert scan["ai_gated_candidates"] == []


def test_missing_inventory_gives_no_candidates():
    scan = os_repairs.collect_os_repair_scan(report={"services": {"services": []}})
    assert scan["ai_gated_candidates"] == []


# ---------------------------------------------- rule-based paths refuse them
def test_dispatcher_refuses_a_gated_candidate_even_with_approval():
    candidate = gated(scan_of(PC))["Themes"]
    approval = {**candidate["approval_request"], "approved": True}
    with patch("healing.auto_repair.execute_auto_repair") as execute, \
            patch.object(os_service_healing, "start_approved_service") as start:
        result = approval_dispatch.dispatch_approved_repair(candidate, {}, approval, "OS")
    assert result["status"] == "blocked" and result["execution_attempted"] is False
    assert "AI recommendation" in result["reason"]
    execute.assert_not_called()
    start.assert_not_called()


def test_executor_still_refuses_services_outside_its_lists():
    approval = {**os_service_healing.build_service_approval("Themes"), "approved": True}
    calls = []
    result = os_service_healing.start_approved_service(
        "Themes", approval, is_administrator=lambda: True,
        command_runner=lambda *args, **kwargs: calls.append(args))
    assert result["status"] == "blocked" and calls == []


def test_ai_validator_cannot_use_a_gated_candidate_yet():
    from agent import agent_controller
    scan = scan_of(PC)
    item = finding(scan, "Themes")
    candidate = gated(scan)["Themes"]
    decision = {
        "issue_id": agent_controller._os_finding_id(item), "diagnosis": "Stopped.",
        "supporting_evidence": [{"tool": "investigate_service_inventory", "path": "/services/0/service/name"}],
        "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "candidate_id": candidate["proposal_id"],
        "target": {"service_name": "Themes"}, "parameters": {}, "reason": "Start it.",
        "confidence": "high", "manual_review": {"required": False, "recommendation": ""}}
    with patch("healing.os_service_healing._is_administrator", return_value=True):
        result = agent_controller.validate_os_decision(
            decision, {"os_findings": [item], "os_proposals": scan["proposals"]}, [])
    assert result["selected_action"] == "manual_review"
