"""Phase 3 + 4: AI visibility of the service inventory and approved starts for
services you add to config.SERVICE_START_EXTRA_ALLOWLIST.

Everything is mocked: no Windows query, no sc.exe, no real service is started.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import service_state_classifier as clf
from healing import auto_repair, os_recovery_cooldown, os_service_healing as svc_heal

SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"


def rec(name, status="stopped", start_type="automatic", *, trigger=False, exit_code=0,
        monitored=False, **extra):
    record = {
        "name": name, "display_name": name, "status": status, "start_type": start_type,
        "start_type_detail": start_type, "trigger_start": trigger, "delayed_start": False,
        "win32_exit_code": exit_code, "service_specific_exit_code": 0, "exit_code_meaning": "meaning.",
        "binary_path": SVCHOST, "service_type": "Share Process", "dependencies": [], "dependents": [],
        "dependency_groups": [], "service_account": "LocalSystem",
        "last_exit_code_nonzero": (exit_code not in (0, 1077)) if status == "stopped" else None,
        "monitored_by_autoheal": monitored, "access_denied": False, "errors": [],
    }
    record.update(extra)
    return record


def report(services, events=()):
    return {"services": {"services": []}, "event_logs": {"events": list(events)},
            "service_inventory": {"read_only": True, "services": list(services), "errors": [],
                                  "sources": {}, "collected_at": "2026-12-07T12:00:00"}}


@pytest.fixture(autouse=True)
def clean_state():
    os_recovery_cooldown.clear()
    os_repairs.clear_service_running_history()
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ("Themes",)):
        yield
    os_recovery_cooldown.clear()


def themes_scan(*others, seen_running=True, events=()):
    if seen_running:
        os_repairs.collect_os_repair_scan(report=report([rec("Themes", "running")]))
    return os_repairs.collect_os_repair_scan(report=report([rec("Themes"), *others], events))


def finding_for(scan, name="Themes"):
    return next(item for item in scan["issues"]
                if item["category"] == clf.INVENTORY_FINDING_CATEGORY and item["target"] == name)


# ------------------------------------------------------------- start policy
def test_extra_list_is_empty_by_default_and_built_ins_are_unchanged():
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):
        assert svc_heal.extra_service_names() == set()
        assert not svc_heal.service_start_allowed("Themes")
    assert svc_heal.ALLOWED_SERVICE_NAMES == frozenset({"wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time"})
    assert all(svc_heal.service_start_allowed(name) for name in svc_heal.ALLOWED_SERVICE_NAMES)


def test_shipped_config_adds_no_services():
    from pathlib import Path
    source = Path(config.__file__).read_text(encoding="utf-8")
    lines = [line.strip() for line in source.splitlines()]
    assert "SERVICE_START_EXTRA_ALLOWLIST = ()" in lines


@pytest.mark.parametrize("listed", ["RpcSs", "rpcss", "WinDefend", "EventLog", "MpsSvc", "TrustedInstaller"])
def test_denylist_always_wins(listed):
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", (listed,)):
        assert not svc_heal.service_start_allowed(listed)
        assert svc_heal.extra_service_names() == set()


@pytest.mark.parametrize("value", [("bad\\name",), ("a b",), ('x"y',), ("a;b",), (None, 5), 42])
def test_malformed_config_entries_are_ignored(value):
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", value):
        assert svc_heal.extra_service_names() == set()


def test_single_string_and_case_insensitive_names():
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", "themes"):
        assert svc_heal.is_extra_service("Themes") and svc_heal.service_start_allowed("Themes")


def _classified(record, kind=clf.UNEXPECTEDLY_STOPPED, confidence="medium"):
    return {"name": record["name"], "classification": kind, "confidence": confidence}


@pytest.mark.parametrize("change, kind, confidence", [
    ({}, clf.UNKNOWN, "low"),
    ({}, clf.IDLE_DEMAND_OR_TRIGGER, "high"),
    ({}, clf.UNEXPECTEDLY_STOPPED, "low"),
    ({"status": "running"}, clf.UNEXPECTEDLY_STOPPED, "medium"),
    ({"start_type": "manual"}, clf.UNEXPECTEDLY_STOPPED, "medium"),
    ({"start_type": "disabled"}, clf.UNEXPECTEDLY_STOPPED, "medium"),
    ({"trigger_start": True}, clf.UNEXPECTEDLY_STOPPED, "medium"),
    ({"trigger_start": None}, clf.UNEXPECTEDLY_STOPPED, "medium"),
    ({"name": "Spooler"}, clf.UNEXPECTEDLY_STOPPED, "medium"),       # not in the extra list
])
def test_inventory_eligibility_rejects_weak_or_wrong_evidence(change, kind, confidence):
    record = {**rec("Themes"), **change}
    item = _classified(rec("Themes") if "name" not in change else record, kind, confidence)
    assert not svc_heal.inventory_service_start_is_justified(record, item)


def test_inventory_eligibility_positive_and_missing_inputs():
    record = rec("Themes")
    assert svc_heal.inventory_service_start_is_justified(record, _classified(record))
    assert not svc_heal.inventory_service_start_is_justified(record, None)
    assert not svc_heal.inventory_service_start_is_justified(None, _classified(record))
    other = {**_classified(record), "name": "Other"}
    assert not svc_heal.inventory_service_start_is_justified(record, other)


# --------------------------------------------------------- scan proposals
def test_listed_unexpectedly_stopped_service_gets_an_approval_proposal():
    scan = themes_scan()
    proposal = next(item for item in scan["proposals"] if item["target_process"] == "Themes")
    assert proposal["selected_action"] == "start_windows_service"
    assert proposal["approval_request"]["target_process"] == "Themes"
    assert proposal["decision_source"] == "deterministic_rule"
    finding = finding_for(scan)
    assert finding["repairability"] == "approval_required"
    register = os_repairs.build_unified_issue_register(scan)
    bucket = next(item["finding_bucket"] for item in register if item["affected_component"] == "Themes")
    assert bucket == "repairable_active"


def test_unlisted_service_gets_no_rule_based_proposal():
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):
        scan = themes_scan(rec("VendorSvc", exit_code=1067, binary_path='"C:/Program Files/V/v.exe"'))
    assert scan["proposals"] == []
    assert finding_for(scan)["decision_state"] == "needs_ai_evaluation"       # AI must decide
    assert "SERVICE_START_EXTRA_ALLOWLIST" in finding_for(scan, "VendorSvc")["manual_reason"]


def test_no_proposal_without_running_history_or_with_cooldown():
    assert themes_scan(seen_running=False)["proposals"] == []
    os_recovery_cooldown.record("start_windows_service", "Themes")
    scan = themes_scan()
    assert scan["proposals"] == []
    assert "cooldown" in finding_for(scan)["manual_reason"]


def test_listed_but_denylisted_or_monitored_services_get_no_inventory_proposal():
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ("Themes", "gpsvc")):
        os_repairs.collect_os_repair_scan(report=report([rec("gpsvc", "running")]))
        scan = os_repairs.collect_os_repair_scan(report=report([rec("gpsvc"), rec("Audiosrv", monitored=True)]))
    assert scan["proposals"] == []


# ------------------------------------------------------------------ AI tool
def test_inventory_tool_returns_only_services_that_need_a_look():
    scan = themes_scan(rec("Spooler", start_type="manual"), rec("Locked", status=None, start_type=None))
    result = agent_controller.execute_investigation("investigate_service_inventory", {}, scan["report"])
    assert result["status"] == "completed"
    rows = result["result"]["services"]
    by_name = {row["service"]["name"]: row for row in rows}
    assert set(by_name) == {"Locked", "Themes"}
    themes = by_name["Themes"]
    assert themes["classification"]["classification"] == clf.UNEXPECTEDLY_STOPPED   # scan's own assessment
    assert themes["start_policy"] == {"in_your_extra_start_list": True, "start_allowed": True}
    assert "on purpose" in result["result"]["note"]


def test_inventory_tool_accepts_no_arguments():
    result = agent_controller.execute_investigation("investigate_service_inventory",
                                                    {"service": "Themes"}, {})
    assert result["status"] == "rejected"


def test_inventory_tool_classifies_itself_when_the_report_has_no_assessment():
    result = agent_controller.execute_investigation(
        "investigate_service_inventory", {}, report([rec("Themes", exit_code=1067)]))
    row = result["result"]["services"][0]
    assert row["classification"]["classification"] == clf.UNEXPECTEDLY_STOPPED


# ------------------------------------------------------- AI validation path
def _ai_context(scan=None, cite="/services/0/service/name"):
    scan = scan or themes_scan()
    finding = finding_for(scan)
    proposal = next(item for item in scan["proposals"] if item["target_process"] == "Themes")
    investigation = agent_controller.execute_investigation(
        "investigate_service_inventory", {}, scan["report"])
    decision = {
        "issue_id": agent_controller._os_finding_id(finding),
        "diagnosis": "Themes is an automatic Windows service that is stopped.",
        "supporting_evidence": [{"tool": "investigate_service_inventory", "path": cite}],
        "possible_causes": ["Stopped manually"], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "candidate_id": proposal["proposal_id"],
        "target": {"service_name": "Themes"}, "parameters": {}, "reason": "Start it.",
        "confidence": "medium", "manual_review": {"required": False, "recommendation": ""}}
    system_data = {"os_findings": [finding], "os_proposals": scan["proposals"]}
    investigations = [{"tool": "investigate_service_inventory", "result": investigation}]
    return decision, system_data, investigations


def _validate(decision, system_data, investigations, admin=True):
    with patch("healing.os_service_healing._is_administrator", return_value=admin):
        return agent_controller.validate_os_decision(decision, system_data, investigations)


def test_ai_can_choose_the_python_built_start_with_the_exact_citation():
    result = _validate(*_ai_context())
    assert result["selected_action"] == "start_windows_service"
    assert result["target_process"] == "Themes"
    assert result["candidate_id"]


@pytest.mark.parametrize("cite", ["/services/0/service/status", "/services/0/classification/name", "/summary"])
def test_start_without_the_name_citation_is_rejected(cite):
    result = _validate(*_ai_context(cite=cite))
    assert result["selected_action"] == "manual_review"
    assert "/service/name" in result["reason"]


def test_ai_rejections_name_their_cause():
    decision, system_data, investigations = _ai_context()
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):      # removed after the scan
        assert "eligibility policy" in _validate(decision, system_data, investigations)["reason"]
    os_recovery_cooldown.record("start_windows_service", "Themes")
    assert "cooldown" in _validate(decision, system_data, investigations)["reason"]
    os_recovery_cooldown.clear()
    assert "Administrator" in _validate(decision, system_data, investigations, admin=False)["reason"]
    wrong = {**decision, "target": {"service_name": "Spooler"}}
    assert _validate(wrong, system_data, investigations)["selected_action"] == "manual_review"
    invented = {**decision, "candidate_id": "invented"}
    assert "candidate" in _validate(invented, system_data, investigations)["reason"]


def test_ai_cannot_start_without_the_inventory_investigation():
    decision, system_data, _ = _ai_context()
    result = _validate(decision, system_data, [])
    assert result["selected_action"] == "manual_review"


# ------------------------------------------------------------ execution
class FakeService:
    def __init__(self, states):
        self.states = list(states)

    def __call__(self, name):
        status, start_type = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return SimpleNamespace(as_dict=lambda: {"status": status, "start_type": start_type})


def _start(name, states, *, stability_seconds=0, approved=True):
    approval = {**svc_heal.build_service_approval(name), "approved": approved}
    runner_calls, sleeps = [], []
    result = svc_heal.start_approved_service(
        name, approval, is_administrator=lambda: True, service_get=FakeService(states),
        command_runner=lambda *args, **kwargs: runner_calls.append(args[0]) or SimpleNamespace(returncode=0),
        clock=lambda: 0.0, sleeper=sleeps.append, stability_seconds=stability_seconds)
    return result, runner_calls, sleeps


def test_listed_service_starts_and_must_stay_running():
    result, calls, sleeps = _start("Themes", [("stopped", "automatic"), ("stopped", "automatic"),
                                              ("running", "automatic"), ("running", "automatic")],
                                   stability_seconds=30)
    assert result["status"] == "completed" and result["stability_check"] == "passed"
    assert result["allowlist_source"] == "config_extra"
    assert calls == [["sc.exe", "start", "Themes"]] and 30 in sleeps


def test_service_that_stops_again_is_not_recovered():
    result, _, _ = _start("Themes", [("stopped", "automatic"), ("stopped", "automatic"),
                                     ("running", "automatic"), ("stopped", "automatic")])
    assert result["status"] == "verification_failed" and result["stability_check"] == "failed"
    assert result["verification_outcome"] == "failed"


def test_extra_list_service_must_be_automatic_at_execution():
    result, calls, _ = _start("Themes", [("stopped", "manual")])
    assert result["status"] == "blocked" and calls == []


@pytest.mark.parametrize("name", ["Spooler", "RpcSs"])
def test_unlisted_or_denied_services_are_blocked_before_anything_runs(name):
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ("Themes", "RpcSs")):
        result, calls, _ = _start(name, [("stopped", "automatic")])
    assert result["status"] == "blocked" and calls == []
    assert result["execution_attempted"] is False


def test_unapproved_start_waits_for_approval():
    result, calls, _ = _start("Themes", [("stopped", "automatic")], approved=False)
    assert result["status"] in {"awaiting_approval", "blocked"} and calls == []


def test_built_in_services_keep_their_existing_verification():
    result, _, sleeps = _start("BITS", [("stopped", "manual"), ("stopped", "manual"), ("running", "manual")],
                               stability_seconds=30)
    assert result["status"] == "completed" and "stability_check" not in result
    assert 30 not in sleeps and result["allowlist_source"] == "built_in"


def test_router_sends_an_approved_listed_start_through_the_safety_gate():
    approval = {**svc_heal.build_service_approval("Themes"), "approved": True}
    with patch.object(auto_repair.safety_gate, "execution_preflight", return_value={"passed": True}) as gate, \
            patch.object(auto_repair.os_service_healing, "start_approved_service",
                         return_value={"status": "completed"}) as start:
        result = auto_repair.execute_auto_repair("start_windows_service", {}, target_process="Themes",
                                                 approval=approval)
    gate.assert_called_once()
    start.assert_called_once_with("Themes", approval=approval)
    assert result["status"] == "completed"
