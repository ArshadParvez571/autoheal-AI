"""Mocked tests for service startup restore, Winsock reset and WMI salvage
(extended OS repairs 7-9/10). No real service, socket catalog or WMI change.
"""

import errno
import subprocess
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import os_stack_diagnosis as stack
from healing import (
    auto_repair, os_command, os_network_stack_healing as winsock, os_recovery_cooldown,
    os_service_config_healing as svc, os_wmi_healing as wmi,
)
from healing.outcome_analysis import analyze_outcome
from healing.repair_approval import build_approval_request
from healing.repair_registry import TARGET_NONE, TARGET_SERVICE, get_capability

SVC, WINSOCK, WMI = "restore_service_startup_type", "reset_winsock", "repair_wmi_repository"
ROOT = r"C:\FakeWindows"


def approved(action, service=None):
    return {**build_approval_request(action, target_process=service), "approved": True}


class Runner:
    def __init__(self, outputs=()):
        self.outputs = list(outputs)
        self.calls = []

    def __call__(self, argv, timeout=60):
        self.calls.append(list(argv))
        item = self.outputs.pop(0) if self.outputs else (0, "")
        if isinstance(item, Exception):
            raise item
        code, text = item
        return {"returncode": code, "stdout": text, "stderr": ""}


@pytest.fixture(autouse=True)
def safe(monkeypatch):
    monkeypatch.setattr(os_command, "run_fixed", lambda *a, **k: pytest.fail("real command attempted"))
    monkeypatch.setattr(os_command, "system_root", lambda: ROOT)
    for name in ("OS_ALLOW_SERVICE_STARTUP_RESTORE", "OS_ALLOW_WINSOCK_RESET", "OS_ALLOW_WMI_REPAIR"):
        monkeypatch.setattr(config, name, True)
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


# ---- service startup restore ---------------------------------------------------------------

@pytest.fixture
def service(monkeypatch):
    state = {"start_type": "disabled"}
    runner = Runner()

    def run(argv, timeout=30):
        result = runner(argv, timeout)
        if result["returncode"] == 0 and state.get("apply", True):
            state["start_type"] = {"demand": "manual", "auto": "automatic"}[argv[-1]]
        return result
    monkeypatch.setattr(svc, "_start_type", lambda name: state["start_type"])
    monkeypatch.setattr(svc, "_run", run)
    return state, runner


def restore(name="wuauserv", approval="auto", admin=True):
    approval = approved(SVC, name) if approval == "auto" else approval
    return svc.restore_service_startup_type(name, approval=approval, is_administrator=lambda: admin)


@pytest.mark.parametrize("finding, expected", [
    ({"category": "Windows service", "target": "wuauserv", "start_type": "Disabled"}, True),
    ({"category": "Windows service", "target": "Audiosrv", "start_type": "disabled"}, True),
    ({"category": "Windows service", "target": "wuauserv", "start_type": "Manual"}, False),
    ({"category": "Windows service", "target": "WinDefend", "start_type": "Disabled"}, False),
    ({"category": "Windows service", "target": "MpsSvc", "start_type": "Disabled"}, False),
    ({"category": "Device", "target": "wuauserv", "start_type": "Disabled"}, False),
    (None, False),
])
def test_startup_restore_policy(finding, expected):
    assert svc.startup_restore_is_justified(finding) is expected


def test_startup_defaults_stay_inside_existing_allowlist():
    from healing.os_service_healing import ALLOWED_SERVICE_NAMES
    assert set(svc.DEFAULT_START_TYPES) <= set(ALLOWED_SERVICE_NAMES)
    assert all(value[0] in {"demand", "auto"} for value in svc.DEFAULT_START_TYPES.values())


def test_service_restore_success_does_not_start_service(service):
    state, runner = service
    result = restore("wuauserv")
    assert runner.calls == [["sc.exe", "config", "wuauserv", "start=", "demand"]]
    assert result["status"] == "completed" and "not started" in result["reason"]
    assert state["start_type"] == "manual"
    assert analyze_outcome(SVC, result)["outcome"] == "resolved"


def test_service_restore_uses_automatic_for_audio(service):
    _, runner = service
    assert restore("Audiosrv")["status"] == "completed"
    assert runner.calls[0][-1] == "auto"


@pytest.mark.parametrize("name", ["WinDefend", "MpsSvc", "wuauserv start= auto", "", None])
def test_service_restore_rejects_other_services(service, name):
    _, runner = service
    assert restore(name, approval=approved(SVC, "wuauserv"))["status"] == "blocked"
    assert runner.calls == []


def test_service_restore_needs_exact_approval_admin_switch(service, monkeypatch):
    _, runner = service
    assert restore(approval=None)["status"] == "awaiting_approval"
    assert restore("wuauserv", approval=approved(SVC, "BITS"))["status"] == "awaiting_approval"
    assert restore("wuauserv", approval=approved("start_windows_service", "wuauserv"))["status"] == "awaiting_approval"
    assert restore(admin=False)["status"] == "blocked"
    monkeypatch.setattr(config, "OS_ALLOW_SERVICE_STARTUP_RESTORE", False)
    assert restore()["status"] == "blocked"
    assert runner.calls == []


@pytest.mark.parametrize("current, status", [("manual", "already_healthy"), ("automatic", "blocked")])
def test_service_restore_never_overrides_custom_types(service, current, status):
    state, runner = service
    state["start_type"] = current
    assert restore("wuauserv")["status"] == status and runner.calls == []


def test_service_restore_policy_override_is_reported(service):
    state, _ = service
    state["apply"] = False                     # e.g. Group Policy keeps it disabled
    assert restore()["status"] == "verification_failed"


def test_service_restore_command_failure(service):
    _, runner = service
    runner.outputs = [(5, "Access is denied.")]
    assert restore()["status"] == "failed"


# ---- Winsock --------------------------------------------------------------------------------

def test_loopback_failure_is_reported_not_raised(monkeypatch):
    def broken(*args, **kwargs):
        error = OSError(errno.EIO, "provider failed")
        error.winerror = 10106
        raise error
    monkeypatch.setattr(stack.socket, "socket", broken)
    result = stack.loopback_self_test()
    assert result["loopback_ok"] is False and result["winsock_error"] == 10106


@pytest.mark.parametrize("test, expected", [
    ({"loopback_ok": False, "winsock_error": 10106}, True),
    ({"loopback_ok": False, "winsock_error": 10104}, True),
    ({"loopback_ok": False, "winsock_error": 10055}, False),     # port exhaustion: reset won't help
    ({"loopback_ok": False, "winsock_error": None}, False),
    ({"loopback_ok": True}, None), ({}, None), (None, None),
])
def test_winsock_policy(test, expected):
    finding = stack.diagnose_network_stack(test)
    if expected is None:
        assert finding is None
    else:
        assert stack.winsock_reset_is_justified(finding) is expected


def run_winsock(monkeypatch, self_test, outputs=((0, "Successfully reset the Winsock Catalog."),),
                approval="auto", admin=True):
    runner = Runner(outputs)
    monkeypatch.setattr(winsock, "_self_test", lambda: self_test)
    monkeypatch.setattr(winsock, "_run", runner)
    approval = approved(WINSOCK) if approval == "auto" else approval
    return winsock.reset_winsock(None, approval=approval, is_administrator=lambda: admin), runner


def test_winsock_reset_is_pending_restart(monkeypatch):
    result, runner = run_winsock(monkeypatch, {"loopback_ok": False, "winsock_error": 10106})
    assert runner.calls == [[ROOT + r"\System32\netsh.exe", "winsock", "reset"]]
    assert result["status"] == "pending_restart"
    assert analyze_outcome(WINSOCK, result)["outcome"] == "pending_restart"


def test_winsock_never_resets_ip_configuration(monkeypatch):
    _, runner = run_winsock(monkeypatch, {"loopback_ok": False, "winsock_error": 10106})
    flat = " ".join(" ".join(call) for call in runner.calls).lower()
    assert "int ip reset" not in flat and "shutdown" not in flat


@pytest.mark.parametrize("self_test, status", [
    ({"loopback_ok": True}, "already_healthy"),
    ({"loopback_ok": False, "winsock_error": 10055}, "blocked"),
])
def test_winsock_live_precheck(monkeypatch, self_test, status):
    result, runner = run_winsock(monkeypatch, self_test)
    assert result["status"] == status and runner.calls == []


def test_winsock_requires_approval_and_admin(monkeypatch):
    bad = {"loopback_ok": False, "winsock_error": 10106}
    assert run_winsock(monkeypatch, bad, approval=None)[0]["status"] == "awaiting_approval"
    assert run_winsock(monkeypatch, bad, admin=False)[0]["status"] == "blocked"


def test_winsock_failure_not_claimed(monkeypatch):
    result, _ = run_winsock(monkeypatch, {"loopback_ok": False, "winsock_error": 10106},
                            outputs=[(1, "Access denied")])
    assert result["status"] == "failed"
    os_recovery_cooldown.clear()
    result, _ = run_winsock(monkeypatch, {"loopback_ok": False, "winsock_error": 10106},
                            outputs=[subprocess.TimeoutExpired("netsh", 120)])
    assert result["status"] == "failed" and "timed out" in result["reason"]


# ---- WMI ------------------------------------------------------------------------------------

def run_wmi(monkeypatch, outputs, approval="auto", admin=True):
    runner = Runner(outputs)
    monkeypatch.setattr(wmi, "_run", runner)
    approval = approved(WMI) if approval == "auto" else approval
    return wmi.repair_wmi_repository(None, approval=approval, is_administrator=lambda: admin), runner


CONSISTENT = (0, "WMI repository is consistent")
INCONSISTENT = (0, "WMI repository is inconsistent")


def test_wmi_policy():
    assert stack.diagnose_wmi(["services: timeout"]) is None
    finding = stack.diagnose_wmi(["disk_health: Get-CimInstance : Invalid class (0x80041010)"])
    assert stack.wmi_repair_is_justified(finding)
    assert not stack.wmi_repair_is_justified({"category": "WMI", "target": "WMI repository", "wmi_errors": []})


def test_wmi_salvage_verified(monkeypatch):
    result, runner = run_wmi(monkeypatch, [INCONSISTENT, (0, "WMI repository has been salvaged"), CONSISTENT])
    wbem = ROOT + r"\System32\wbem\winmgmt.exe"
    assert runner.calls == [[wbem, "/verifyrepository"], [wbem, "/salvagerepository"], [wbem, "/verifyrepository"]]
    assert result["status"] == "completed"


def test_wmi_never_resets_repository(monkeypatch):
    with pytest.raises(os_command.CommandRejected):
        wmi._command("/resetrepository")
    _, runner = run_wmi(monkeypatch, [INCONSISTENT, (0, "WMI repository has been salvaged"), CONSISTENT])
    assert not any("/resetrepository" in call for call in runner.calls)


@pytest.mark.parametrize("first, status", [(CONSISTENT, "already_healthy"), ((0, "?"), "blocked")])
def test_wmi_precheck(monkeypatch, first, status):
    result, runner = run_wmi(monkeypatch, [first])
    assert result["status"] == status and len(runner.calls) == 1


def test_wmi_failure_and_unverified(monkeypatch):
    assert run_wmi(monkeypatch, [INCONSISTENT, (1, "error")])[0]["status"] == "failed"
    os_recovery_cooldown.clear()
    result, _ = run_wmi(monkeypatch, [INCONSISTENT, (0, "WMI repository has been salvaged"), INCONSISTENT])
    assert result["status"] == "verification_failed"


def test_wmi_requires_approval_and_admin(monkeypatch):
    assert run_wmi(monkeypatch, [], approval=None)[0]["status"] == "awaiting_approval"
    assert run_wmi(monkeypatch, [], admin=False)[0]["status"] == "blocked"


# ---- registry / routing / scan / validator ----------------------------------------------------

def test_registry_entries():
    assert get_capability(SVC).target_kind == TARGET_SERVICE
    assert get_capability(WINSOCK).target_kind == TARGET_NONE and get_capability(WINSOCK).risk_level == "high"
    assert get_capability(WMI).target_kind == TARGET_NONE
    for action in (SVC, WINSOCK, WMI):
        assert get_capability(action).requires_admin and action in agent_controller.OS_DECISION_ACTIONS


@pytest.mark.parametrize("action, module, healer, service", [
    (SVC, svc, "restore_service_startup_type", "wuauserv"),
    (WINSOCK, winsock, "reset_winsock", None),
    (WMI, wmi, "repair_wmi_repository", None),
])
@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_routing(action, module, healer, service):
    with patch.object(module, healer, return_value={"status": "completed"}) as mocked:
        assert auto_repair.execute_auto_repair(action, {}, target_process=service)["status"] == "awaiting_approval"
        approval = approved(action, service)
        assert auto_repair.execute_auto_repair(action, {}, target_process=service,
                                               approval=approval) == {"status": "completed"}
    mocked.assert_called_once_with(service, approval=approval)


def scan_with(services=(), errors=(), network_stack=None):
    report = {"services": {"services": list(services)}, "errors": list(errors)}
    if network_stack is not None:
        report["network_stack"] = network_stack
    return os_repairs.collect_os_repair_scan(report)


def test_scan_proposals_for_all_three():
    scan = scan_with(
        services=[{"name": "BITS", "display_name": "BITS", "status": "Stopped", "healthy": True,
                   "start_type": "Disabled"}],
        errors=["restore_health: Invalid namespace (0x8004100E)"],
        network_stack={"loopback_ok": False, "winsock_error": 10106, "error": "OSError"})
    by_action = {item["selected_action"]: item for item in scan["proposals"]}
    assert set(by_action) == {SVC, WINSOCK, WMI}
    assert by_action[SVC]["target_process"] == "BITS"
    assigned = os_repairs.assign_os_proposals(scan["issues"], scan["proposals"])
    assert {proposal["selected_action"] for proposal in assigned.values()} == {SVC, WINSOCK, WMI}
    labels = {os_repairs.os_repair_action_label(item) for item in scan["proposals"]}
    assert labels == {"Restore BITS Startup Type", "Reset Winsock Catalog", "Repair WMI Repository"}


def test_scan_without_evidence_has_no_proposals():
    scan = scan_with(services=[{"name": "WinDefend", "status": "Stopped", "healthy": True,
                                "start_type": "Disabled"}],
                     errors=["services: timeout"], network_stack={"loopback_ok": True})
    assert scan["proposals"] == []


def test_validator_service_target_must_match():
    scan = scan_with(services=[{"name": "BITS", "status": "Stopped", "healthy": True, "start_type": "Disabled"}])
    issue = next(item for item in scan["issues"] if item.get("target") == "BITS")

    def decide(target):
        decision = {
            "issue_id": agent_controller._os_finding_id(issue), "diagnosis": "BITS is disabled.",
            "supporting_evidence": [{"tool": "investigate_windows_services", "path": "/services/0/service/name"}],
            "possible_causes": [], "unknowns": [], "repair_required": True, "selected_action": SVC,
            "target": target, "parameters": {}, "reason": "Restore default.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""},
            # The AI must name the Python-built candidate it chose (candidate_id).
            "candidate_id": next(item["proposal_id"] for item in scan["proposals"]
                                 if item["selected_action"] == SVC)}
        investigations = [{"tool": "investigate_windows_services",
                           "result": {"services": [{"service": {"name": "BITS"}}]}}]
        with patch("healing.os_command.is_administrator", new=lambda: True):
            return agent_controller.validate_os_decision(
                decision, {"os_findings": [issue], "os_proposals": scan["proposals"]}, investigations)
    good = decide({"service_name": "BITS"})
    assert good["selected_action"] == SVC and good["target_process"] == "BITS"
    for target in ({}, {"service_name": "wuauserv"}, {"service_name": "BITS", "start": "auto"}):
        assert decide(target)["selected_action"] == "manual_review"
