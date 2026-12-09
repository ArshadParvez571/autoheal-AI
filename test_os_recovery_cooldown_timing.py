"""OS recovery cooldown starts when a repair is attempted, not when proposed.

The cooldown is recorded by the service and device healers right before the
command runs, so every caller (dashboard rule path, dashboard AI path, console,
event-log dispatch) behaves the same. All commands and Windows queries are mocked.
"""

import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

from agent import agent_controller
from dashboard.approval_dispatch import dispatch_approved_repair
from dashboard.os_repairs import collect_os_repair_scan, execute_staged_os_ai_repair
from healing import event_log_healing, os_device_healing, os_recovery_cooldown, os_service_healing
from healing.repair_approval import build_approval_request


SERVICE = "BITS"
DEVICE = r"HID\VID_1234&PID_5678\7&MOCK&0&0000"


@pytest.fixture(autouse=True)
def clean_cooldowns():
    os_recovery_cooldown.clear()
    event_log_healing.clear_cooldowns()
    yield
    os_recovery_cooldown.clear()
    event_log_healing.clear_cooldowns()


def service_cooldown():
    return os_recovery_cooldown.active(os_service_healing.ACTION, SERVICE)


def device_cooldown():
    return os_recovery_cooldown.active(os_device_healing.ACTION, DEVICE)


def approved_service(accepted=True):
    return {**build_approval_request("start_windows_service", target_process=SERVICE),
            "approved": accepted}


def approved_device(accepted=True):
    return {**build_approval_request("rescan_windows_device", target_device=DEVICE),
            "approved": accepted}


class FakeService:
    def __init__(self, status="stopped", start_type="automatic"):
        self.status, self.start_type = status, start_type

    def as_dict(self):
        return {"status": self.status, "start_type": self.start_type}


def start_service(approval, *, status="stopped", start_type="automatic", admin=True,
                  returncode=0, command_error=None):
    service = FakeService(status, start_type)

    def runner(command, **kwargs):
        if command_error:
            raise command_error
        if returncode == 0:
            service.status = "running"
        return SimpleNamespace(returncode=returncode, stdout="", stderr="mock failure")

    runner = MagicMock(side_effect=runner)
    result = os_service_healing.start_approved_service(
        SERVICE, approval, is_administrator=lambda: admin, service_get=lambda name: service,
        command_runner=runner, timeout=0, sleeper=lambda _: None,
    )
    return result, runner


def recoverable_device(status="Error", code=43):
    return {"name": "USB Input Device", "device_class": "HIDClass", "status": status,
            "config_manager_error_code": code, "instance_id": DEVICE}


def rescan_device(approval, *, before=None, admin=True, rescan_error=None):
    before = before or recoverable_device()
    rescan = MagicMock(side_effect=rescan_error)
    snapshots = iter([before, before, recoverable_device("OK", 0)])
    result = os_device_healing.rescan_approved_device(
        DEVICE, approval, device_get=lambda _: next(snapshots), rescan=rescan,
        is_administrator=lambda: admin,
    )
    return result, rescan


# ---------------------------------------------------------------------------
# Service start: attempted -> cooldown, never attempted -> no cooldown
# ---------------------------------------------------------------------------

def test_successful_service_start_records_cooldown():
    result, runner = start_service(approved_service())
    assert result["status"] == "completed"
    runner.assert_called_once()
    assert service_cooldown()


@pytest.mark.parametrize("kwargs", [
    {"returncode": 1},                                          # sc.exe failed
    {"command_error": subprocess.TimeoutExpired("sc.exe", 20)},  # timed out
    {"command_error": OSError("boom")},                          # could not run
])
def test_failed_service_start_still_records_cooldown(kwargs):
    result, _ = start_service(approved_service(), **kwargs)
    assert result["execution_attempted"] is True
    assert result["status"] == "start_failed"
    assert service_cooldown()


@pytest.mark.parametrize("approval,kwargs,status", [
    (None, {}, "awaiting_approval"),                            # never approved
    (approved_service(accepted=False), {}, "awaiting_approval"),  # rejected approval
    (approved_service(), {"admin": False}, "blocked"),
    (approved_service(), {"status": "running"}, "already_running"),
    (approved_service(), {"start_type": "disabled"}, "blocked"),
])
def test_service_start_that_never_runs_records_no_cooldown(approval, kwargs, status):
    result, runner = start_service(approval, **kwargs)
    assert result["status"] == status
    assert result["execution_attempted"] is False
    runner.assert_not_called()
    assert not service_cooldown()


# ---------------------------------------------------------------------------
# Device rescan
# ---------------------------------------------------------------------------

def test_successful_device_rescan_records_cooldown():
    result, rescan = rescan_device(approved_device())
    assert result["status"] == "completed"
    rescan.assert_called_once()
    assert device_cooldown()


def test_failed_device_rescan_still_records_cooldown():
    result, _ = rescan_device(approved_device(), rescan_error=RuntimeError("pnputil failed"))
    assert result["status"] == "start_failed"
    assert device_cooldown()


@pytest.mark.parametrize("approval,kwargs", [
    (None, {}),
    (approved_device(accepted=False), {}),
    (approved_device(), {"admin": False}),
    (approved_device(), {"before": recoverable_device("OK", 0)}),   # already healthy
    (approved_device(), {"before": recoverable_device(code=28)}),   # not recoverable
])
def test_device_rescan_that_never_runs_records_no_cooldown(approval, kwargs):
    result, rescan = rescan_device(approval, **kwargs)
    assert result["execution_attempted"] is False
    rescan.assert_not_called()
    assert not device_cooldown()


# ---------------------------------------------------------------------------
# Proposals and display never start a cooldown
# ---------------------------------------------------------------------------

def _scan(service):
    return collect_os_repair_scan({
        "services": {"services": [service]},
        "device_health": {"devices": [recoverable_device()]},
        "event_logs": {"events": []},
        "restart": {"restart_required": False, "history": {"status": "no_restart_history"}},
        "errors": [],
    })


ELIGIBLE = {"name": SERVICE, "display_name": SERVICE, "status": "Stopped", "healthy": False,
            "start_type": "automatic", "state_expectation": "should_run"}


def test_dashboard_scan_proposes_without_starting_a_cooldown():
    first, second = _scan(dict(ELIGIBLE)), _scan(dict(ELIGIBLE))
    for scan in (first, second):
        actions = {p["selected_action"] for p in scan["proposals"]}
        assert {"start_windows_service", "rescan_windows_device"} <= actions
    assert not service_cooldown()
    assert not device_cooldown()


def test_console_proposals_repeat_until_a_repair_is_attempted():
    summary = agent_controller.summarize_system_health_report({
        "services": {"services": [dict(ELIGIBLE)]},
        "device_health": {"devices": [recoverable_device()],
                          "summary": {"device_count": 1, "error_count": 1}},
    })
    response = Mock()
    response.choices = [Mock(message=Mock(content='{"decisions": []}'))]

    def actions():
        with patch.object(agent_controller, "client") as client:
            client.chat.completions.create.return_value = response
            return {d.get("selected_action") for d in
                    agent_controller.decide_healing_actions({"system_health_report": summary}, [])}

    assert {"start_windows_service", "rescan_windows_device"} <= actions()
    assert {"start_windows_service", "rescan_windows_device"} <= actions()   # no proposal cooldown
    assert not service_cooldown() and not device_cooldown()

    start_service(approved_service(), returncode=1)    # one real (failed) attempt
    assert "start_windows_service" not in actions()    # now suppressed for the cooldown period
    assert "rescan_windows_device" in actions()


def test_cooldown_hides_the_dashboard_proposal_after_an_attempt():
    start_service(approved_service(), returncode=1)
    actions = {p["selected_action"] for p in _scan(dict(ELIGIBLE))["proposals"]}
    assert "start_windows_service" not in actions


# ---------------------------------------------------------------------------
# Dashboard execution paths
# ---------------------------------------------------------------------------

def _patched_service_host(service):
    """Patch the healer's Windows hooks so the real dispatch chain stays mocked."""
    runner = MagicMock(return_value=SimpleNamespace(returncode=1, stdout="", stderr="mock"))
    return (patch.object(os_service_healing, "_is_administrator", return_value=True),
            patch.object(os_service_healing.psutil, "win_service_get",
                         return_value=service, create=True),
            patch.object(os_service_healing.subprocess, "run", runner),
            runner)


@patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
def test_dashboard_rule_based_dispatch_records_cooldown_on_attempt():
    admin, query, run, runner = _patched_service_host(FakeService())
    decision = {"selected_action": "start_windows_service", "target_process": SERVICE,
                "target_pid": None, "target_device": None}
    with admin, query, run:
        outcome = dispatch_approved_repair(decision, {}, approved_service(), "OS")
    assert outcome["execution_attempted"] is True
    runner.assert_called_once()
    assert service_cooldown()


def test_dashboard_dispatch_with_wrong_approval_records_no_cooldown():
    admin, query, run, runner = _patched_service_host(FakeService())
    decision = {"selected_action": "start_windows_service", "target_process": SERVICE,
                "target_pid": None, "target_device": None}
    wrong = {**build_approval_request("start_windows_service", target_process="W32Time"),
             "approved": True}
    with admin, query, run:
        outcome = dispatch_approved_repair(decision, {}, wrong, "OS")
    assert outcome["status"] == "awaiting_approval"
    runner.assert_not_called()
    assert not service_cooldown()


def _staged_entry(expires_at):
    """A staged AI approval entry with a valid binding (as stage_os_ai_approval builds it)."""
    from test_dashboard_os_ai_execution import _fixture
    finding, proposal, decision, scan, investigation, pending, binding_id = _fixture()
    pending[binding_id]["expires_at"] = expires_at
    return finding, proposal, decision, scan, investigation, pending, binding_id


@patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
def test_expired_ai_approval_records_no_cooldown():
    *_, pending, binding_id = _staged_entry(expires_at=1)
    dispatcher = MagicMock()
    with patch("dashboard.os_repairs.time.time", return_value=2):
        result = execute_staged_os_ai_repair(pending, binding_id, "approval-token",
                                             scan_collector=MagicMock(), dispatcher=dispatcher)
    assert result["status"] == "blocked_before_execution"
    dispatcher.assert_not_called()
    assert not service_cooldown()


@patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
def test_stale_ai_approval_records_no_cooldown():
    import time
    finding, proposal, decision, scan, investigation, pending, binding_id = _staged_entry(
        expires_at=time.time() + 600)
    stale_scan = {**scan, "proposals": []}            # the exact proposal is gone
    dispatcher = MagicMock()
    result = execute_staged_os_ai_repair(
        pending, binding_id, "approval-token",
        scan_collector=MagicMock(return_value=stale_scan),
        evidence_collector=MagicMock(return_value=investigation),
        validator=MagicMock(return_value=dict(decision)), dispatcher=dispatcher,
    )
    assert result["status"] == "blocked_before_execution"
    dispatcher.assert_not_called()
    assert not service_cooldown()


@patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
def test_ai_approved_dashboard_execution_records_cooldown_on_attempt():
    import time
    finding, proposal, decision, scan, investigation, pending, binding_id = _staged_entry(
        expires_at=time.time() + 600)
    admin, query, run, runner = _patched_service_host(FakeService())
    with admin, query, run:
        result = execute_staged_os_ai_repair(
            pending, binding_id, "approval-token",
            scan_collector=MagicMock(return_value=scan),
            evidence_collector=MagicMock(return_value=investigation),
            validator=MagicMock(return_value=dict(decision)),
            dispatcher=dispatch_approved_repair,           # real dispatch chain, mocked host
            executed_ids=set(),
        )
    assert result["execution_attempted"] is True
    runner.assert_called_once()
    assert service_cooldown()
