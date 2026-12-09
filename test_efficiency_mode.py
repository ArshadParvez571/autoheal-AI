"""Efficiency Mode (EcoQoS) repair: healer, router, validator and gate.

No real process is changed: psutil.Process, the Windows API wrappers and the
CPU measurement are all mocked.
"""
from unittest.mock import MagicMock, patch

import psutil
import pytest

from agent import agent_controller
from healing import auto_repair, cpu_workload_healing as ecoqos
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability

BELOW = psutil.BELOW_NORMAL_PRIORITY_CLASS
NORMAL = psutil.NORMAL_PRIORITY_CLASS


def fake_process(name="build.exe", priority=NORMAL):
    process = MagicMock()
    process.name.return_value = name
    state = {"priority": priority}

    def nice(value=None):
        if value is None:
            return state["priority"]
        state["priority"] = value
    process.nice.side_effect = nice
    return process


@pytest.fixture
def windows(monkeypatch):
    """Mock the Windows throttling API with a simple in-memory state."""
    state = {"throttled": False, "set_ok": True, "readable": True, "calls": []}

    def set_throttling(pid, enabled):
        state["calls"].append(("set", pid, enabled))
        if not state["set_ok"]:
            return False, "SetProcessInformation failed (Windows error 5)."
        state["throttled"] = enabled
        return True, ""

    def read_throttling(pid):
        return state["throttled"] if state["readable"] else None

    monkeypatch.setattr(ecoqos, "_set_power_throttling", set_throttling)
    monkeypatch.setattr(ecoqos, "_read_power_throttling", read_throttling)
    cpu = iter([(80.0, 60.0), (20.0, 35.0)])
    monkeypatch.setattr(auto_repair, "measure_cpu", lambda process: next(cpu))
    return state


def run_enable(process, pid=4321, name="build.exe"):
    with patch.object(ecoqos.psutil, "Process", return_value=process):
        return ecoqos.enable_efficiency_mode(pid, name)


def run_disable(process, pid=4321, name="build.exe"):
    with patch.object(ecoqos.psutil, "Process", return_value=process):
        return ecoqos.disable_efficiency_mode(pid, name)


# ---- healer: positive -------------------------------------------------------

def test_enable_turns_on_ecoqos_lowers_priority_and_measures_cpu(windows):
    process = fake_process()
    result = run_enable(process)
    assert result["status"] == "completed"
    assert result["efficiency_mode"] is True and result["efficiency_mode_before"] is False
    assert result["new_priority"] == str(BELOW)
    assert result["cpu_verification"]["status"] == "both_improved"
    assert result["undo_action"] == "disable_efficiency_mode"
    assert windows["calls"] == [("set", 4321, True)]


def test_enable_reports_honestly_when_cpu_did_not_drop(windows, monkeypatch):
    cpu = iter([(50.0, 40.0), (50.0, 40.0)])
    monkeypatch.setattr(auto_repair, "measure_cpu", lambda process: next(cpu))
    result = run_enable(fake_process())
    assert result["status"] == "completed"           # the setting itself is verified
    assert result["cpu_verification"]["status"] == "no_significant_change"


def test_enable_keeps_an_idle_priority_instead_of_raising_it(windows):
    process = fake_process(priority=psutil.IDLE_PRIORITY_CLASS)
    result = run_enable(process)
    assert result["status"] == "completed"
    assert process.nice() == psutil.IDLE_PRIORITY_CLASS


def test_enable_already_on_changes_nothing(windows):
    windows["throttled"] = True
    result = run_enable(fake_process(priority=BELOW))
    assert result["status"] == "already_at_target"
    assert windows["calls"] == []


def test_disable_restores_windows_control_and_normal_priority(windows):
    windows["throttled"] = True
    process = fake_process(priority=BELOW)
    result = run_disable(process)
    assert result["status"] == "completed"
    assert result["efficiency_mode"] is False
    assert process.nice() == NORMAL
    assert windows["calls"] == [("set", 4321, False)]


def test_disable_leaves_a_user_chosen_high_priority_alone(windows):
    process = fake_process(priority=psutil.HIGH_PRIORITY_CLASS)
    result = run_disable(process)
    assert result["status"] == "completed"
    assert process.nice() == psutil.HIGH_PRIORITY_CLASS


# ---- healer: failure handling and verification ------------------------------

def test_enable_fails_when_windows_rejects_the_call(windows):
    windows["set_ok"] = False
    result = run_enable(fake_process())
    assert result["status"] == "failed"
    assert "Windows error 5" in result["reason"]


def test_enable_is_unverified_when_the_state_cannot_be_read_back(windows):
    windows["readable"] = False
    result = run_enable(fake_process())
    assert result["status"] == "unverified"
    assert "cpu_verification" not in result


def test_enable_fails_when_read_back_shows_it_still_off(windows, monkeypatch):
    monkeypatch.setattr(ecoqos, "_set_power_throttling", lambda pid, enabled: (True, ""))
    result = run_enable(fake_process())
    assert result["status"] == "failed"


def test_enable_is_partial_when_priority_cannot_be_lowered(windows):
    process = fake_process()

    def nice(value=None):
        if value is None:
            return NORMAL
        raise psutil.AccessDenied(4321)
    process.nice.side_effect = nice
    result = run_enable(process)
    assert result["status"] == "partial"
    assert "Priority could not be lowered" in result["reason"]


def test_disable_fails_when_still_on(windows, monkeypatch):
    windows["throttled"] = True
    monkeypatch.setattr(ecoqos, "_set_power_throttling", lambda pid, enabled: (True, ""))
    result = run_disable(fake_process(priority=BELOW))
    assert result["status"] == "failed"


def test_disable_is_unverified_when_state_unreadable(windows):
    windows["readable"] = False
    result = run_disable(fake_process(priority=BELOW))
    assert result["status"] == "unverified"


def test_real_api_wrapper_never_raises_without_windows(monkeypatch):
    monkeypatch.setattr(ecoqos, "_kernel32", MagicMock(side_effect=OSError("no kernel32")))
    assert ecoqos._set_power_throttling(4321, True)[0] is False
    assert ecoqos._read_power_throttling(4321) is None


def test_real_api_wrapper_reports_open_process_failure(monkeypatch):
    kernel32 = MagicMock()
    kernel32.OpenProcess.return_value = 0
    monkeypatch.setattr(ecoqos, "_kernel32", lambda: kernel32)
    ok, error = ecoqos._set_power_throttling(4321, True)
    assert ok is False and "OpenProcess failed" in error
    kernel32.SetProcessInformation.assert_not_called()


def test_real_api_wrapper_sends_execution_speed_mask_and_closes_handle(monkeypatch):
    kernel32 = MagicMock()
    kernel32.OpenProcess.return_value = 99
    kernel32.SetProcessInformation.return_value = 1
    monkeypatch.setattr(ecoqos, "_kernel32", lambda: kernel32)
    assert ecoqos._set_power_throttling(4321, True) == (True, "")
    handle, info_class, state_ref, size = kernel32.SetProcessInformation.call_args.args
    assert handle == 99 and info_class == 4
    state = state_ref._obj
    assert (state.Version, state.ControlMask, state.StateMask) == (1, 1, 1)
    kernel32.CloseHandle.assert_called_once_with(99)


# ---- healer: safety ---------------------------------------------------------

@pytest.mark.parametrize("pid", [0, 4, -1, True, "123", None])
def test_invalid_pids_are_blocked(windows, pid):
    result = ecoqos.enable_efficiency_mode(pid, "build.exe")
    assert result["status"] == "blocked"
    assert windows["calls"] == []


def test_protected_process_is_blocked(windows):
    result = run_enable(fake_process(name="csrss.exe"), name="csrss.exe")
    assert result["status"] == "blocked"
    assert windows["calls"] == []


def test_name_mismatch_is_blocked(windows):
    result = run_enable(fake_process(name="other.exe"))
    assert result["status"] == "blocked"
    assert windows["calls"] == []


def test_own_process_is_blocked(windows, monkeypatch):
    monkeypatch.setattr(ecoqos.os, "getpid", lambda: 4321)
    result = run_enable(fake_process())
    assert result["status"] == "blocked"


def test_exited_process_is_a_stale_target(windows):
    with patch.object(ecoqos.psutil, "Process", side_effect=psutil.NoSuchProcess(4321)):
        result = ecoqos.enable_efficiency_mode(4321, "build.exe")
    assert result["status"] == "stale_target"
    assert windows["calls"] == []


# ---- router + approval + gate ----------------------------------------------

def approved(action, pid=4321, name="build.exe"):
    return {**build_approval_request(action, target_pid=pid, target_process=name), "approved": True}


def test_router_requires_exact_approval(windows):
    result = auto_repair.execute_auto_repair(
        "enable_efficiency_mode", {"cpu": 90}, target_pid=4321, target_process="build.exe")
    assert result["status"] == "awaiting_approval"
    assert windows["calls"] == []


def test_router_rejects_approval_for_another_pid(windows):
    result = auto_repair.execute_auto_repair(
        "enable_efficiency_mode", {"cpu": 90}, target_pid=4321, target_process="build.exe",
        approval=approved("enable_efficiency_mode", pid=1111))
    assert result["status"] == "awaiting_approval"
    assert windows["calls"] == []


def test_router_skips_when_cpu_is_not_high(windows):
    result = auto_repair.execute_auto_repair(
        "enable_efficiency_mode", {"cpu": 5}, target_pid=4321, target_process="build.exe",
        approval=approved("enable_efficiency_mode"))
    assert result["status"] == "skipped"
    assert windows["calls"] == []


def test_router_gate_blocks_protected_process(windows):
    result = auto_repair.execute_auto_repair(
        "enable_efficiency_mode", {"cpu": 90}, target_pid=4321, target_process="lsass.exe",
        approval=approved("enable_efficiency_mode", name="lsass.exe"))
    assert result["status"] == "blocked"
    assert windows["calls"] == []


def test_router_runs_the_approved_repair(windows):
    with patch.object(ecoqos.psutil, "Process", return_value=fake_process()):
        result = auto_repair.execute_auto_repair(
            "enable_efficiency_mode", {"cpu": 90}, target_pid=4321, target_process="build.exe",
            approval=approved("enable_efficiency_mode"))
    assert result["status"] == "completed"


def test_router_undo_does_not_need_high_cpu(windows):
    windows["throttled"] = True
    with patch.object(ecoqos.psutil, "Process", return_value=fake_process(priority=BELOW)):
        result = auto_repair.execute_auto_repair(
            "disable_efficiency_mode", {"cpu": 2}, target_pid=4321, target_process="build.exe",
            approval=approved("disable_efficiency_mode"))
    assert result["status"] == "completed"


def test_registry_entries():
    enable = get_capability("enable_efficiency_mode")
    undo = get_capability("disable_efficiency_mode")
    assert enable.domain == "cpu" and enable.requires_admin is False
    assert undo.domain == "workload"           # never offered to the AI
    assert enable.requires_approval and undo.requires_approval


# ---- AI validator -----------------------------------------------------------

CPU_EVIDENCE = [{"tool": "analyze_high_cpu", "result": {"status": "completed", "result": [
    {"pid": 4321, "name": "build.exe", "cpu_percent": 80.0},
    {"pid": 700, "name": "lsass.exe", "cpu_percent": 30.0}]}}]


def decision(pid=4321, name="build.exe"):
    return {"issue": "High CPU Usage", "selected_action": "enable_efficiency_mode",
            "target_pid": pid, "target_process": name, "reason": "long build"}


def test_validator_accepts_investigated_process():
    result = agent_controller.validate_decision(decision(), {"cpu": 95}, CPU_EVIDENCE)
    assert result["selected_action"] == "enable_efficiency_mode"
    assert result["target_pid"] == 4321


def test_validator_rejects_process_not_in_investigation():
    result = agent_controller.validate_decision(decision(pid=9999), {"cpu": 95}, CPU_EVIDENCE)
    assert result["selected_action"] == "manual_review"


def test_validator_rejects_missing_investigation():
    result = agent_controller.validate_decision(decision(), {"cpu": 95}, [])
    assert result["selected_action"] == "manual_review"


def test_validator_rejects_protected_process():
    result = agent_controller.validate_decision(decision(700, "lsass.exe"), {"cpu": 95}, CPU_EVIDENCE)
    assert result["selected_action"] == "manual_review"


def test_validator_rejects_low_cpu():
    result = agent_controller.validate_decision(decision(), {"cpu": 1}, CPU_EVIDENCE)
    assert result["selected_action"] == "manual_review"


def test_validator_never_accepts_the_undo_from_the_ai():
    proposal = {**decision(), "selected_action": "disable_efficiency_mode"}
    result = agent_controller.validate_decision(proposal, {"cpu": 95}, CPU_EVIDENCE)
    assert result["selected_action"] == "manual_review"


def test_regression_priority_repair_still_validated_the_same_way():
    proposal = {**decision(), "selected_action": "reduce_process_priority"}
    result = agent_controller.validate_decision(proposal, {"cpu": 95}, CPU_EVIDENCE)
    assert result["selected_action"] == "reduce_process_priority"


# ---- history: "completed" counts as worked only with a measured CPU drop -------

@pytest.mark.parametrize("cpu_status, expected", [
    ("both_improved", "worked"), ("process_improved", "worked"),
    ("no_significant_change", "did_not_work"), (None, "unverified")])
def test_history_counts_efficiency_mode_like_priority(cpu_status, expected):
    from agent import history_context
    repair = {"action": "enable_efficiency_mode", "status": "completed"}
    if cpu_status:
        repair["cpu_verification"] = {"status": cpu_status}
    assert history_context._outcome(repair, {}) == expected
