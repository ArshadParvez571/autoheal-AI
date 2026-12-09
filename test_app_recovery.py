"""Leak / runaway app recovery: graceful close + reopen + measured result.

Processes, windows, the close request, the launch and stored samples are all
mocked; no real app is closed or started.
"""
from types import SimpleNamespace
from unittest.mock import MagicMock

import psutil
import pytest

from agent import agent_controller
from healing import app_recovery as rec, auto_repair
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability

PID, NAME, CT = 4321, "leaky.exe", 100.0
EXE = r"C:\Program Files\Leaky\leaky.exe"
MB = 1024 * 1024
LEAK = {"pid": PID, "name": NAME, "create_time": CT, "growth_mb": 400.0}
SPIKE = {"pid": PID, "name": NAME, "create_time": CT, "average_cpu": 95.0}


def make_process(pid=PID, name=NAME, memory_mb=1200, exe=EXE):
    process = MagicMock()
    process.pid = pid
    process.name.return_value = name
    process.create_time.return_value = CT
    process.exe.return_value = exe
    process.memory_info.return_value = SimpleNamespace(rss=memory_mb * MB, private=memory_mb * MB)
    return process


@pytest.fixture
def env(monkeypatch):
    state = SimpleNamespace(old=make_process(), new=make_process(pid=9999, memory_mb=300),
                            windows=[11, 12], closed=[], exits=True, launched=[], launch_error=None,
                            new_found=True, leaks=[LEAK], spikes=[SPIKE], cpu=[(95.0, 60.0), (10.0, 20.0)])
    monkeypatch.setattr(rec.config, "APP_RECOVERY_RESTART_ENABLED", True)
    monkeypatch.setattr(rec.psutil, "Process", lambda pid: state.old)
    monkeypatch.setattr(rec.os.path, "isfile", lambda path: True)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(rec.not_responding_healing, "_windows_of", lambda pid: list(state.windows))
    monkeypatch.setattr(rec.not_responding_healing, "_post_close", state.closed.append)
    monkeypatch.setattr(rec.not_responding_healing, "_wait_for_exit", lambda process, seconds: state.exits)
    monkeypatch.setattr(auto_repair, "autoheal_runs_inside", lambda name: False)

    def launch(exe):
        if state.launch_error:
            raise state.launch_error
        state.launched.append(exe)
    monkeypatch.setattr(rec, "_launch", launch)
    monkeypatch.setattr(rec, "_find_new_instance", lambda exe, old: state.new if state.new_found else None)
    monkeypatch.setattr(rec.process_sampler, "load_samples", lambda: [])
    monkeypatch.setattr(rec.process_sampler, "find_memory_leaks", lambda samples: list(state.leaks))
    monkeypatch.setattr(rec.process_sampler, "find_cpu_spikes", lambda samples: list(state.spikes))
    monkeypatch.setattr(rec.process_sampler, "instance_is_alive", lambda pid, ct: True)
    monkeypatch.setattr(auto_repair, "measure_cpu", lambda process: state.cpu.pop(0))
    monkeypatch.setattr(auto_repair, "_settled_ram_percent", lambda: (70.0, [70.0]))
    monkeypatch.setattr(rec.psutil, "virtual_memory", lambda: SimpleNamespace(percent=85.0))
    monkeypatch.setattr(rec.time, "sleep", lambda seconds: None)
    return state


def nothing_changed(env):
    return env.closed == [] and env.launched == []


# ---- leak recovery -------------------------------------------------------------------

def test_leak_restart_closes_reopens_and_measures_release(env):
    result = rec.restart_leaking_app(PID, NAME)
    assert result["status"] == "completed"
    assert env.closed == [11, 12] and env.launched == [EXE]
    assert (result["memory_before_mb"], result["memory_after_mb"], result["freed_mb"]) == (1200.0, 300.0, 900.0)
    assert result["new_pid"] == 9999 and result["ram_percent_after"] == 70.0


def test_leak_restart_with_little_release_is_partial(env):
    env.new = make_process(pid=9999, memory_mb=1150)
    assert rec.restart_leaking_app(PID, NAME)["status"] == "partial"


def test_leak_without_fresh_evidence_does_nothing(env):
    env.leaks = []
    result = rec.restart_leaking_app(PID, NAME)
    assert result["status"] == "skipped" and nothing_changed(env)


def test_leak_evidence_for_another_instance_does_nothing(env):
    env.leaks = [{**LEAK, "create_time": 555.0}]
    assert rec.restart_leaking_app(PID, NAME)["status"] == "skipped" and nothing_changed(env)


def test_app_that_does_not_close_is_never_forced_or_reopened(env):
    env.exits = False
    result = rec.restart_leaking_app(PID, NAME)
    assert result["status"] == "partial" and result["closed"] is False
    assert env.launched == []
    env.old.terminate.assert_not_called()
    env.old.kill.assert_not_called()


def test_reopen_failure_is_reported(env):
    env.launch_error = OSError("file not found")
    result = rec.restart_leaking_app(PID, NAME)
    assert result["status"] == "partial" and "could not be reopened" in result["reason"]


def test_unconfirmed_new_copy_is_partial(env):
    env.new_found = False
    result = rec.restart_leaking_app(PID, NAME)
    assert result["status"] == "partial" and result["relaunched"] is False


# ---- runaway CPU recovery -------------------------------------------------------------

def test_runaway_restart_verifies_lower_cpu(env):
    result = rec.restart_runaway_app(PID, NAME)
    assert result["status"] == "completed"
    assert (result["process_cpu_before"], result["process_cpu_after"]) == (95.0, 10.0)


def test_runaway_still_busy_after_restart_is_partial(env):
    env.cpu = [(95.0, 60.0), (90.0, 60.0)]
    assert rec.restart_runaway_app(PID, NAME)["status"] == "partial"


def test_runaway_that_calmed_down_is_skipped(env):
    env.cpu = [(5.0, 10.0)]
    result = rec.restart_runaway_app(PID, NAME)
    assert result["status"] == "skipped" and nothing_changed(env)


def test_runaway_without_sampled_spike_is_skipped(env):
    env.spikes = []
    assert rec.restart_runaway_app(PID, NAME)["status"] == "skipped" and nothing_changed(env)


# ---- target safety -----------------------------------------------------------------------

@pytest.mark.parametrize("name", ["lsass.exe", "explorer.exe"])
def test_protected_and_explorer_are_never_restarted(env, name):
    env.old = make_process(name=name)
    result = rec.restart_leaking_app(PID, name)
    assert result["status"] == "blocked" and nothing_changed(env)


def test_own_process_is_blocked(env, monkeypatch):
    monkeypatch.setattr(rec.not_responding.os, "getpid", lambda: PID)
    assert rec.restart_leaking_app(PID, NAME)["status"] == "blocked" and nothing_changed(env)


def test_name_mismatch_is_blocked(env):
    assert rec.restart_leaking_app(PID, "other.exe")["status"] == "blocked" and nothing_changed(env)


def test_windowless_background_process_is_blocked(env):
    env.windows = []
    result = rec.restart_leaking_app(PID, NAME)
    assert result["status"] == "blocked" and "no open window" in result["reason"]


def test_windows_folder_program_is_blocked(env):
    env.old = make_process(exe=r"C:\Windows\System32\leaky.exe")
    assert rec.restart_leaking_app(PID, NAME)["status"] == "blocked" and nothing_changed(env)


def test_app_hosting_autoheal_is_blocked(env, monkeypatch):
    monkeypatch.setattr(auto_repair, "autoheal_runs_inside", lambda name: True)
    assert rec.restart_leaking_app(PID, NAME)["status"] == "blocked" and nothing_changed(env)


def test_exited_process_is_stale(env, monkeypatch):
    monkeypatch.setattr(rec.psutil, "Process", MagicMock(side_effect=psutil.NoSuchProcess(PID)))
    assert rec.restart_leaking_app(PID, NAME)["status"] == "stale_target"


def test_config_switch_off_blocks(env, monkeypatch):
    monkeypatch.setattr(rec.config, "APP_RECOVERY_RESTART_ENABLED", False)
    assert rec.restart_leaking_app(PID, NAME)["status"] == "blocked" and nothing_changed(env)


# ---- router, approval, gate, AI -------------------------------------------------------------

def approved(action, pid=PID, name=NAME):
    return {**build_approval_request(action, target_pid=pid, target_process=name), "approved": True}


@pytest.mark.parametrize("action", ["restart_leaking_app", "restart_runaway_app"])
def test_router_needs_exact_approval(env, action):
    result = auto_repair.execute_auto_repair(action, {}, target_pid=PID, target_process=NAME,
                                             approval=approved(action, pid=1111))
    assert result["status"] == "awaiting_approval" and nothing_changed(env)


def test_router_runs_approved_leak_restart(env):
    result = auto_repair.execute_auto_repair("restart_leaking_app", {}, target_pid=PID, target_process=NAME,
                                             approval=approved("restart_leaking_app"))
    assert result["status"] == "completed"


def test_router_gate_blocks_protected_name(env):
    result = auto_repair.execute_auto_repair(
        "restart_leaking_app", {}, target_pid=PID, target_process="csrss.exe",
        approval=approved("restart_leaking_app", name="csrss.exe"))
    assert result["status"] == "blocked" and nothing_changed(env)


def test_registry_entries():
    for action in ("restart_leaking_app", "restart_runaway_app"):
        capability = get_capability(action)
        assert capability.domain == "workload" and "APP_RECOVERY_RESTART_ENABLED" in capability.config_switches


@pytest.mark.parametrize("action", ["restart_leaking_app", "restart_runaway_app"])
def test_ai_validator_never_accepts_app_recovery(action):
    proposal = {"issue": "High RAM Usage", "selected_action": action, "target_pid": PID,
                "target_process": NAME, "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"ram": 95}, [])["selected_action"] == "manual_review"
