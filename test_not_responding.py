"""Not Responding apps: read-only detection, two separately approved repairs, dashboard.

Every Windows call, process and history write is mocked; nothing real is closed.
"""

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest
from streamlit.testing.v1 import AppTest

from healing import auto_repair, not_responding_healing as healer
from healing.repair_approval import build_approval_request
from monitoring import not_responding as nr

PID = 4321
NAME = "notepad.exe"


# ---------- detection ----------

def _names(mapping):
    def fake(pid):
        if pid not in mapping:
            raise psutil.NoSuchProcess(pid)
        return SimpleNamespace(name=lambda: mapping[pid])
    return patch.object(nr.psutil, "Process", side_effect=fake)


@pytest.fixture
def no_wait():
    with patch.object(nr.time, "sleep") as sleep:
        yield sleep


def test_app_hung_on_both_checks_is_reported(no_wait):
    first = [(10, PID, "Untitled - Notepad", True), (11, 99, "Other", False)]
    second = [(10, PID, "Untitled - Notepad (Not Responding)", True)]
    with patch.object(nr, "_enumerate_windows", side_effect=[first, second]), _names({PID: NAME}):
        result = nr.find_not_responding_apps()
    assert result["status"] == "completed"
    assert result["apps"] == [{"pid": PID, "name": NAME, "window_title": "Untitled - Notepad",
                               "hung_windows": 1}]
    no_wait.assert_called_once_with(nr.CONFIRM_SECONDS)


def test_brief_stall_is_not_reported(no_wait):
    first = [(10, PID, "Notepad", True)]
    second = [(10, PID, "Notepad", False)]
    with patch.object(nr, "_enumerate_windows", side_effect=[first, second]), _names({PID: NAME}):
        assert nr.find_not_responding_apps()["apps"] == []


def test_nothing_hung_returns_quickly_without_waiting(no_wait):
    with patch.object(nr, "_enumerate_windows", return_value=[(10, PID, "Notepad", False)]):
        result = nr.find_not_responding_apps()
    assert result["apps"] == [] and result["confirm_seconds"] == 0
    no_wait.assert_not_called()


def test_several_hung_windows_of_one_app_are_grouped(no_wait):
    windows = [(10, PID, "A", True), (11, PID, "B", True)]
    with patch.object(nr, "_enumerate_windows", side_effect=[windows, windows]), _names({PID: NAME}):
        [app] = nr.find_not_responding_apps()["apps"]
    assert app["hung_windows"] == 2


@pytest.mark.parametrize("pid,name,reason", [
    (PID, "csrss.exe", "protected Windows process"),
    (PID, "Explorer.EXE", "protected Windows process"),   # also in EXCLUDED_PROCESSES
    (4, "System", "system process"),
    (os.getpid(), "python.exe", "AutoHeal itself"),
])
def test_never_offered_processes_are_listed_as_excluded(no_wait, pid, name, reason):
    windows = [(10, pid, "Window", True)]
    with patch.object(nr, "_enumerate_windows", side_effect=[windows, windows]), _names({pid: name}):
        result = nr.find_not_responding_apps()
    assert result["apps"] == []
    assert result["excluded"][0]["reason"] == reason


def test_exited_process_is_not_offered(no_wait):
    windows = [(10, PID, "Window", True)]
    with patch.object(nr, "_enumerate_windows", side_effect=[windows, windows]), _names({}):
        result = nr.find_not_responding_apps()
    assert result["apps"] == [] and result["excluded"][0]["reason"] == "process name unavailable"


def test_window_check_failure_is_reported_not_raised(no_wait):
    with patch.object(nr, "_enumerate_windows", side_effect=OSError("no desktop")):
        result = nr.find_not_responding_apps()
    assert result["status"] == "unavailable" and "OSError" in result["reason"]


def test_long_titles_are_shortened(no_wait):
    windows = [(10, PID, "x" * 300, True)]
    with patch.object(nr, "_enumerate_windows", side_effect=[windows, windows]), _names({PID: NAME}):
        [app] = nr.find_not_responding_apps()["apps"]
    assert len(app["window_title"]) == nr.TITLE_LIMIT


# ---------- repairs ----------

class FakeProcess:
    def __init__(self, name=NAME, exits=True, terminate_error=None):
        self._name, self._exits, self._terminate_error = name, exits, terminate_error
        self.terminated = False

    def name(self):
        return self._name

    def wait(self, timeout=None):
        if self._exits:
            return 0
        raise psutil.TimeoutExpired(timeout)

    def terminate(self):
        if self._terminate_error:
            raise self._terminate_error
        self.terminated = True


@pytest.fixture
def target():
    """A fake hung notepad.exe; records close requests; no real windows touched."""
    state = SimpleNamespace(process=FakeProcess(), hung=[True], posted=[])

    def hung(_pid):
        return state.hung.pop(0) if len(state.hung) > 1 else state.hung[0]

    with patch.object(healer.psutil, "Process", side_effect=lambda pid: state.process), \
         patch.object(healer.psutil, "virtual_memory", return_value=SimpleNamespace(percent=80)), \
         patch.object(healer.not_responding, "pid_is_not_responding", side_effect=hung), \
         patch.object(healer.not_responding, "_enumerate_windows",
                      return_value=[(10, PID, "Notepad", True), (11, 99, "Other", False)]), \
         patch.object(healer, "_post_close", side_effect=state.posted.append):
        yield state


def test_close_sends_close_request_and_verifies_exit(target):
    result = healer.close_not_responding_app(PID, NAME)
    assert result["status"] == "completed"
    assert result["verification"] == {"status": "verified", "process_exited": True}
    assert target.posted == [10]                       # only this app's window
    assert target.process.terminated is False          # never force-ended


def test_close_still_hung_offers_force_end_but_does_not_do_it(target):
    target.process = FakeProcess(exits=False)
    result = healer.close_not_responding_app(PID, NAME)
    assert result["status"] == "partial" and result["force_end_available"] is True
    assert "unsaved work" in result["reason"]
    assert target.process.terminated is False


def test_close_app_that_recovered_but_stayed_open_is_partial_without_force(target):
    target.process = FakeProcess(exits=False)
    target.hung = [True, False]                        # hung before, responding after
    result = healer.close_not_responding_app(PID, NAME)
    assert result["status"] == "partial" and result["force_end_available"] is False
    assert "save" in result["reason"]


def test_close_skips_an_app_that_is_responding_again(target):
    target.hung = [False]
    result = healer.close_not_responding_app(PID, NAME)
    assert result["status"] == "skipped" and result["execution_attempted"] is False
    assert target.posted == []


@pytest.mark.parametrize("pid,name,status", [
    (True, NAME, "blocked"), ("4321", NAME, "blocked"), (PID, "", "blocked"),
    (PID, "other.exe", "blocked"),                     # PID now belongs to another program
])
def test_close_refuses_wrong_targets(target, pid, name, status):
    result = healer.close_not_responding_app(pid, name)
    assert result["status"] == status and result["execution_attempted"] is False
    assert target.posted == []


@pytest.mark.parametrize("name", ["csrss.exe", "explorer.exe"])
def test_close_refuses_protected_and_explorer(target, name):
    target.process = FakeProcess(name=name)
    result = healer.close_not_responding_app(PID, name)
    assert result["status"] == "blocked" and target.posted == []


def test_close_target_that_already_exited_is_skipped(target):
    with patch.object(healer.psutil, "Process", side_effect=psutil.NoSuchProcess(PID)):
        result = healer.close_not_responding_app(PID, NAME)
    assert result["status"] == "skipped" and target.posted == []


def test_end_terminates_only_when_still_hung_and_verifies(target):
    result = healer.end_not_responding_app(PID, NAME)
    assert result["status"] == "completed" and target.process.terminated is True
    assert result["verification"]["process_exited"] is True
    assert "Unsaved work" in result["message"]


def test_end_does_nothing_if_app_responds_again(target):
    target.hung = [False]
    result = healer.end_not_responding_app(PID, NAME)
    assert result["status"] == "skipped" and target.process.terminated is False


def test_end_reports_failure_when_process_survives(target):
    target.process = FakeProcess(exits=False)
    result = healer.end_not_responding_app(PID, NAME)
    assert result["status"] == "failed" and result["verification"]["process_exited"] is False


def test_end_reports_access_denied_as_failure(target):
    target.process = FakeProcess(terminate_error=psutil.AccessDenied(PID))
    result = healer.end_not_responding_app(PID, NAME)
    assert result["status"] == "failed" and "AccessDenied" in result["reason"]


# ---------- approval and routing ----------

def _approved(action, pid=PID, name=NAME):
    return {**build_approval_request(action, pid, name), "approved": True}


@pytest.mark.parametrize("action", ["close_not_responding_app", "end_not_responding_app"])
def test_nothing_runs_without_exact_approval(action):
    with patch.object(healer, "close_not_responding_app") as close, \
         patch.object(healer, "end_not_responding_app") as end:
        missing = auto_repair.execute_auto_repair(action, {}, target_pid=PID, target_process=NAME)
        other = auto_repair.execute_auto_repair(action, {}, target_pid=PID, target_process=NAME,
                                                approval=_approved(action, pid=999))
        unapproved = auto_repair.execute_auto_repair(
            action, {}, target_pid=PID, target_process=NAME,
            approval=build_approval_request(action, PID, NAME))
    assert {missing["status"], other["status"], unapproved["status"]} == {"awaiting_approval"}
    close.assert_not_called()
    end.assert_not_called()


@pytest.mark.parametrize("action,healer_name", [
    ("close_not_responding_app", "close_not_responding_app"),
    ("end_not_responding_app", "end_not_responding_app"),
])
def test_approved_action_reaches_only_its_healer(action, healer_name):
    with patch.object(healer, healer_name, return_value={"status": "completed"}) as chosen:
        result = auto_repair.execute_auto_repair(action, {}, target_pid=PID, target_process=NAME,
                                                 approval=_approved(action))
    assert result["status"] == "completed"
    chosen.assert_called_once_with(PID, NAME)


def test_force_end_is_blocked_when_switched_off():
    with patch("config.NOT_RESPONDING_ALLOW_FORCE_END", False), \
         patch.object(healer, "end_not_responding_app") as end:
        result = auto_repair.execute_auto_repair(
            "end_not_responding_app", {}, target_pid=PID, target_process=NAME,
            approval=_approved("end_not_responding_app"))
    assert result["status"] == "blocked"
    end.assert_not_called()


def test_safety_gate_blocks_protected_process_even_when_approved():
    with patch.object(healer, "close_not_responding_app") as close:
        result = auto_repair.execute_auto_repair(
            "close_not_responding_app", {}, target_pid=PID, target_process="csrss.exe",
            approval=_approved("close_not_responding_app", name="csrss.exe"))
    assert result["status"] == "blocked"
    close.assert_not_called()


def test_console_ai_decision_cannot_use_these_actions():
    from healing import safety_gate
    gate = safety_gate.evaluate({"selected_action": "close_not_responding_app", "target_pid": PID,
                                 "target_process": NAME}, domain="console", validated=True)
    assert gate["passed"] is False


# ---------- dashboard ----------

APP_PATH = Path(__file__).parent / "dashboard" / "app.py"
NETWORK = {"problems": [], "internet_reachable": True, "dns_working": True, "latency_ms": 10,
           "packet_loss_pct": 0, "active_adapters": [], "adapter_states": [],
           "dns_configuration": {"servers": [], "adapter": "Mock"}, "local_connectivity": True,
           "default_gateway": None, "gateway_reachable": None, "adapter_errors": []}
SCAN = {"status": "completed", "checked_at": "2026-12-09 12:00:00", "confirm_seconds": 3,
        "excluded": [{"pid": 5, "name": "explorer.exe", "reason": "Windows Explorer (needs its own repair)"}],
        "apps": [{"pid": PID, "name": NAME, "window_title": "Untitled - Notepad", "hung_windows": 1}]}


@pytest.fixture
def dashboard():
    gib = 1024 ** 3
    services = {"services": [], "summary": {"running": 0, "stopped": 0, "unhealthy": 0}, "errors": []}
    with patch("psutil.cpu_percent", return_value=10), \
         patch("psutil.virtual_memory", return_value=SimpleNamespace(percent=50, available=4 * gib,
                                                                    total=8 * gib)), \
         patch("psutil.disk_usage", return_value=SimpleNamespace(percent=40, total=500 * gib,
                                                                used=200 * gib, free=300 * gib)), \
         patch("monitoring.network_monitor.check_network", return_value=NETWORK), \
         patch("monitoring.os_monitoring.get_os_info", return_value={"os_name": "Mock OS"}), \
         patch("monitoring.os_services.get_windows_services_status", return_value=services), \
         patch("monitoring.not_responding.find_not_responding_apps", return_value=SCAN) as find, \
         patch("healing.auto_repair.execute_auto_repair") as execute, \
         patch("logs.system_logs.save_system_log") as save:
        yield SimpleNamespace(find=find, execute=execute, save=save)


def _page(page="CPU Management", **state):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = page
    for key, value in state.items():
        app.session_state[key] = value
    return app.run(timeout=20)


@pytest.mark.parametrize("page,subsystem", [("CPU Management", "CPU"), ("RAM Management", "RAM")])
def test_check_button_lists_apps_without_repairing(dashboard, page, subsystem):
    app = _page(page)
    assert "Not Responding apps" in [item.value for item in app.subheader]
    app.button(key=f"nr_check_{subsystem}").click().run(timeout=20)
    assert not app.exception
    dashboard.find.assert_called_once()
    assert f"Approve: Close {NAME}" in [b.label for b in app.button]
    assert not any(b.label.startswith("Approve: End") for b in app.button)   # not before a close attempt
    dashboard.execute.assert_not_called()
    dashboard.save.assert_not_called()


def test_close_click_runs_exact_approved_target_and_logs(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "notepad.exe closed."}
    app = _page(not_responding_scan=SCAN)
    app.button(key=f"nr_close_CPU_{PID}").click().run(timeout=20)
    assert not app.exception
    kwargs = dashboard.execute.call_args.kwargs
    assert (kwargs["action"], kwargs["target_pid"], kwargs["target_process"]) == \
        ("close_not_responding_app", PID, NAME)
    assert kwargs["approval"]["approved"] is True and kwargs["approval"]["target_pid"] == PID
    entry = dashboard.save.call_args.args[5][0]
    assert entry["action"] == "close_not_responding_app" and entry["decision_source"] == "deterministic_rule"
    assert any("Verified" in item.value for item in app.success)


def test_end_button_appears_only_after_close_failed_and_needs_its_own_click(dashboard):
    dashboard.execute.return_value = {"status": "partial", "force_end_available": True,
                                      "reason": "still not responding"}
    app = _page(not_responding_scan=SCAN)
    app.button(key=f"nr_close_CPU_{PID}").click().run(timeout=20)
    assert dashboard.execute.call_count == 1
    assert any("unsaved work" in item.value for item in app.warning)
    end_button = app.button(key=f"nr_end_CPU_{PID}")
    assert "unsaved work is lost" in end_button.label
    dashboard.execute.return_value = {"status": "completed", "message": "ended"}
    end_button.click().run(timeout=20)
    assert dashboard.execute.call_args.kwargs["action"] == "end_not_responding_app"
    assert dashboard.execute.call_count == 2


def test_end_button_hidden_when_force_end_is_switched_off(dashboard):
    dashboard.execute.return_value = {"status": "partial", "force_end_available": True,
                                      "reason": "still not responding"}
    with patch("config.NOT_RESPONDING_ALLOW_FORCE_END", False):
        app = _page(not_responding_scan=SCAN)
        app.button(key=f"nr_close_CPU_{PID}").click().run(timeout=20)
    assert not any(b.key == f"nr_end_CPU_{PID}" for b in app.button)


def test_same_approval_cannot_run_twice(dashboard):
    dashboard.execute.return_value = {"status": "partial", "force_end_available": False,
                                      "reason": "asked to save"}
    app = _page(not_responding_scan=SCAN)
    app.button(key=f"nr_close_CPU_{PID}").click().run(timeout=20)
    app.button(key=f"nr_close_CPU_{PID}").click().run(timeout=20)
    assert dashboard.execute.call_count == 1
    assert any("already used" in item.value for item in app.error)


def test_no_hung_apps_shows_success_and_excluded_note(dashboard):
    app = _page(not_responding_scan={**SCAN, "apps": []})
    assert any("No app is Not Responding" in item.value for item in app.success)
    assert any("explorer.exe" in item.value for item in app.caption)
