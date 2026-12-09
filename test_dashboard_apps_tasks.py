"""Dashboard: Background apps (RAM page) and Scheduled tasks (CPU page), all mocked."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from test_dashboard_workload_repairs import APP_PATH, NETWORK

PHONE = "Microsoft.YourPhone_8wekyb3d8bbwe"
BACKGROUND = {"status": "completed", "apps": [
    {"family": PHONE, "name": "Microsoft.YourPhone", "background_allowed": True, "running_pids": [7],
     "processes": ["PhoneExperienceHost.exe"], "ram_mb": 150.0, "has_window": False,
     "protected": False, "protected_reason": ""},
    {"family": "Microsoft.UI.Xaml.2.8_8wekyb3d8bbwe", "name": "Microsoft.UI.Xaml.2.8",
     "background_allowed": True, "running_pids": [], "processes": [], "ram_mb": 0.0, "has_window": False,
     "protected": True, "protected_reason": "Protected framework."}],
    "desktop_background": [{"pid": 9, "name": "tray.exe", "executable": r"C:\t\tray.exe", "ram_mb": 40.0}]}
TASKS = {"status": "completed", "tasks": [
    {"task_id": r"\Vendor\HelperDaily", "path": "\\Vendor\\", "name": "HelperDaily", "state": "Ready",
     "enabled": True, "triggers": ["Daily"], "program": r"C:\v\helper.exe", "ram_mb": 0.0,
     "running_pids": [], "protected": False, "protected_reason": ""},
    {"task_id": r"\Vendor Update Task", "path": "\\", "name": "Vendor Update Task", "state": "Ready",
     "enabled": True, "triggers": ["Daily"], "program": r"C:\v\upd.exe", "ram_mb": 0.0,
     "running_pids": [], "protected": True, "protected_reason": "Protected task (matches 'Update')."}]}


@pytest.fixture
def dashboard():
    gib = 1024 ** 3
    services = {"services": [], "summary": {"running": 0, "stopped": 0, "unhealthy": 0}, "errors": []}
    with patch("psutil.cpu_percent", return_value=90), \
         patch("psutil.virtual_memory", return_value=SimpleNamespace(percent=50, available=4 * gib,
                                                                    total=8 * gib)), \
         patch("psutil.disk_usage", return_value=SimpleNamespace(percent=40, total=500 * gib,
                                                                used=200 * gib, free=300 * gib)), \
         patch("monitoring.network_monitor.check_network", return_value=NETWORK), \
         patch("monitoring.os_monitoring.get_os_info", return_value={"os_name": "Mock OS"}), \
         patch("monitoring.os_services.get_windows_services_status", return_value=services), \
         patch("healing.background_apps.list_background_apps", return_value=BACKGROUND) as background, \
         patch("healing.scheduled_tasks.list_scheduled_tasks", return_value=TASKS) as tasks, \
         patch("healing.auto_repair.execute_auto_repair") as execute, \
         patch("logs.system_logs.save_system_log") as save:
        yield SimpleNamespace(background=background, tasks=tasks, execute=execute, save=save)


def _page(page, **state):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = page
    for key, value in state.items():
        app.session_state[key] = value
    return app.run(timeout=20)


def test_sections_are_on_their_pages_and_read_nothing_until_clicked(dashboard):
    ram, cpu = _page("RAM Management"), _page("CPU Management")
    assert "Background apps" in [h.value for h in ram.subheader]
    assert "Scheduled tasks" not in [h.value for h in ram.subheader]
    assert "Scheduled tasks" in [h.value for h in cpu.subheader]
    assert "Background apps" not in [h.value for h in cpu.subheader]
    dashboard.background.assert_not_called()
    dashboard.tasks.assert_not_called()
    dashboard.execute.assert_not_called()


def test_background_list_offers_only_unprotected_apps(dashboard):
    app = _page("RAM Management")
    app.button(key="bg_scan").click().run(timeout=20)
    assert not app.exception
    options = app.selectbox(key="bg_pick").options
    assert len(options) == 1 and options[0].startswith("Microsoft.YourPhone")
    dashboard.execute.assert_not_called()


def test_background_approve_is_bound_to_the_package_and_logged(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "off"}
    app = _page("RAM Management", background_scan=BACKGROUND, background_scan_time="t1")
    app.button(key="bg_apply").click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert kwargs["action"] == "disable_background_app" and kwargs["target_device"] == PHONE
    assert kwargs["approval"]["target_background_app"] == PHONE and kwargs["approval"]["approved"] is True
    args = dashboard.save.call_args.args
    assert args[3] == ["Background Apps"] and args[5][0]["decision_source"] == "deterministic_rule"


def test_desktop_background_apps_are_listed_without_buttons(dashboard):
    app = _page("RAM Management", background_scan=BACKGROUND, background_scan_time="t1")
    assert any("tray.exe" in str(frame.value.to_dict()) for frame in app.dataframe)
    assert not any(b.key and "tray" in b.key for b in app.button)


def test_task_list_and_approve(dashboard):
    dashboard.execute.return_value = {"status": "failed", "reason": "run AutoHeal as administrator"}
    app = _page("CPU Management")
    app.button(key="task_list_button").click().run(timeout=20)
    assert app.selectbox(key="task_pick").options == [r"\Vendor\HelperDaily — Ready"]
    app.button(key="task_apply").click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert kwargs["action"] == "disable_scheduled_task" and kwargs["target_device"] == r"\Vendor\HelperDaily"
    assert any("administrator" in item.value for item in app.error)
    dashboard.save.assert_called_once()


def test_all_protected_tasks_offer_nothing(dashboard):
    only_protected = {**TASKS, "tasks": TASKS["tasks"][1:]}
    app = _page("CPU Management", task_scan=only_protected, task_scan_time="t2")
    assert "task_apply" not in {b.key for b in app.button}
