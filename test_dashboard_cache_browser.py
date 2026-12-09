"""Dashboard: App caches (Disk page) and Browser memory (RAM page), all mocked."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from test_dashboard_workload_repairs import APP_PATH, NETWORK

CACHES = [
    {"key": "firefox", "label": "Mozilla Firefox", "installed": True, "size_mb": 452.4, "file_count": 5620,
     "running_pids": [], "folders": [], "errors": []},
    {"key": "brave", "label": "Brave", "installed": True, "size_mb": 742.4, "file_count": 5394,
     "running_pids": [11], "folders": [], "errors": []},
    {"key": "chrome", "label": "Google Chrome", "installed": True, "size_mb": 0.0, "file_count": 0,
     "running_pids": [], "folders": [], "errors": []},
]
BROWSERS = {"status": "completed", "browsers": [
    {"key": "edge", "label": "Microsoft Edge", "running": True, "processes": 7, "tabs": 2, "extensions": 0,
     "ram_mb": 305.0, "background_only": True, "settings_supported": True, "settings": {},
     "settings_applied": False},
    {"key": "firefox", "label": "Mozilla Firefox", "running": False, "processes": 0, "tabs": 0,
     "extensions": 0, "ram_mb": 0.0, "background_only": False, "settings_supported": False,
     "settings": {}, "settings_applied": False}]}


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
         patch("healing.app_cache_cleanup.preview_all", return_value=CACHES) as caches, \
         patch("healing.browser_memory.list_browser_memory", return_value=BROWSERS) as browsers, \
         patch("healing.auto_repair.execute_auto_repair") as execute, \
         patch("logs.system_logs.save_system_log") as save:
        yield SimpleNamespace(caches=caches, browsers=browsers, execute=execute, save=save)


def _page(page, **state):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = page
    for key, value in state.items():
        app.session_state[key] = value
    return app.run(timeout=20)


def test_sections_are_on_their_pages_and_read_nothing_until_clicked(dashboard):
    disk, ram = _page("Disk Management"), _page("RAM Management")
    assert "App caches (disk space)" in [h.value for h in disk.subheader]
    assert "Browser memory" in [h.value for h in ram.subheader]
    dashboard.caches.assert_not_called()
    dashboard.browsers.assert_not_called()
    dashboard.execute.assert_not_called()


def test_cache_check_offers_non_empty_caches_and_labels_disk_only(dashboard):
    app = _page("Disk Management")
    app.button(key="cache_list_button").click().run(timeout=20)
    assert not app.exception
    options = app.selectbox(key="cache_pick").options
    assert [option.split(" — ")[0] for option in options] == ["Mozilla Firefox", "Brave"]
    assert "disk only" in app.button(key="cache_apply").label
    dashboard.execute.assert_not_called()


def test_running_app_cache_button_is_disabled(dashboard):
    app = _page("Disk Management", cache_scan=CACHES, cache_scan_time="t1")
    app.selectbox(key="cache_pick").select_index(1).run(timeout=20)
    assert app.button(key="cache_apply").disabled is True
    assert any("Close it completely" in item.value for item in app.warning)


def test_cache_approve_is_bound_to_the_app_and_logged(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "452 MB of disk space freed"}
    app = _page("Disk Management", cache_scan=CACHES, cache_scan_time="t1")
    app.button(key="cache_apply").click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert kwargs["action"] == "clean_app_cache" and kwargs["target_device"] == "firefox"
    assert kwargs["approval"]["target_app_cache"] == "firefox"
    args = dashboard.save.call_args.args
    assert args[3] == ["App Cache"] and args[5][0]["subsystem"] == "Disk"


def test_browser_check_warns_about_background_memory(dashboard):
    app = _page("RAM Management")
    app.button(key="browser_list_button").click().run(timeout=20)
    assert not app.exception
    assert any("no window open" in item.value for item in app.warning)
    assert app.selectbox(key="browser_pick").options == ["Microsoft Edge — settings not set"]
    dashboard.execute.assert_not_called()


@pytest.mark.parametrize("key, action", [("browser_apply", "apply_browser_memory_settings"),
                                         ("browser_undo", "undo_browser_memory_settings")])
def test_browser_buttons_run_their_own_action(dashboard, key, action):
    dashboard.execute.return_value = {"status": "completed", "message": "done"}
    app = _page("RAM Management", browser_scan=BROWSERS, browser_scan_time="t2")
    app.button(key=key).click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert kwargs["action"] == action and kwargs["target_device"] == "edge"
    assert kwargs["approval"]["target_browser"] == "edge"
    assert dashboard.save.call_args.args[3] == ["Browser Memory"]
