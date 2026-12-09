"""Dashboard sections for Efficiency Mode, busy services and startup apps.

Each repair runs only from its own approve button, with an exact-target
approval, and every attempt is saved to history. All monitoring, healing and
history calls are mocked.
"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).parent / "dashboard" / "app.py"
NETWORK = {"problems": [], "internet_reachable": True, "dns_working": True, "latency_ms": 10,
           "packet_loss_pct": 0, "active_adapters": [], "adapter_states": [],
           "dns_configuration": {"servers": [], "adapter": "Mock"}, "local_connectivity": True,
           "default_gateway": None, "gateway_reachable": None, "adapter_errors": []}
INVENTORY = [{"pid": 4321, "name": "build.exe", "cpu": 80.0, "ram": 3.0},
             {"pid": 700, "name": "lsass.exe", "cpu": 40.0, "ram": 1.0},
             {"pid": 800, "name": "idle-app.exe", "cpu": 1.0, "ram": 1.0}]
SERVICES = {"status": "completed", "system_cpu": 70.0, "services": [
    {"pid": 900, "process": "SearchIndexer.exe", "cpu_percent": 60.0, "services": ["WSearch"],
     "restartable": True, "service_name": "WSearch", "restart_block_reason": ""},
    {"pid": 1000, "process": "svchost.exe", "cpu_percent": 80.0,
     "services": ["Dnscache", "LanmanWorkstation"], "restartable": False, "service_name": None,
     "restart_block_reason": "Its process hosts several services; a restart could hit the wrong one."}]}
STARTUP = {"errors": [], "entries": [
    {"entry_id": "HKCU:Run:Discord", "name": "Discord", "scope": "HKCU", "source": "Run",
     "enabled": True, "protected": False, "protected_reason": "", "running_pids": [5],
     "ram_mb": 300.0},
    {"entry_id": "HKLM:Run:SecurityHealth", "name": "SecurityHealth", "scope": "HKLM", "source": "Run",
     "enabled": True, "protected": True, "protected_reason": "Runs from the Windows folder.",
     "running_pids": [6], "ram_mb": 10.0},
    {"entry_id": "HKCU:Run:Old", "name": "Old", "scope": "HKCU", "source": "Run",
     "enabled": False, "protected": False, "protected_reason": "", "running_pids": [],
     "ram_mb": 0.0}]}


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
         patch("healing.service_cpu_healing.find_high_cpu_services", return_value=SERVICES) as find, \
         patch("healing.startup_apps.list_startup_entries", return_value=STARTUP) as startup, \
         patch("healing.auto_repair.execute_auto_repair") as execute, \
         patch("logs.system_logs.save_system_log") as save:
        yield SimpleNamespace(find=find, startup=startup, execute=execute, save=save)


def _page(page="CPU Management", **state):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = page
    for key, value in state.items():
        app.session_state[key] = value
    return app.run(timeout=20)


def _keys(app):
    return {button.key for button in app.button}


def _saved_entry(save):
    args = save.call_args.args
    return args[3], args[5][0]


def test_cpu_page_shows_new_sections_without_running_anything(dashboard):
    app = _page()
    assert not app.exception
    headers = [item.value for item in app.subheader]
    for title in ("Efficiency Mode (CPU)", "Busy Windows services", "Startup apps"):
        assert title in headers
    dashboard.execute.assert_not_called()
    dashboard.find.assert_not_called()
    dashboard.startup.assert_not_called()


def test_ram_page_shows_startup_apps_but_not_cpu_only_sections(dashboard):
    app = _page("RAM Management")
    headers = [item.value for item in app.subheader]
    assert "Startup apps" in headers
    assert "Efficiency Mode (CPU)" not in headers and "Busy Windows services" not in headers


# ---- Efficiency Mode -----------------------------------------------------------

def test_efficiency_offers_only_busy_non_protected_processes(dashboard):
    app = _page(process_inventory=INVENTORY, process_inventory_time="t1")
    keys = _keys(app)
    assert "eco_on_4321" in keys and "eco_off_4321" in keys
    assert "eco_on_700" not in keys                        # protected
    assert "eco_on_800" not in keys                        # not CPU-heavy


def test_efficiency_click_runs_exact_target_and_logs_cpu_check(dashboard):
    verification = {"status": "both_improved", "message": "Both decreased."}
    dashboard.execute.return_value = {"status": "completed", "message": "on",
                                      "cpu_verification": verification,
                                      "process_cpu_before": 80, "process_cpu_after": 20}
    app = _page(process_inventory=INVENTORY, process_inventory_time="t1")
    app.button(key="eco_on_4321").click().run(timeout=20)
    assert not app.exception
    kwargs = dashboard.execute.call_args.kwargs
    assert (kwargs["action"], kwargs["target_pid"], kwargs["target_process"]) == \
        ("enable_efficiency_mode", 4321, "build.exe")
    assert kwargs["approval"]["approved"] is True and kwargs["approval"]["target_pid"] == 4321
    assert kwargs["system_data"] == {"cpu": 90}
    issues, entry = _saved_entry(dashboard.save)
    assert issues == ["High CPU Usage"]
    assert entry["decision_source"] == "deterministic_rule"
    assert entry["cpu_verification"] == verification


def test_efficiency_undo_click(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "off"}
    app = _page(process_inventory=INVENTORY, process_inventory_time="t1")
    app.button(key="eco_off_4321").click().run(timeout=20)
    assert dashboard.execute.call_args.kwargs["action"] == "disable_efficiency_mode"


def test_used_approval_cannot_run_twice(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "on"}
    app = _page(process_inventory=INVENTORY, process_inventory_time="t1")
    app.button(key="eco_on_4321").click().run(timeout=20)
    app.button(key="eco_on_4321").click().run(timeout=20)
    assert dashboard.execute.call_count == 1
    assert dashboard.save.call_count == 1                  # a replayed click never reaches the healer
    assert any("already used" in item.value for item in app.error)


# ---- busy services -----------------------------------------------------------------

def test_service_scan_offers_restart_only_for_restartable(dashboard):
    app = _page()
    app.button(key="svc_cpu_scan").click().run(timeout=20)
    assert not app.exception
    dashboard.find.assert_called_once()
    keys = _keys(app)
    assert "svc_restart_WSearch" in keys
    assert not any(key and key.startswith("svc_restart_Dns") for key in keys)
    dashboard.execute.assert_not_called()


def test_service_restart_click_is_bound_to_the_service(dashboard):
    dashboard.execute.return_value = {"status": "partial", "reason": "running, CPU not lower"}
    app = _page(service_cpu_scan=SERVICES, service_cpu_scan_time="t2")
    app.button(key="svc_restart_WSearch").click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert kwargs["action"] == "restart_high_cpu_service" and kwargs["target_process"] == "WSearch"
    assert kwargs["approval"]["service_name"] == "WSearch"
    _, entry = _saved_entry(dashboard.save)
    assert entry["status"] == "partial"


# ---- startup apps ----------------------------------------------------------------

@pytest.mark.parametrize("page, subsystem", [("CPU Management", "CPU"), ("RAM Management", "RAM")])
def test_startup_list_offers_unprotected_entries_only(dashboard, page, subsystem):
    app = _page(page)
    app.button(key=f"startup_scan_{subsystem}").click().run(timeout=20)
    assert not app.exception
    keys = _keys(app)
    assert f"startup_{subsystem}_disable_startup_app_HKCU:Run:Discord" in keys
    assert f"startup_{subsystem}_enable_startup_app_HKCU:Run:Old" in keys
    assert not any(key and "SecurityHealth" in key for key in keys)
    dashboard.execute.assert_not_called()


def test_startup_disable_click_is_bound_to_the_entry(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "off"}
    app = _page("RAM Management", startup_scan=STARTUP, startup_scan_time="t3")
    app.button(key="startup_RAM_disable_startup_app_HKCU:Run:Discord").click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert kwargs["action"] == "disable_startup_app"
    assert kwargs["target_device"] == "HKCU:Run:Discord"
    assert kwargs["approval"]["target_startup_entry"] == "HKCU:Run:Discord"
    issues, entry = _saved_entry(dashboard.save)
    assert issues == ["Startup Apps"] and entry["target_device"] == "HKCU:Run:Discord"
    assert entry["subsystem"] == "RAM"


def test_failed_repair_is_shown_and_still_logged(dashboard):
    dashboard.execute.return_value = {"status": "failed", "reason": "Access is denied"}
    app = _page("RAM Management", startup_scan=STARTUP, startup_scan_time="t3")
    app.button(key="startup_RAM_disable_startup_app_HKCU:Run:Discord").click().run(timeout=20)
    assert any("Access is denied" in item.value for item in app.error)
    dashboard.save.assert_called_once()
