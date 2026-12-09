"""Dashboard: sampled memory-leak and persistent-CPU sections (all mocked)."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from test_dashboard_workload_repairs import APP_PATH, NETWORK

TREND = {"samples": 40, "first_sample": 1_800_000_000, "last_sample": 1_800_001_800,
         "leaks": [{"pid": 4321, "name": "leaky.exe", "create_time": 1.0, "first_mb": 500.0,
                    "last_mb": 920.0, "growth_mb": 420.0, "growth_mb_per_hour": 840.0,
                    "span_minutes": 30.0, "samples": 20, "rise_share": 1.0, "last_seen": 1}],
         "spikes": [{"pid": 777, "name": "runaway.exe", "create_time": 1.0, "average_cpu": 95.0,
                     "max_cpu": 99.0, "high_share": 1.0, "span_seconds": 70, "samples": 8,
                     "last_seen": 1}]}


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
         patch("monitoring.process_sampler.record_samples", return_value=[]) as record, \
         patch("monitoring.process_sampler.analyze", return_value=TREND) as analyze, \
         patch("healing.auto_repair.execute_auto_repair") as execute, \
         patch("logs.system_logs.save_system_log") as save:
        yield SimpleNamespace(record=record, analyze=analyze, execute=execute, save=save)


def _page(page, **state):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = page
    for key, value in state.items():
        app.session_state[key] = value
    return app.run(timeout=20)


def _keys(app):
    return {button.key for button in app.button}


@pytest.mark.parametrize("page, title", [("RAM Management", "Memory leaks"),
                                         ("CPU Management", "Persistent CPU spikes")])
def test_sections_render_without_recording_or_repairing(dashboard, page, title):
    app = _page(page)
    assert not app.exception and title in [item.value for item in app.subheader]
    dashboard.record.assert_not_called()
    dashboard.execute.assert_not_called()


def test_record_button_samples_then_offers_leak_restart(dashboard):
    app = _page("RAM Management")
    app.button(key="sampler_record_RAM").click().run(timeout=20)
    assert not app.exception
    dashboard.record.assert_called_once()
    assert "leak_restart_4321" in _keys(app)
    assert "spike_restart_777" not in _keys(app)          # spikes belong to the CPU page
    dashboard.execute.assert_not_called()


def test_recheck_only_reads_stored_samples(dashboard):
    app = _page("CPU Management")
    app.button(key="sampler_analyze_CPU").click().run(timeout=20)
    dashboard.record.assert_not_called()
    assert {"spike_eco_777", "spike_restart_777"} <= _keys(app)


def test_leak_restart_click_is_exact_and_logged(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "900 MB released"}
    app = _page("RAM Management", process_trend=TREND, process_trend_time="t1")
    app.button(key="leak_restart_4321").click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert (kwargs["action"], kwargs["target_pid"], kwargs["target_process"]) == \
        ("restart_leaking_app", 4321, "leaky.exe")
    assert kwargs["approval"]["approved"] is True
    issues, entry = dashboard.save.call_args.args[3], dashboard.save.call_args.args[5][0]
    assert issues == ["Memory Leak"] and entry["decision_source"] == "deterministic_rule"


@pytest.mark.parametrize("key, action", [("spike_eco_777", "enable_efficiency_mode"),
                                         ("spike_restart_777", "restart_runaway_app")])
def test_spike_buttons_run_their_own_action(dashboard, key, action):
    dashboard.execute.return_value = {"status": "partial", "reason": "still busy"}
    app = _page("CPU Management", process_trend=TREND, process_trend_time="t2")
    app.button(key=key).click().run(timeout=20)
    kwargs = dashboard.execute.call_args.kwargs
    assert (kwargs["action"], kwargs["target_pid"], kwargs["target_process"]) == (action, 777, "runaway.exe")
    assert any("still busy" in item.value for item in app.warning)


def test_no_findings_message(dashboard):
    app = _page("RAM Management", process_trend={**TREND, "leaks": []}, process_trend_time="t3")
    assert any("No memory leak" in item.value for item in app.success)
    assert not any(key and key.startswith("leak_restart") for key in _keys(app))
