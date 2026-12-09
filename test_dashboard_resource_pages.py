"""CPU / RAM / Disk Management pages: presentation helpers and read-only behaviour."""

import ast
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import psutil
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.healing_history import build_healing_history_explanation


APP_PATH = Path(__file__).parent / "dashboard" / "app.py"
APP_SOURCE = APP_PATH.read_text(encoding="utf-8")
APP_TREE = ast.parse(APP_SOURCE, filename=str(APP_PATH))

HELPER_NAMES = {
    "_is_number", "resource_status", "resource_trend_rows", "resource_repair_history",
    "top_process_rows", "collect_drive_usage",
}
CONSTANT_NAMES = {
    "RESOURCE_PAGES", "RESOURCE_ISSUES", "RESOURCE_METRIC_KEYS",
    "RESOURCE_HISTORY_FIELDS", "RESOURCE_REPAIR_ACTIONS", "RESOURCE_INVESTIGATE_LABELS",
}
UI_FUNCTIONS = {
    "render_resource_header", "render_top_processes", "render_disk_storage",
    "render_resource_details",
}
REPAIR_CALLS = {
    "stage_heal", "execute_pending", "execute_auto_repair", "cleanup_temp_files",
    "dispatch_approved_repair", "execute_network_repair_action", "reject_pending",
}


def _helpers():
    nodes = [node for node in APP_TREE.body
             if (isinstance(node, ast.FunctionDef) and node.name in HELPER_NAMES)
             or (isinstance(node, ast.Assign)
                 and any(getattr(t, "id", None) in CONSTANT_NAMES for t in node.targets))]
    namespace = {"psutil": psutil,
                 "build_healing_history_explanation": build_healing_history_explanation}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(APP_PATH), "exec"), namespace)
    return namespace


H = _helpers()


# ---------- navigation ----------

def test_resource_pages_are_registered_in_their_own_section():
    pages_node = next(node for node in APP_TREE.body if isinstance(node, ast.Assign)
                      and any(getattr(t, "id", None) == "DASHBOARD_PAGES" for t in node.targets))
    pages = ast.literal_eval(pages_node.value)
    resource = [(name, section) for name, _icon, section in pages if "Management" in name]
    assert resource == [("CPU Management", "RESOURCE MANAGEMENT"),
                        ("RAM Management", "RESOURCE MANAGEMENT"),
                        ("Disk Management", "RESOURCE MANAGEMENT")]
    for slug in ("cpu_management", "ram_management", "disk_management"):
        assert f'st-key-nav_item_{slug}_active' in APP_SOURCE


def test_resource_pages_map_to_existing_subsystems():
    assert H["RESOURCE_PAGES"] == {"CPU Management": "CPU", "RAM Management": "RAM",
                                   "Disk Management": "Disk"}
    assert '"CPU Management": [("CPU", "CPU health")]' in APP_SOURCE
    assert '"RAM Management": [("RAM", "Memory health")]' in APP_SOURCE
    assert '"Disk Management": [("Disk", "System drive capacity")]' in APP_SOURCE


# ---------- safety: monitoring UI never repairs ----------

@pytest.mark.parametrize("function_name", sorted(UI_FUNCTIONS | HELPER_NAMES))
def test_resource_page_functions_never_call_repairs(function_name):
    node = next(n for n in APP_TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == function_name)
    called = {getattr(call.func, "id", None) or getattr(call.func, "attr", None)
              for call in ast.walk(node) if isinstance(call, ast.Call)}
    assert not called & REPAIR_CALLS


# ---------- status ----------

@pytest.mark.parametrize("subsystem,value,expected", [
    ("CPU", 5, "Normal"), ("CPU", 99, "Above threshold"),
    ("RAM", 10, "Normal"), ("RAM", 95, "Above threshold"),
    ("Disk", 20, "Normal"), ("Disk", 99, "Above threshold"),
    ("CPU", None, "Unavailable"), ("RAM", "n/a", "Unavailable"), ("Disk", True, "Unavailable"),
])
def test_resource_status_uses_config_thresholds(subsystem, value, expected):
    assert H["resource_status"](subsystem, value)[0] == expected


def test_resource_status_matches_detector_boundary():
    import config
    # The detector flags strictly above the threshold; the label must agree.
    assert H["resource_status"]("CPU", config.CPU_THRESHOLD)[0] == "Normal"
    assert H["resource_status"]("CPU", config.CPU_THRESHOLD + 0.1)[0] == "Above threshold"


# ---------- trend ----------

def test_trend_uses_only_saved_numeric_values():
    records = [
        {"timestamp": "2026-12-01 10:00:00", "cpu_usage": 12.5},
        {"timestamp": "2026-12-01 10:05:00", "cpu_usage": None},
        {"timestamp": "2026-12-01 10:10:00", "cpu_usage": True},
        "garbage",
        {"timestamp": "2026-12-01 10:15:00", "cpu_usage": 40},
    ]
    assert H["resource_trend_rows"](records, "CPU") == [
        {"Time": "2026-12-01 10:00:00", "CPU": 12.5},
        {"Time": "2026-12-01 10:15:00", "CPU": 40.0},
    ]
    assert H["resource_trend_rows"]([], "RAM") == []


# ---------- repair history ----------

def _record(**repair):
    return {"timestamp": "2026-12-01 10:00:00", "repair_results": [repair]}


def test_repair_history_filters_by_subsystem():
    records = [
        _record(issue="High CPU Usage", action="reduce_process_priority",
                target_process="game.exe", status="completed"),
        _record(issue="High RAM Usage", action="close_approved_app",
                target_process="notepad.exe", status="failed"),
        _record(issue="Low Disk Space", action="temp_cleanup", status="completed"),
        _record(issue="Network Issue", action="flush_dns", status="completed"),
        {"timestamp": "x", "repair_results": ["not-a-dict"]},
    ]
    cpu = H["resource_repair_history"](records, "CPU")
    ram = H["resource_repair_history"](records, "RAM")
    disk = H["resource_repair_history"](records, "Disk")
    assert [row["Action"] for row in cpu] == ["reduce_process_priority"]
    assert cpu[0]["Target"] == "game.exe"
    assert [row["Action"] for row in ram] == ["close_approved_app"]
    assert ram[0]["Status"] == "failed"
    assert [row["Action"] for row in disk] == ["temp_cleanup"]
    assert disk[0]["Target"] == "Not recorded"


def test_repair_history_is_newest_first_and_does_not_claim_unverified_success():
    records = [
        {"timestamp": "2026-12-01 09:00:00",
         "repair_results": [{"issue": "High CPU Usage", "action": "reduce_process_priority",
                             "status": "completed"}]},
        {"timestamp": "2026-12-02 09:00:00",
         "repair_results": [{"subsystem": "CPU", "action": "reduce_process_priority",
                             "status": "blocked"}]},
    ]
    rows = H["resource_repair_history"](records, "CPU")
    assert [row["Time"] for row in rows] == ["2026-12-02 09:00:00", "2026-12-01 09:00:00"]
    assert "not confirmed" in rows[1]["Outcome"]


# ---------- top processes ----------

def test_top_processes_sorted_and_limited():
    inventory = [{"pid": i, "name": f"p{i}", "cpu": float(i), "ram": 50.0 - i} for i in range(15)]
    inventory += [{"pid": 99, "name": "bad", "cpu": None, "ram": None}, "garbage"]
    by_cpu = H["top_process_rows"](inventory, "cpu")
    assert len(by_cpu) == 10 and by_cpu[0]["PID"] == 14
    by_ram = H["top_process_rows"](inventory, "ram", limit=3)
    assert [row["PID"] for row in by_ram] == [0, 1, 2]
    assert H["top_process_rows"](None, "cpu") == []


# ---------- per-drive usage ----------

def test_drive_usage_reads_capacity_and_skips_optical_drives():
    gib = 1024 ** 3
    partitions = [
        SimpleNamespace(mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(mountpoint="D:\\", fstype="", opts="cdrom"),
        SimpleNamespace(mountpoint="E:\\", fstype="NTFS", opts="rw,removable"),
    ]

    def usage(path):
        if path == "E:\\":
            raise PermissionError("locked")
        return SimpleNamespace(total=100 * gib, used=95 * gib, free=5 * gib, percent=95.0)

    with patch.object(psutil, "disk_partitions", return_value=partitions), \
         patch.object(psutil, "disk_usage", side_effect=usage):
        rows = H["collect_drive_usage"]()
    assert [row["Drive"] for row in rows] == ["C:\\", "E:\\"]
    assert rows[0]["Free GB"] == 5.0 and rows[0]["Status"] == "Above threshold"
    assert rows[1]["Status"] == "Unavailable" and rows[1]["Total GB"] is None


# ---------- full page render (mocked system) ----------

NETWORK = {
    "problems": [], "internet_reachable": True, "dns_working": True,
    "latency_ms": 12, "packet_loss_pct": 0, "active_adapters": [],
    "adapter_states": [], "dns_configuration": {"servers": [], "adapter": "Mock"},
    "local_connectivity": True, "default_gateway": None,
    "gateway_reachable": None, "adapter_errors": [],
}


@pytest.fixture
def mocked_app():
    from agent import agent_controller
    from dashboard import approval_dispatch
    from healing import auto_repair

    gib = 1024 ** 3
    memory = SimpleNamespace(percent=50, available=4 * gib, total=8 * gib)
    disk = SimpleNamespace(percent=40, total=500 * gib, used=200 * gib, free=300 * gib)
    services = {"services": [], "summary": {"running": 0, "stopped": 0, "unhealthy": 0},
                "errors": []}
    with patch("psutil.cpu_percent", return_value=18), \
         patch("psutil.virtual_memory", return_value=memory), \
         patch("psutil.disk_usage", return_value=disk), \
         patch("psutil.disk_partitions", return_value=[
             SimpleNamespace(mountpoint="C:\\", fstype="NTFS", opts="rw,fixed")]), \
         patch("monitoring.network_monitor.check_network", return_value=NETWORK), \
         patch("monitoring.os_monitoring.get_os_info", return_value={"os_name": "Mock OS"}), \
         patch("monitoring.os_services.get_windows_services_status", return_value=services), \
         patch("monitoring.process_analyzer.analyze_processes", return_value=[
             {"pid": os.getpid(), "name": "test-process", "cpu": 1.5, "ram": 2.0},
         ]) as processes, \
         patch("dashboard.analysis.analyze_subsystem") as analysis, \
         patch.object(agent_controller, "decide_os_healing_actions") as decide_os, \
         patch.object(auto_repair, "execute_auto_repair") as execute, \
         patch.object(auto_repair, "cleanup_temp_files") as cleanup, \
         patch.object(approval_dispatch, "dispatch_approved_repair") as dispatch:
        yield SimpleNamespace(processes=processes, analysis=analysis, repairs=[
            decide_os, execute, cleanup, dispatch])


def _open(page):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = page
    return app.run(timeout=20)


@pytest.mark.parametrize("page,subsystem", [
    ("CPU Management", "CPU"), ("RAM Management", "RAM"), ("Disk Management", "Disk"),
])
def test_monitoring_buttons_refresh_but_never_repair(mocked_app, page, subsystem):
    app = _open(page)
    assert not app.exception
    headings = [item.value for item in app.subheader]
    assert page in headings
    assert any("history" in heading.lower() for heading in headings)
    assert "Last measured" in " ".join(item.value for item in app.caption)

    app.button(key=f"resource_refresh_{subsystem}").click().run(timeout=20)
    assert not app.exception
    if subsystem == "Disk":
        app.button(key="resource_scan_drives").click().run(timeout=20)
        assert any("NTFS" in str(frame.value) for frame in app.dataframe)
    else:
        app.button(key=f"resource_processes_{subsystem}").click().run(timeout=20)
        mocked_app.processes.assert_called()
        assert any("test-process" in str(frame.value) for frame in app.dataframe)
    assert not app.exception
    mocked_app.analysis.assert_not_called()
    for repair in mocked_app.repairs:
        repair.assert_not_called()


def test_investigate_label_and_ram_in_use_metric(mocked_app):
    app = _open("RAM Management")
    labels = [button.label for button in app.button]
    assert "Investigate RAM issue" in labels
    metrics = {metric.label: metric.value for metric in app.metric}
    # 50 % used with 4 GB available -> 4 GB in use (exact for Windows' percent formula).
    assert metrics.get("In use") == "4.00 GB"
    assert metrics.get("Available") == "4.00 GB"


def _pending(subsystem, action, target):
    return {
        "subsystem": subsystem, "snapshot": {}, "investigations": [], "diagnosis": "Test diagnosis",
        "decisions": [{"issue": {"RAM": "High RAM Usage", "CPU": "High CPU Usage",
                                 "Disk": "Low Disk Space"}[subsystem],
                       "selected_action": action, "target_process": target,
                       "root_cause": "test"}],
        "approval_request": {"approval_id": "x", "action": action},
        "proposal_id": "p1", "attempt_token": "t1",
    }


def test_ram_close_proposal_warns_about_unsaved_work_before_approval(mocked_app):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = "RAM Management"
    app.session_state["pending_heal"] = _pending("RAM", "close_approved_app", "notepad.exe")
    app.run(timeout=20)
    assert not app.exception
    warnings = " ".join(item.value for item in app.warning)
    assert "unsaved work" in warnings and "notepad.exe" in warnings
    assert any("notepad.exe" in str(frame.value.to_dict()) for frame in app.dataframe)
    assert "Approve and execute" in [button.label for button in app.button]
    for repair in mocked_app.repairs:
        repair.assert_not_called()


def test_disk_cleanup_proposal_explains_permanent_deletion_and_scope(mocked_app):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = "Disk Management"
    app.session_state["pending_heal"] = _pending("Disk", "temp_cleanup", None)
    app.run(timeout=20)
    assert not app.exception
    assert "Recycle Bin" in " ".join(item.value for item in app.warning)
    assert any("older than 7 days" in item.value for item in app.markdown)
    for repair in mocked_app.repairs:
        repair.assert_not_called()


def test_no_ram_warning_for_non_closing_proposal(mocked_app):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = "RAM Management"
    app.session_state["pending_heal"] = _pending("RAM", "manual_review", None)
    app.run(timeout=20)
    assert not app.exception
    assert "unsaved work" not in " ".join(item.value for item in app.warning)
    assert "Approve and execute" not in [button.label for button in app.button]


def test_system_monitoring_no_longer_hosts_resource_repairs(mocked_app):
    app = _open("System Monitoring")
    assert not app.exception
    keys = {button.key for button in app.button}
    assert not {"heal_CPU", "heal_RAM", "heal_Disk"} & keys


@pytest.mark.parametrize("action", ["disable_startup_app", "disable_background_app",
                                    "apply_browser_memory_settings"])
def test_ai_ram_workload_proposal_explains_reversible_change_without_close_warning(mocked_app, action):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = "RAM Management"
    pending = _pending("RAM", action, None)
    pending["decisions"][0]["target_device"] = "HKCU:Run:Edge"
    app.session_state["pending_heal"] = pending
    app.run(timeout=20)
    assert not app.exception
    assert any("reversible setting" in item.value and "HKCU:Run:Edge" in item.value for item in app.info)
    assert not any("unsaved work" in item.value for item in app.warning)
    assert "Approve and execute" in [button.label for button in app.button]
    for repair in mocked_app.repairs:
        repair.assert_not_called()
