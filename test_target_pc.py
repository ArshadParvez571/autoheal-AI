"""Phase 2: target PC detection, repair availability, per-PC history and repair stages."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import config
from agent import history_context
from dashboard.healing_results import REPAIR_STAGES, repair_stage
from healing import read_only
from healing.repair_registry import REPAIR_CAPABILITIES
from logs import system_logs
from monitoring import target_pc as tp


PROJECT_ROOT = Path(__file__).resolve().parent
APP_SOURCE = (PROJECT_ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _fresh_pc_id():
    tp.pc_id.cache_clear()
    yield
    tp.pc_id.cache_clear()


@pytest.fixture
def not_read_only(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "READ_ONLY_MODE", False)
    monkeypatch.delenv(read_only.ENV_VAR, raising=False)
    monkeypatch.setattr(read_only, "MARKER_FILE", tmp_path / "READ_ONLY")


# ---------- identity ----------

def test_pc_id_is_a_hash_and_never_the_raw_guid(monkeypatch):
    monkeypatch.setattr(tp, "_machine_guid", lambda: "1111-2222-SECRET")
    value = tp.pc_id()
    assert len(value) == 12 and "SECRET" not in value and "1111" not in value
    tp.pc_id.cache_clear()
    assert tp.pc_id() == value                                  # stable


def test_two_pcs_get_different_ids(monkeypatch):
    monkeypatch.setattr(tp, "_machine_guid", lambda: "guid-a")
    first = tp.pc_id()
    tp.pc_id.cache_clear()
    monkeypatch.setattr(tp, "_machine_guid", lambda: "guid-b")
    assert tp.pc_id() != first


def test_pc_id_falls_back_to_the_name_without_registry(monkeypatch):
    monkeypatch.setattr(tp, "_machine_guid", lambda: None)
    monkeypatch.setattr(tp.platform, "node", lambda: "OFFICE-PC")
    assert len(tp.pc_id()) == 12


def test_machine_guid_errors_return_none(monkeypatch):
    import winreg
    monkeypatch.setattr(winreg, "OpenKey", MagicMock(side_effect=PermissionError))
    assert tp._machine_guid() is None


def test_pc_name_fallbacks(monkeypatch):
    monkeypatch.setattr(tp.platform, "node", lambda: "")
    monkeypatch.setenv("COMPUTERNAME", "LAB-7")
    assert tp.pc_name() == "LAB-7"
    monkeypatch.delenv("COMPUTERNAME")
    assert tp.pc_name() == "Unknown PC"


def test_identity_fields_and_admin_errors_are_safe(monkeypatch, not_read_only):
    monkeypatch.setattr(tp, "is_administrator", MagicMock(side_effect=OSError))
    monkeypatch.setattr(tp.platform, "node", lambda: "TARGET-PC")
    monkeypatch.setenv("SYSTEMDRIVE", "D:")
    identity = tp.target_pc_identity()
    assert identity["name"] == "TARGET-PC" and identity["is_admin"] is False
    assert identity["system_drive"] == "D:\\" and identity["mode"] == "development"


@pytest.mark.parametrize("edition, forced, expected", [
    ("healing", False, "healing"), ("read-only", True, "read-only"),
    ("healing", True, "read-only"), ("development", False, "development"), ("odd", False, "read-only"),
])
def test_app_mode(monkeypatch, not_read_only, edition, forced, expected):
    monkeypatch.setattr(config, "APP_EDITION", edition)
    monkeypatch.setattr(config, "READ_ONLY_MODE", forced)
    assert tp.app_mode() == expected


# ---------- adapters ----------

def test_adapter_summary_single_wifi():
    summary = tp.network_adapter_summary({"adapters": [{"name": "Wi-Fi", "status": "Up"}], "errors": []})
    assert summary["known"] and summary["auto_detected"] == "Wi-Fi" and summary["has_wifi"] is True


def test_adapter_summary_renamed_wireless_found_by_description():
    summary = tp.network_adapter_summary({"adapters": [
        {"name": "WLAN 2", "interface_description": "Intel(R) Wi-Fi 6 AX201"},
        {"name": "Ethernet", "interface_description": "Realtek PCIe GbE"}], "errors": []})
    assert summary["has_wifi"] is True and summary["auto_detected"] is None and summary["count"] == 2


def test_adapter_summary_wired_only_needs_full_descriptions():
    described = tp.network_adapter_summary({"adapters": [
        {"name": "Ethernet", "interface_description": "Realtek PCIe GbE"}], "errors": []})
    assert described["has_wifi"] is False
    names_only = tp.network_adapter_summary({"adapters": [{"name": "Ethernet"}], "errors": []})
    assert names_only["has_wifi"] is None                     # weak evidence is not "no Wi-Fi"


@pytest.mark.parametrize("details", [None, {"adapters": [], "errors": []},
                                     {"adapters": [{"name": "Ethernet"}], "errors": ["Permission denied"]}])
def test_adapter_summary_unknown_evidence(details):
    summary = tp.network_adapter_summary(details)
    assert summary["known"] is False and summary["has_wifi"] is None


# ---------- repair availability ----------

def test_every_registered_repair_gets_a_state(not_read_only):
    states = tp.repair_availability(is_admin=True)
    assert set(states) == set(REPAIR_CAPABILITIES)
    assert set(states.values()) <= set(tp.AVAILABILITY_LABELS)


def test_admin_repairs_need_administrator_without_elevation(not_read_only, monkeypatch):
    for capability in REPAIR_CAPABILITIES.values():
        for switch in capability.config_switches:
            monkeypatch.setattr(config, switch, True, raising=False)
    states = tp.repair_availability(is_admin=False)
    for action, capability in REPAIR_CAPABILITIES.items():
        expected = tp.NEEDS_ADMIN if capability.requires_admin else tp.AVAILABLE
        assert states[action] == expected, action
    assert set(tp.repair_availability(is_admin=True).values()) == {tp.AVAILABLE}


def test_read_only_blocks_everything(not_read_only):
    assert set(tp.repair_availability(is_admin=True, read_only=True).values()) == {tp.READ_ONLY_BLOCKED}


def test_config_switch_off_is_reported(not_read_only, monkeypatch):
    action, capability = next((a, c) for a, c in REPAIR_CAPABILITIES.items() if c.config_switches)
    monkeypatch.setattr(config, capability.config_switches[0], False)
    assert tp.repair_availability(is_admin=True)[action] == tp.DISABLED


def test_wifi_repairs_only_ruled_out_on_clear_evidence(not_read_only, monkeypatch):
    for action in tp.WIFI_ACTIONS:
        for switch in REPAIR_CAPABILITIES[action].config_switches:
            monkeypatch.setattr(config, switch, True, raising=False)
    no_wifi = tp.repair_availability(is_admin=True, has_wifi=False)
    unknown = tp.repair_availability(is_admin=True, has_wifi=None)
    for action in tp.WIFI_ACTIONS:
        assert no_wifi[action] == tp.NOT_APPLICABLE
        assert unknown[action] == tp.AVAILABLE


def test_availability_never_runs_commands(not_read_only, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=AssertionError("no commands")))
    tp.repair_availability(is_admin=False, has_wifi=None)


# ---------- per-PC history ----------

def test_saved_history_is_tagged_with_this_pc(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "_machine_guid", lambda: "guid-here")
    log_file = tmp_path / "system_history.json"
    monkeypatch.setattr(system_logs, "LOG_FILE", str(log_file))
    monkeypatch.setattr(system_logs, "LOG_DIR", str(tmp_path), raising=False)
    system_logs.save_system_log(10, 20, 30, [], "ok", [])
    entry = json.loads(log_file.read_text(encoding="utf-8"))[-1]
    assert entry["pc_id"] == tp.pc_id() and entry["pc_name"]


def test_tagging_failure_never_blocks_saving(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "pc_id", MagicMock(side_effect=RuntimeError))
    log_file = tmp_path / "system_history.json"
    monkeypatch.setattr(system_logs, "LOG_FILE", str(log_file))
    monkeypatch.setattr(system_logs, "LOG_DIR", str(tmp_path), raising=False)
    system_logs.save_system_log(10, 20, 30, [], "ok", [])
    assert "pc_id" not in json.loads(log_file.read_text(encoding="utf-8"))[-1]


def test_ai_history_learns_only_from_this_pc(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "_machine_guid", lambda: "guid-here")
    here = tp.pc_id()
    path = tmp_path / "history.json"
    path.write_text(json.dumps([{"timestamp": "a", "pc_id": here}, {"timestamp": "b", "pc_id": "otherpc00000"},
                                {"timestamp": "c"}, "junk"]), encoding="utf-8")
    assert [item["timestamp"] for item in history_context.load_records(path)] == ["a", "c"]


def test_record_belongs_here():
    assert tp.record_belongs_here({"pc_id": "abc"}, "abc")
    assert not tp.record_belongs_here({"pc_id": "xyz"}, "abc")
    assert tp.record_belongs_here({}, "abc")                  # older untagged records are kept
    assert tp.record_belongs_here({"pc_id": None}, "abc")      # no tag means older record


def test_dashboard_history_is_filtered_per_pc():
    assert "record_belongs_here(item)" in APP_SOURCE


# ---------- repair stages ----------

@pytest.mark.parametrize("result, stage", [
    ({"status": "awaiting_approval"}, "Awaiting approval"),
    ({"status": "completed"}, "Successful"),
    ({"status": "recovered"}, "Successful"),
    ({"status": "improved"}, "Partially successful"),
    ({"status": "failed"}, "Failed"),
    ({"status": "rolled_back"}, "Failed"),
    ({"status": "manual_review"}, "Manual review"),
    ({"status": "blocked", "reason": "needs administrator"}, "Manual review"),
    ({"status": "denied"}, "Manual review"),
    ({}, "Manual review"),
    (None, "Manual review"),
    ({"status": "blocked", "read_only": True}, "Blocked: read-only mode"),
    ({"status": "executing"}, "Executing"),
    ({"status": "proposed"}, "Repair recommended"),
])
def test_repair_stage(result, stage):
    assert repair_stage(result) == stage and stage in REPAIR_STAGES


# ---------- dashboard panel ----------

def test_dashboard_has_running_as_administrator_banner():
    assert "**Running as Administrator**" in APP_SOURCE
    assert 'if identity["is_admin"]:' in APP_SOURCE


def test_dashboard_shows_target_pc_panel_and_stage():
    assert "def render_target_pc_panel():" in APP_SOURCE
    assert "\nrender_target_pc_panel()\n" in APP_SOURCE.replace("\r\n", "\n")
    assert "Monitoring and repairing" in APP_SOURCE and "What AutoHeal can repair on this PC" in APP_SOURCE
    assert "**Repair stage:**" in APP_SOURCE


def _render_panel(monkeypatch, *, read_only_on, admin):
    from streamlit.testing.v1 import AppTest
    import ast
    func = next(n for n in ast.parse(APP_SOURCE).body
                if isinstance(n, ast.FunctionDef) and n.name == "render_target_pc_panel")
    script = f'''
import sys
sys.path.insert(0, {str(PROJECT_ROOT)!r})
import streamlit as st
from monitoring import target_pc
from monitoring.target_pc import (AVAILABILITY_LABELS, admin_start_hint, network_adapter_summary,
    repair_availability)
target_pc.is_administrator = lambda: {admin!r}
target_pc.read_only_enabled = lambda: {read_only_on!r}
def target_pc_identity():
    return {{**target_pc.target_pc_identity(), "name": "TARGET-PC"}}
st.session_state["snapshot"] = {{"network": {{"adapter_states": [{{"name": "Wi-Fi"}}], "adapter_errors": []}}}}
{ast.get_source_segment(APP_SOURCE, func)}
render_target_pc_panel()
'''
    return AppTest.from_string(script, default_timeout=60).run()


@pytest.mark.parametrize("read_only_on, admin, verb, state", [
    (True, False, "Monitoring:", "Blocked: read-only mode"),
    (False, False, "Monitoring and repairing:", "Needs administrator rights (manual review)"),
    (False, True, "Monitoring and repairing:", "Available (after your approval)"),
])
def test_panel_renders_mode_and_availability(monkeypatch, read_only_on, admin, verb, state):
    app = _render_panel(monkeypatch, read_only_on=read_only_on, admin=admin)
    assert not app.exception
    caption = app.caption[0].value
    assert verb in caption and "TARGET-PC" in caption
    assert ("Administrator: yes" if admin else "Administrator: no") in caption
    banners = [item.value for item in app.error]
    assert any("Running as Administrator" in value for value in banners) is admin
    table = app.dataframe[0].value
    assert state in set(table["On this PC"])
