"""Phase 1 of the OS repair integration audit: dashboard and result accuracy.

Synthetic reports and fakes only: no Windows command, no repair, no elevation.
"""

import ast
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard import os_repairs
from diagnosis.unified_issue_intelligence import build_unified_issues
from healing import os_recovery_cooldown

PROJECT = Path(__file__).resolve().parent
OLD_POINT = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y%m%d%H%M%S")
BS = chr(92)


@pytest.fixture(autouse=True)
def clean_state():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def device(instance_id, code, device_class="AudioEndpoint"):
    return {"instance_id": instance_id, "name": "Test device", "device_class": device_class,
            "status": "Error", "config_manager_error_code": code, "has_error": True, "hardware_ids": []}


def failed_update(update_id, code):
    return {"recent_activity": [
        {"update_id": update_id, "title": update_id, "result_code": 4, "error_code": code, "timestamp": "2026-11-01"},
        {"update_id": update_id, "title": update_id, "result_code": 4, "error_code": code, "timestamp": "2026-11-02"}],
        "pending_update_records": []}


# One synthetic report per repair, and the finding (category, target) it must produce.
CASES = {
    "reset_windows_update_components": ({"windows_update": failed_update("KB1", "0x80070002")},
                                        ("Windows Update", "KB1")),
    "repair_component_store": ({"windows_update": failed_update("KB2", "0x800F0831")},
                               ("System Integrity", "Windows component store")),
    "repair_system_files": ({"windows_update": failed_update("KB2", "0x800F0831")},
                            ("System Integrity", "Protected system files")),
    "reinstall_device_driver": ({"device_health": {"devices": [device("HDAUDIO" + BS + "FUNC_01&VEN_1", 28)]}},
                                ("Device", "Test device")),
    "enable_windows_device": ({"device_health": {"devices": [device("HDAUDIO" + BS + "FUNC_01&VEN_2", 22)]}},
                              ("Device", "Test device")),
    "repair_disk_volume": ({"disk_health": {"volumes": [{"drive_letter": "D:", "filesystem": "NTFS"}],
                                            "physical_disks": []},
                            "event_logs": {"events": [{"source": "Ntfs", "event_id": 55,
                                                       "message": "corruption on volume D: found"}]}},
                           ("Disk volume", "D:")),
    "create_restore_point": ({"restore_health": {"restore_points": [{"created": OLD_POINT}],
                                                 "shadow_storage": [{"near_limit": False}], "errors": []}},
                             ("Restore points", "System Restore")),
    "restore_service_startup_type": ({"services": {"services": [
        {"name": "BITS", "display_name": "BITS", "status": "Stopped", "start_type": "Disabled", "healthy": False}]}},
        ("Windows service", "BITS")),
    "reset_winsock": ({"network_stack": {"loopback_ok": False, "winsock_error": 10106, "error": "OSError"}},
                      ("Network stack", "Winsock catalog")),
    "repair_wmi_repository": ({"errors": ["Services: WMI query failed 0x80041010"]}, ("WMI", "WMI repository")),
}


def scan_of(extra):
    report = {"services": {"services": []}, "event_logs": {"events": []}, **extra}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return os_repairs.collect_os_repair_scan(report=report)


def register_entry(scan, category, target):
    register = os_repairs.build_unified_issue_register(scan)
    return next(item for item in register
                if item["category"] == category and item["affected_component"] == target)


# ------------------------------------------------------------ 1. administrator
def test_administrator_status_reports_both_states_and_fails_closed():
    assert os_repairs.administrator_status(lambda: True)["is_admin"] is True
    not_admin = os_repairs.administrator_status(lambda: False)
    assert not_admin["is_admin"] is False and "Run as administrator" in not_admin["detail"]

    def broken():
        raise OSError("no token")
    assert os_repairs.administrator_status(broken)["is_admin"] is False


def _render_card(scan, issue, proposal, *, admin):
    from streamlit.testing.v1 import AppTest
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    func = next(node for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == "render_os_finding")
    button_helper = next(node for node in ast.parse(source).body
                         if isinstance(node, ast.FunctionDef) and node.name == "action_button")
    script = f'''
import sys, json, threading
sys.path.insert(0, {str(PROJECT)!r})
from datetime import datetime
import streamlit as st
import healing.os_command
healing.os_command.is_administrator = lambda: {admin!r}
from dashboard.os_repairs import (DECISION_SOURCE_LABELS, os_ai_cache_key, os_ai_presentation,
    os_scan_generation, os_finding_render_identity, os_repair_action_label, os_repair_button_keys,
    administrator_status, os_repair_outcome_view,
    service_evaluation_view, service_failure_memory_view, service_start_outcome_lines, service_start_path)
_REPAIR_LOCK = threading.Lock()
from healing.read_only import read_only_enabled
READ_ONLY_BUTTON_HELP = "read-only"
{ast.get_source_segment(source, button_helper)}
def _fail(*a, **k): raise AssertionError("backend call during render")
get_or_run_os_ai_investigation = explain_os_issue = execute_pending = reject_pending = _fail
collect_os_repair_scan = prepare_os_ai_approval = stage_os_ai_approval = _fail
execute_staged_os_ai_repair = collect_os_finding_investigations = prune_os_ai_cache = _fail
{ast.get_source_segment(source, func)}
st.session_state["os_repair_scan"] = json.loads({json.dumps(json.dumps(scan, default=str))})
st.session_state["snapshot"] = {{}}
render_os_finding(json.loads({json.dumps(json.dumps(issue, default=str))}),
                  json.loads({json.dumps(json.dumps(proposal, default=str))}), render_id="t")
'''
    return AppTest.from_string(script, default_timeout=30).run()


@pytest.mark.parametrize("admin", [False, True])
def test_repair_card_says_when_the_repair_will_be_blocked_without_admin(admin):
    scan = scan_of(CASES["repair_wmi_repository"][0])
    issue = next(item for item in scan["issues"] if item["category"] == "WMI")
    app = _render_card({"report": {}, "issues": [issue], "proposals": scan["proposals"]}, issue,
                       scan["proposals"][0], admin=admin)
    assert not app.exception
    warned = any("Not running as administrator" in item.value for item in app.warning)
    assert warned is (not admin)
    assert "Approve & Repair" in [button.label for button in app.button]     # approval is unchanged


def test_os_page_shows_the_administrator_banner():
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    page = source[source.index('if active_page == "OS Repairs":'):]
    assert "administrator_status()" in page[:600]


# ------------------------------------------------------- 2. issue register
@pytest.mark.parametrize("action", sorted(CASES))
def test_every_extended_repair_is_registered_as_repairable(action):
    extra, (category, target) = CASES[action]
    scan = scan_of(extra)
    assert action in [item["selected_action"] for item in scan["proposals"]]
    entry = register_entry(scan, category, target)
    assert entry["finding_bucket"] == "repairable_active"
    assert entry["repairability"] == "repairable"
    assert entry["approval_requirements"]["exact_action"] == action


def test_a_targeted_proposal_only_matches_its_own_finding():
    scan = scan_of({"disk_health": {"volumes": [{"drive_letter": "D:", "filesystem": "NTFS"},
                                                {"drive_letter": "E:", "filesystem": "FAT32"}],
                                    "physical_disks": []},
                    "event_logs": {"events": [
                        {"source": "Ntfs", "event_id": 55, "message": "corruption on volume D: found"},
                        {"source": "Ntfs", "event_id": 55, "message": "corruption on volume E: found"}]}})
    assert [item["target_device"] for item in scan["proposals"]] == ["D:"]
    assert register_entry(scan, "Disk volume", "D:")["finding_bucket"] == "repairable_active"
    other = register_entry(scan, "Disk volume", "E:")
    assert other["finding_bucket"] != "repairable_active" and other["approval_requirements"]["required"] is False


def test_untargeted_proposals_keep_their_old_matching():
    finding = {"category": "Event log", "target": "Svc", "group_id": "g1", "status": "2 historical occurrence(s)",
               "event_ids": [7031], "issue": "Service crashed.", "severity": "Error"}
    proposal = {"selected_action": "restart_approved_app", "event_log_group": {"group_id": "g1"},
                "approval_request": {"approval_id": "x"}}
    entry = build_unified_issues({}, scan_findings=[finding], proposals=[proposal])[0]
    assert entry["finding_bucket"] == "historical"            # unchanged for event-log proposals
    assert entry["approval_requirements"]["exact_action"] == "restart_approved_app"


def test_needs_ai_evaluation_services_are_not_counted_repairable():
    record = {"name": "Themes", "display_name": "Themes", "status": "stopped", "start_type": "automatic",
              "start_type_detail": "automatic", "trigger_start": False, "delayed_start": False,
              "win32_exit_code": 0, "binary_path": "C:" + BS + "Windows" + BS + "system32" + BS + "svchost.exe -k x",
              "service_type": "Share Process", "dependencies": [], "dependency_groups": [], "dependents": [],
              "last_exit_code_nonzero": False, "monitored_by_autoheal": False, "access_denied": False,
              "errors": []}
    scan = scan_of({"service_inventory": {"read_only": True, "services": [record], "errors": []}})
    assert scan["ai_gated_candidates"]
    assert register_entry(scan, "Windows service inventory", "Themes")["finding_bucket"] == "manual_recovery"


# ---------------------------------------------------------- 3. outcomes
@pytest.mark.parametrize("status, verification, level, words", [
    ("pending_restart", "pending_restart", "info", "awaiting a Windows restart"),
    ("applied_pending_restart", None, "info", "awaiting a Windows restart"),
    ("partial", "partial", "warning", "partly completed"),
    ("applied_partially_verified", None, "warning", "partly completed"),
    ("completed", "verified", "success", "verification passed"),
    ("already_healthy", "verified", "success", "No action needed"),
    ("blocked", None, "info", "not run"),
    ("failed", "failed", "error", "failed"),
    ("verification_failed", "failed", "error", "verification_failed"),
])
def test_outcome_view_keeps_each_classification(status, verification, level, words):
    view = os_repairs.os_repair_outcome_view(status, verification)
    assert view["level"] == level and words in view["text"]


def test_verification_keeps_partial_and_pending_restart():
    finding = {"category": "WMI", "target": "WMI repository"}
    assert os_repairs._os_verification({"status": "partial", "verification_outcome": "partial"}, {},
                                       finding, "reset_windows_update_components")[0] == "partial"
    assert os_repairs._os_verification({"status": "pending_restart", "verification_outcome": "pending_restart"},
                                       {}, finding, "reset_winsock")[0] == "pending_restart"
    assert os_repairs._os_verification({"status": "verification_failed", "verification_outcome": "failed"},
                                       {}, finding, "repair_wmi_repository")[0] == "failed"


def _winsock_decision(finding, proposal):
    return {"issue_id": agent_controller._os_finding_id(finding), "diagnosis": "Winsock catalog damaged.",
            "supporting_evidence": [{"tool": "analyze_network", "path": "/status"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "reset_winsock", "candidate_id": proposal["proposal_id"], "target": {},
            "parameters": {}, "reason": "Provider error 10106.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""}}


@pytest.mark.parametrize("dispatched, expected", [
    ({"status": "pending_restart", "verification_outcome": "pending_restart", "execution_attempted": True},
     "applied_pending_restart"),
    ({"status": "partial", "verification_outcome": "partial", "execution_attempted": True},
     "applied_partially_verified"),
    ({"status": "completed", "verification_outcome": "verified", "execution_attempted": True},
     "completed_and_verified"),
    ({"status": "verification_failed", "verification_outcome": "failed", "execution_attempted": True},
     "attempted_failed"),
    ({"status": "failed", "verification_outcome": "failed", "execution_attempted": True}, "attempted_failed"),
])
def test_staged_ai_repair_reports_the_real_outcome(dispatched, expected):
    extra = CASES["reset_winsock"][0]
    scan = scan_of(extra)
    finding = next(item for item in scan["issues"] if item["category"] == "Network stack")
    proposal = scan["proposals"][0]
    investigations = [{"tool": "analyze_network", "result": {"status": "completed",
                                                             "result": {"status": "degraded"}}}]
    with patch("healing.os_command.is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, _winsock_decision(finding, proposal), investigations,
            agent_controller._os_finding_id(finding), proposal["proposal_id"])
        assert prepared["status"] == "ready", prepared
        pending = {}
        os_repairs.stage_os_ai_approval(pending, prepared, token="tok")
        result = os_repairs.execute_staged_os_ai_repair(
            pending, prepared["binding"]["binding_id"], "tok",
            scan_collector=lambda: scan_of(extra), evidence_collector=lambda *args: investigations,
            dispatcher=lambda *args: dict(dispatched))
    assert result["status"] == expected
    assert result["execution_result"]["status"] == dispatched["status"]       # raw outcome preserved


def test_history_labels_cover_the_new_statuses():
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert '"applied_pending_restart": "Repair applied; awaiting Windows restart"' in source
    assert '"applied_partially_verified"' in source


# ----------------------------------------------------- 4. fresh refresh
def test_refresh_after_repair_uses_a_fresh_scan():
    calls = []

    def collector(**kwargs):
        calls.append(kwargs)
        return {"report": {"fresh": True}, "issues": []}

    scan, fresh = os_repairs.refresh_os_scan_after_repair({"services": {"x": 1}}, {"old": True},
                                                          {"services": []}, collector=collector)
    assert fresh is True and scan["report"] == {"fresh": True}
    assert calls == [{"precollected": {"services": {"x": 1}}}]                 # never the old report


def test_refresh_falls_back_to_the_old_report_only_when_the_fresh_scan_fails():
    calls = []

    def collector(**kwargs):
        calls.append(kwargs)
        if "precollected" in kwargs:
            raise OSError("scan failed")
        return {"report": kwargs["report"], "issues": []}

    scan, fresh = os_repairs.refresh_os_scan_after_repair(None, {"old": True, "services": {"before": 1}},
                                                          {"after": 1}, collector=collector)
    assert fresh is False
    assert scan["report"] == {"old": True, "services": {"after": 1}}


def test_dashboard_refresh_no_longer_rebuilds_from_the_old_report():
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert "collect_os_repair_scan(report=report)" not in source
    assert "refresh_os_scan_after_repair(" in source


# ------------------------------------------------------- 5. duplicate cards
def test_a_disabled_allowlisted_service_gets_one_card():
    scan = scan_of(CASES["restore_service_startup_type"][0])
    cards = [item for item in scan["issues"] if item["category"] == "Windows service" and item["target"] == "BITS"]
    assert len(cards) == 1 and cards[0]["status"] == "Disabled"
    assignments = os_repairs.assign_os_proposals(scan["issues"], scan["proposals"])
    assert [proposal["selected_action"] for proposal in assignments.values()] == ["restore_service_startup_type"]


def test_other_unhealthy_services_still_get_their_card():
    scan = scan_of({"services": {"services": [
        {"name": "Dhcp", "display_name": "DHCP Client", "status": "Stopped", "start_type": "Disabled",
         "healthy": False},
        {"name": "BITS", "display_name": "BITS", "status": "Stopped", "start_type": "Automatic",
         "healthy": False, "state_expectation": "should_run"}]}})
    targets = [item["target"] for item in scan["issues"] if item["category"] == "Windows service"]
    assert targets.count("Dhcp") == 1 and targets.count("BITS") == 1
    assert [item["selected_action"] for item in scan["proposals"]] == ["start_windows_service"]
