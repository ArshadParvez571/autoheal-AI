"""Phase 2: the all-service inventory appears in the OS scan as read-only findings.

Synthetic reports only: nothing queries Windows, starts a service or repairs.
"""

from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard import os_repairs
from diagnosis import service_state_classifier as clf
from diagnosis.os_investigation_tools import os_investigation_tools_for
from healing import os_service_healing
from monitoring import os_services, system_health_report

SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
VENDOR = '"C:\\Program Files\\Vendor\\updater.exe"'


def svc(name, status="running", start_type="automatic", *, trigger=False, exit_code=0,
        path=SVCHOST, dependencies=(), display=None, monitored=False, **extra):
    record = {
        "name": name, "display_name": display or name, "status": status, "start_type": start_type,
        "start_type_detail": start_type, "trigger_start": trigger, "delayed_start": False,
        "win32_exit_code": exit_code, "exit_code_meaning": "meaning.", "binary_path": path,
        "dependencies": list(dependencies), "dependents": [],
        "last_exit_code_nonzero": (exit_code not in (0, 1077)) if status == "stopped" else None,
        "monitored_by_autoheal": monitored, "access_denied": False, "errors": [],
    }
    record.update(extra)
    return record


def report(services, events=(), monitored=()):
    return {
        "services": {"services": list(monitored)},
        "event_logs": {"events": list(events)},
        "service_inventory": {"read_only": True, "services": list(services), "errors": [],
                              "sources": {"service_control_manager": "ok", "cim": "ok", "registry": "ok"},
                              "collected_at": "2026-12-07T12:00:00"},
    }


def scan_of(services, **kwargs):
    return os_repairs.collect_os_repair_scan(report=report(services, **kwargs))


def inventory_findings(scan):
    return {item["target"]: item for item in scan["issues"]
            if item["category"] == os_repairs.INVENTORY_CATEGORY}


def buckets(scan):
    register = os_repairs.build_unified_issue_register(scan)
    return {item["affected_component"]: item["finding_bucket"] for item in register
            if item.get("category") == os_repairs.INVENTORY_CATEGORY}


PC = [
    svc("RpcSs"), svc("Spooler", "stopped", "manual"), svc("StiSvc", "stopped", trigger=True),
    svc("RemoteRegistry", "stopped", "disabled"), svc("brave", "stopped", path=VENDOR),
    svc("MapsBroker", "stopped", exit_code=50, display="Downloaded Maps Manager"),
    svc("Child", "stopped", dependencies=["Spooler"], exit_code=1068),
    svc("Themes", "stopped"),
    svc("Locked", status=None, start_type=None, trigger=None, access_denied=True),
    svc("Audiosrv", "stopped", monitored=True),
]


# ------------------------------------------------------------ findings
def test_only_services_that_need_a_look_become_findings():
    findings = inventory_findings(scan_of(PC))
    # Disabled services are listed too (RemoteRegistry: protected, so Enable Service is blocked).
    assert set(findings) == {"MapsBroker", "Child", "Themes", "Locked", "RemoteRegistry"}
    assert findings["RemoteRegistry"]["startup_enable"]["eligible_for_ai"] is False
    assert "stopped but normally runs automatically" in findings["MapsBroker"]["issue"]
    assert "Spooler" in findings["Child"]["issue"]
    assert "cannot tell" in findings["Themes"]["issue"]
    assert findings["Locked"]["status"] == "Unknown"


def test_findings_land_in_the_right_dashboard_sections():
    assert buckets(scan_of(PC)) == {
        "MapsBroker": "manual_recovery", "Child": "manual_recovery",
        "Themes": "manual_recovery", "Locked": "monitoring_limitation",   # Themes: needs AI evaluation
        "RemoteRegistry": "informational"}                                 # disabled + protected


def test_normal_idle_vendor_and_running_services_are_summary_only():
    scan = scan_of(PC)
    findings = inventory_findings(scan)
    for name in ("RpcSs", "Spooler", "StiSvc", "brave"):
        assert name not in findings
    summary = scan["service_inventory"]["summary"]
    assert summary["total"] == 10 and summary[clf.IDLE_DEMAND_OR_TRIGGER] == 2
    assert summary[clf.DISABLED_OR_POLICY] == 1 and summary[clf.VENDOR_SELF_STOPPING] == 1
    assert scan["service_inventory"]["available"] is True


def test_monitored_services_are_left_to_the_existing_12_service_path():
    findings = inventory_findings(scan_of(PC))
    assert "Audiosrv" not in findings


def test_service_seen_running_earlier_becomes_unexpectedly_stopped():
    os_repairs.clear_service_running_history()
    scan_of([svc("Themes", "running")])                        # first scan: running
    findings = inventory_findings(scan_of([svc("Themes", "stopped")]))
    themes = findings["Themes"]
    assert themes["service_classification"]["classification"] == clf.UNEXPECTEDLY_STOPPED
    assert "on purpose" in themes["rule_based_explanation"]
    assert themes["severity"] == "Warning"


def test_running_history_can_be_cleared():
    scan_of([svc("Themes", "running")])
    os_repairs.clear_service_running_history()
    findings = inventory_findings(scan_of([svc("Themes", "stopped")]))
    assert findings["Themes"]["service_classification"]["classification"] == clf.STOPPED_NO_HISTORY


def test_recent_failure_events_are_used():
    stamp = (datetime.now() - timedelta(hours=2)).isoformat(timespec="seconds")
    events = [{"source": "Service Control Manager", "event_id": 7031, "severity": "Error",
               "timestamp": stamp, "message": "The Themes service terminated unexpectedly."}]
    finding = inventory_findings(scan_of([svc("Themes", "stopped")], events=events))["Themes"]
    assert finding["service_classification"]["confidence"] == "high"


# --------------------------------------------------------------- safety
def test_inventory_never_creates_proposals_or_changes_policy():
    scan = scan_of(PC)
    assert scan["proposals"] == []
    for finding in inventory_findings(scan).values():
        assert finding["proposed_action"] is None
        assert finding["repairability"] in {"not automatically repairable", "needs_ai_evaluation"}
    assert len(os_services.WINDOWS_SERVICES) == 12
    assert os_service_healing.ALLOWED_SERVICE_NAMES == frozenset(
        {"wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time"})


def test_inventory_findings_get_only_the_inventory_investigation_tool():
    for finding in inventory_findings(scan_of(PC)).values():
        assert os_investigation_tools_for(finding) == ("investigate_service_inventory",)


def test_ai_cannot_start_a_service_from_an_inventory_finding():
    scan = scan_of(PC)
    finding = inventory_findings(scan)["MapsBroker"]
    decision = {
        "issue_id": agent_controller._os_finding_id(finding), "diagnosis": "Stopped.",
        "supporting_evidence": [], "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "candidate_id": "invented",
        "target": {"service_name": "MapsBroker"}, "parameters": {}, "reason": "Start it.",
        "confidence": "high", "manual_review": {"required": False, "recommendation": ""}}
    with patch("healing.os_service_healing._is_administrator", return_value=True):
        result = agent_controller.validate_os_decision(
            decision, {"os_findings": [finding], "os_proposals": scan["proposals"]}, [])
    assert result["selected_action"] == "manual_review"


def test_missing_inventory_is_handled():
    scan = os_repairs.collect_os_repair_scan(report={"services": {"services": []}})
    assert inventory_findings(scan) == {}
    assert scan["service_inventory"]["available"] is False
    assert os_repairs.service_inventory_rows(scan) == []


# -------------------------------------------------------------- display
def test_inventory_rows_put_unexpected_services_first():
    os_repairs.clear_service_running_history()
    rows = os_repairs.service_inventory_rows(scan_of(PC))
    assert len(rows) == 10
    assert rows[0]["Name"] == "MapsBroker" and rows[0]["Assessment"] == "Unexpectedly stopped"
    assert rows[-1]["Assessment"] == "Running"
    audio = next(row for row in rows if row["Name"] == "Audiosrv")
    assert audio["Monitored by AutoHeal"] == "Yes"
    assert set(os_repairs.SERVICE_CLASS_LABELS) == set(clf.CLASSIFICATIONS)


# ---------------------------------------------------------- health report
def test_health_report_includes_the_inventory_section():
    inventory = {"read_only": True, "services": [svc("Themes")], "summary": {}, "errors": ["note"]}
    names = ("_collect_resources", "check_network", "get_os_info", "get_windows_services_status",
             "get_service_recovery_configuration", "get_windows_event_logs", "get_restart_status",
             "get_windows_update_status", "get_windows_activation_status", "get_disk_health",
             "get_restore_health", "get_hardware_info", "get_device_health", "get_tpm_bitlocker_health")
    patches = [patch.object(system_health_report, name, return_value={"errors": []}) for name in names]
    for item in patches:
        item.start()
    try:
        with patch.object(system_health_report, "get_windows_service_inventory", return_value=inventory):
            result = system_health_report.get_system_health_report()
    finally:
        for item in patches:
            item.stop()
    assert result["service_inventory"] is inventory
    assert "service_inventory: note" in result["errors"]
    assert "service_inventory" in result["timings"]["collectors"]


def test_tests_never_read_the_real_service_list():
    # conftest replaces the collector; this guards that safety net.
    assert system_health_report.get_windows_service_inventory()["services"] == []
