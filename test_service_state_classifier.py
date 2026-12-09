"""Tests for the pure, read-only service state classifier (Phase 1).

Synthetic inventory records and events only: nothing queries or changes Windows.
"""

from datetime import datetime

import pytest

from diagnosis import service_state_classifier as clf
from healing import os_service_healing
from monitoring import os_services

NOW = datetime(2026, 12, 7, 12, 0, 0)
ROOT = "C:\\Windows"
SVCHOST = "C:\\WINDOWS\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
VENDOR = '"C:\\Program Files (x86)\\Vendor\\Update\\updater.exe" --service'


def svc(name, status="stopped", start_type="automatic", *, trigger=False, delayed=False,
        exit_code=0, path=SVCHOST, dependencies=(), display=None, **extra):
    record = {
        "name": name, "display_name": display or name, "status": status, "start_type": start_type,
        "trigger_start": trigger, "delayed_start": delayed, "start_type_detail": start_type,
        "win32_exit_code": exit_code, "binary_path": path, "dependencies": list(dependencies),
        "last_exit_code_nonzero": (exit_code not in (0, 1077)) if status == "stopped" and exit_code is not None else None,
        "exit_code_meaning": "meaning.", "monitored_by_autoheal": False, "access_denied": False,
    }
    record.update(extra)
    return record


def scm_event(message, event_id=7031, timestamp="2026-12-06T10:00:00", source="Service Control Manager"):
    return {"source": source, "event_id": event_id, "timestamp": timestamp, "message": message}


def classify(record, **kwargs):
    kwargs.setdefault("now", NOW)
    kwargs.setdefault("system_root", ROOT)
    return clf.classify_service(record, **kwargs)


# --------------------------------------------------------------- the classes
def test_running_service():
    result = classify(svc("Themes", "running"))
    assert result["classification"] == clf.RUNNING and result["expected_to_run"] is True


@pytest.mark.parametrize("record", [
    svc("Spooler", start_type="manual"),
    svc("StiSvc", trigger=True),
    svc("sppsvc", trigger=True, delayed=True, start_type="delayed automatic"),
])
def test_manual_and_trigger_start_services_are_normal_when_idle(record):
    result = classify(record)
    assert result["classification"] == clf.IDLE_DEMAND_OR_TRIGGER
    assert result["expected_to_run"] is False


def test_disabled_service_is_intentional_or_policy():
    result = classify(svc("RemoteRegistry", start_type="disabled", exit_code=1077))
    assert result["classification"] == clf.DISABLED_OR_POLICY
    assert "on purpose" in result["reasons"][0]


def test_themes_like_manual_stop_needs_running_history():
    themes = svc("Themes", display="Themes")
    # No history: AutoHeal cannot tell, so it does not claim a fault.
    assert classify(themes)["classification"] == clf.STOPPED_NO_HISTORY
    assert classify(themes, previously_running=set())["classification"] == clf.STOPPED_NO_HISTORY
    assert classify(themes)["confidence"] == "low"
    # Seen running before: unexpectedly stopped, but honestly labelled.
    result = classify(themes, previously_running={"themes"})
    assert result["classification"] == clf.UNEXPECTEDLY_STOPPED and result["confidence"] == "medium"
    assert any("on purpose" in reason for reason in result["reasons"])
    assert result["expected_to_run"] is True


def test_failure_exit_code_marks_automatic_service_unexpectedly_stopped():
    result = classify(svc("MapsBroker", delayed=True, start_type="delayed automatic", exit_code=50))
    assert result["classification"] == clf.UNEXPECTEDLY_STOPPED and result["confidence"] == "medium"
    assert any("exit code 50" in reason for reason in result["reasons"])


def test_recent_failure_events_raise_confidence():
    events = [scm_event("The Themes service terminated unexpectedly.")]
    result = classify(svc("Themes"), events=events)
    assert result["classification"] == clf.UNEXPECTEDLY_STOPPED and result["confidence"] == "high"
    assert result["evidence"]["recent_failure_events"] == 1


def test_display_name_matches_events():
    events = [scm_event("The Windows Search service terminated unexpectedly.")]
    result = classify(svc("WSearch", display="Windows Search"), events=events)
    assert result["evidence"]["recent_failure_events"] == 1


@pytest.mark.parametrize("event", [
    scm_event("The Themes service terminated unexpectedly.", timestamp="2026-11-01T10:00:00"),  # too old
    scm_event("The Themes service entered the stopped state.", event_id=7036),                # not a failure
    scm_event("The Themes service terminated unexpectedly.", source="Application Error"),      # wrong source
    scm_event("The Print Spooler service terminated unexpectedly."),                            # other service
])
def test_irrelevant_events_are_not_failure_evidence(event):
    result = classify(svc("Themes"), events=[event])
    assert result["evidence"]["recent_failure_events"] == 0
    assert result["classification"] == clf.STOPPED_NO_HISTORY


def test_undated_events_are_counted_but_never_escalate():
    events = [scm_event("The Themes service terminated unexpectedly.", timestamp="yesterday")]
    result = classify(svc("Themes"), events=events)
    assert result["evidence"]["undated_failure_events"] == 1
    assert result["classification"] == clf.STOPPED_NO_HISTORY


def test_failure_events_on_a_manual_service_do_not_make_it_unexpected():
    events = [scm_event("The Spooler service terminated unexpectedly.")]
    result = classify(svc("Spooler", start_type="manual", exit_code=1067), events=events)
    assert result["classification"] == clf.IDLE_DEMAND_OR_TRIGGER
    assert any("failure event" in reason for reason in result["reasons"])


def test_vendor_updater_that_stopped_cleanly():
    result = classify(svc("GoogleUpdaterService", path=VENDOR), previously_running={"GoogleUpdaterService"})
    assert result["classification"] == clf.VENDOR_SELF_STOPPING
    assert result["evidence"]["windows_hosted"] is False


def test_vendor_service_with_failure_exit_is_still_unexpected():
    result = classify(svc("VendorSvc", path=VENDOR, exit_code=1067))
    assert result["classification"] == clf.UNEXPECTEDLY_STOPPED


def test_blocked_by_stopped_dependency():
    inventory = {"RpcSs": svc("RpcSs", "running"), "Base": svc("Base", start_type="manual")}
    record = svc("Child", dependencies=["RPCSS", "base"], exit_code=1068)
    result = classify(record, inventory_by_name=inventory)
    assert result["classification"] == clf.BLOCKED_BY_DEPENDENCY
    assert [item["name"] for item in result["evidence"]["stopped_dependencies"]] == ["Base"]


def test_running_dependencies_do_not_block():
    inventory = {"RpcSs": svc("RpcSs", "running")}
    result = classify(svc("Child", dependencies=["RpcSs"]), inventory_by_name=inventory,
                      previously_running={"Child"})
    assert result["classification"] == clf.UNEXPECTEDLY_STOPPED


# ----------------------------------------------------------- missing evidence
@pytest.mark.parametrize("change, text", [
    ({"status": None}, "status could not be read"),
    ({"start_type": None}, "startup type could not be read"),
    ({"trigger_start": None}, "trigger-start setting could not be read"),
    ({"status": "start_pending"}, "changing state"),
    ({"name": None}, "no name"),
    ({"start_type": "boot"}, "not classified"),
])
def test_missing_or_unusual_evidence_is_unknown(change, text):
    record = svc("Themes")
    record.update(change)
    result = classify(record, previously_running={"Themes"},
                      events=[scm_event("The Themes service terminated unexpectedly.")])
    assert result["classification"] == clf.UNKNOWN and result["confidence"] == "low"
    assert text in " ".join(result["reasons"])


def test_third_party_clean_stop_without_exit_zero_is_insufficient_evidence():
    record = svc("Vendor", path=VENDOR, exit_code=1077)
    assert classify(record)["classification"] == clf.INSUFFICIENT_EVIDENCE == clf.UNKNOWN


def test_unknown_program_path_never_counts_as_windows_or_vendor():
    result = classify(svc("Odd", path=None), previously_running={"Odd"})
    assert result["evidence"]["windows_hosted"] is None
    assert result["classification"] == clf.UNKNOWN


def test_access_denied_record_without_data_is_unknown():
    record = svc("Locked", status=None, start_type=None, trigger=None, path=None, access_denied=True)
    result = classify(record)
    assert result["classification"] == clf.UNKNOWN and result["evidence"]["access_denied"] is True


def test_non_dict_record_is_unknown():
    assert classify(None)["classification"] == clf.UNKNOWN


@pytest.mark.parametrize("path, expected", [
    (SVCHOST, True),
    ('"C:\\Windows\\System32\\spoolsv.exe"', True),
    ("\\SystemRoot\\System32\\drivers\\x.sys", True),
    ("%SystemRoot%\\system32\\lsass.exe", True),
    (VENDOR, False),
    ("C:\\Program Files\\App\\svc.exe -run", False),
    ("C:\\WindowsApps\\fake.exe", False),
    ("", None), (None, None),
])
def test_windows_hosted_path_detection(path, expected):
    assert clf.windows_hosted(path, ROOT) is expected


# ---------------------------------------------------------- whole inventory
def test_classify_inventory_summary_and_read_only_contract():
    inventory = {"services": [
        svc("Themes", "running"), svc("StiSvc", trigger=True), svc("Spooler", start_type="manual"),
        svc("RemoteRegistry", start_type="disabled"), svc("brave", path=VENDOR),
        svc("MapsBroker", exit_code=50), svc("Locked", status=None), "not a record",
    ], "errors": ["one source failed"]}
    result = clf.classify_inventory(inventory, now=NOW, system_root=ROOT)
    assert result["read_only"] is True and result["inventory_errors"] == ["one source failed"]
    summary = result["summary"]
    assert summary["total"] == 7
    assert summary[clf.RUNNING] == 1 and summary[clf.IDLE_DEMAND_OR_TRIGGER] == 2
    assert summary[clf.DISABLED_OR_POLICY] == 1 and summary[clf.VENDOR_SELF_STOPPING] == 1
    assert summary[clf.UNEXPECTEDLY_STOPPED] == 1 and summary[clf.UNKNOWN] == 1
    for item in result["services"]:
        assert item["classification"] in clf.CLASSIFICATIONS
        assert "proposed_action" not in item and "approval" not in item


def test_classify_inventory_handles_empty_input():
    result = clf.classify_inventory(None, now=NOW)
    assert result["summary"]["total"] == 0 and result["services"] == []


def test_inputs_are_not_modified():
    record = svc("Themes")
    before = dict(record)
    classify(record, previously_running={"Themes"})
    assert record == before


def test_phase_one_changes_no_repair_policy():
    assert len(os_services.WINDOWS_SERVICES) == 12
    assert os_service_healing.ALLOWED_SERVICE_NAMES == frozenset(
        {"wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time"})
