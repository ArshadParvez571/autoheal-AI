"""Mocked tests for filesystem spot-fix and restore point creation (extended OS repairs 5-6/10).

All PowerShell calls go to fakes; no volume is scanned or repaired for real.
"""

import json
import subprocess
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import os_volume_diagnosis as vol
from healing import auto_repair, os_command, os_disk_repair_healing as disk, os_recovery_cooldown
from healing.outcome_analysis import analyze_outcome
from healing.repair_approval import build_approval_request
from healing.repair_registry import TARGET_NONE, TARGET_VOLUME, get_capability

DISK, RESTORE = "repair_disk_volume", "create_restore_point"


def approved(action, drive=None):
    return {**build_approval_request(action, target_device=drive), "approved": True}


def ok(data):
    return {"returncode": 0, "stdout": json.dumps(data) if isinstance(data, dict) else data, "stderr": ""}


class FakePS:
    def __init__(self, responses):
        self.responses = list(responses)
        self.scripts = []

    def __call__(self, script, timeout):
        self.scripts.append(script)
        if not self.responses:
            raise AssertionError("unexpected PowerShell call: " + script[:80])
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def ps(monkeypatch):
    monkeypatch.setattr(os_command, "run_fixed", lambda *a, **k: pytest.fail("real command attempted"))
    monkeypatch.setenv("SystemDrive", "C:")
    monkeypatch.setattr(config, "OS_ALLOW_DISK_REPAIR", True)
    monkeypatch.setattr(config, "OS_ALLOW_RESTORE_POINT", True)
    os_recovery_cooldown.clear()

    def install(*responses):
        fake = FakePS(responses)
        monkeypatch.setattr(disk, "_powershell", fake)
        return fake
    yield install
    os_recovery_cooldown.clear()


def scan(result, fs="NTFS", drive_type="Fixed"):
    return ok({"file_system": fs, "drive_type": drive_type, "scan": result})


def repair(drive="D:", approval="auto", admin=True):
    approval = approved(DISK, drive) if approval == "auto" else approval
    return disk.repair_disk_volume(drive, approval=approval, is_administrator=lambda: admin)


# ---- volume diagnosis / policy ----------------------------------------------------------

def ntfs_event(event_id=55, drive="D"):
    return {"source": "Ntfs", "event_id": event_id, "severity": "Error", "timestamp": "2026-12-01T10:00:00Z",
            "message": f"A corruption was discovered in the file system structure on volume {drive}:."}


def disk_health(drive="D:", fs="NTFS", physical="Healthy"):
    return {"volumes": [{"drive_letter": "C:", "filesystem": "NTFS"}, {"drive_letter": drive, "filesystem": fs}],
            "physical_disks": [{"name": "SSD", "health_status": physical}]}


def test_volume_finding_for_data_volume(monkeypatch):
    monkeypatch.setenv("SystemDrive", "C:")
    findings = vol.diagnose_volume_repairs(disk_health(), [ntfs_event(55), ntfs_event(98), ntfs_event(7)])
    assert len(findings) == 1 and findings[0]["drive_letter"] == "D:"
    assert findings[0]["event_ids"] == [55, 98] and vol.volume_repair_is_justified(findings[0])


@pytest.mark.parametrize("health, events, drive", [
    (disk_health(), [ntfs_event(55, "C")], "C:"),                 # system volume
    (disk_health(fs="FAT32"), [ntfs_event(55)], "D:"),            # not NTFS
    (disk_health(physical="Warning"), [ntfs_event(55)], "D:"),    # physical disk warning
    (disk_health(drive="E:"), [ntfs_event(55)], "D:"),            # unknown volume
])
def test_volume_policy_fails_closed(monkeypatch, health, events, drive):
    monkeypatch.setenv("SystemDrive", "C:")
    findings = vol.diagnose_volume_repairs(health, events)
    assert findings and not vol.volume_repair_is_justified(findings[0])


def test_unrelated_events_produce_no_volume_finding():
    events = [{"source": "Disk", "event_id": 7, "message": "bad block on volume D:"},
              {"source": "Ntfs", "event_id": 55, "message": "no drive letter here"}]
    assert vol.diagnose_volume_repairs(disk_health(), events) == []


# ---- repair_disk_volume healer ----------------------------------------------------------

def test_disk_requires_exact_volume_approval(ps):
    fake = ps()
    assert repair(approval=None)["status"] == "awaiting_approval"
    assert repair(approval=approved(DISK, "E:"))["status"] == "awaiting_approval"
    assert fake.scripts == []


@pytest.mark.parametrize("drive", ["C:", "D", "D:\\..", "D:; Format-Volume", "", None])
def test_disk_rejects_system_or_malformed_volume(ps, drive):
    fake = ps()
    assert repair(drive=drive, approval=approved(DISK, "D:"))["status"] == "blocked"
    assert fake.scripts == []


def test_disk_requires_admin_and_switch(ps, monkeypatch):
    fake = ps()
    assert repair(admin=False)["status"] == "blocked"
    monkeypatch.setattr(config, "OS_ALLOW_DISK_REPAIR", False)
    assert repair()["status"] == "blocked"
    assert fake.scripts == []


@pytest.mark.parametrize("response, status", [
    (scan("NoErrorsFound"), "already_healthy"),
    (scan("FullRepairNeeded"), "blocked"),
    (scan("ScanNeeded"), "blocked"),
    (scan("SpotFixNeeded", fs="ReFS"), "blocked"),
    (scan("SpotFixNeeded", drive_type="Removable"), "blocked"),
    (scan("Something new"), "blocked"),
    ({"returncode": 1, "stdout": "", "stderr": "Access denied"}, "blocked"),
    (subprocess.TimeoutExpired("powershell", 900), "blocked"),
])
def test_disk_precheck_gates_the_repair(ps, response, status):
    fake = ps(response)
    result = repair()
    assert result["status"] == status and result["execution_attempted"] is False
    assert len(fake.scripts) == 1 and "-Scan" in fake.scripts[0] and "-SpotFix" not in fake.scripts[0]


def test_disk_spotfix_verified(ps):
    fake = ps(scan("SpotFixNeeded"), ok("NoErrorsFound"), scan("NoErrorsFound"))
    result = repair()
    assert result["status"] == "completed"
    assert "Repair-Volume -DriveLetter 'D' -SpotFix" in fake.scripts[1]
    assert all("Format" not in script and "/r" not in script for script in fake.scripts)
    assert analyze_outcome(DISK, result)["outcome"] == "resolved"
    assert os_recovery_cooldown.active(DISK, "D:")


def test_disk_spotfix_failure_and_unverified(ps):
    ps(scan("SpotFixNeeded"), {"returncode": 1, "stdout": "", "stderr": "in use"})
    assert repair()["status"] == "failed"
    os_recovery_cooldown.clear()
    ps(scan("SpotFixNeeded"), ok("x"), scan("FullRepairNeeded"))
    assert repair()["status"] == "verification_failed"


# ---- restore point --------------------------------------------------------------------------

def wmi_time(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y%m%d%H%M%S.000000-000")


def restore_state(protected=True, sequence=10, days_ago=30, description="Windows Update"):
    if sequence is None:
        return ok({"protected": protected, "newest_sequence": None, "newest_created": None,
                   "newest_description": None})
    return ok({"protected": protected, "newest_sequence": sequence, "newest_created": wmi_time(days_ago),
               "newest_description": description})


def restore(approval="auto", admin=True):
    approval = approved(RESTORE) if approval == "auto" else approval
    return disk.create_restore_point(None, approval=approval, is_administrator=lambda: admin)


def test_restore_policy_from_monitor_data():
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    base = {"shadow_storage": [{"near_limit": False}], "errors": []}
    old = vol.diagnose_restore_point({**base, "restore_points": [{"created": "20261101100000.000000-000"}]}, now=now)
    assert old["newest_age_days"] == 33 and vol.restore_point_is_justified(old)
    none = vol.diagnose_restore_point({**base, "restore_points": []}, now=now)
    assert none["newest_age_days"] is None and vol.restore_point_is_justified(none)
    recent = {**base, "restore_points": [{"created": "20261203100000.000000-000"}]}
    assert vol.diagnose_restore_point(recent, now=now) is None
    assert vol.diagnose_restore_point({**base, "restore_points": [{"created": "garbage"}]}, now=now) is None


@pytest.mark.parametrize("restore_health", [
    {"shadow_storage": [], "restore_points": [], "errors": []},                       # protection off
    {"shadow_storage": [{"near_limit": True}], "restore_points": [], "errors": []},   # would evict points
    {"shadow_storage": [{}], "restore_points": [], "errors": []},                     # unknown -> closed
    {"shadow_storage": [{"near_limit": False}], "restore_points": [],
     "errors": ["System Restore points: access denied"]},
])
def test_restore_policy_fails_closed(restore_health):
    finding = vol.diagnose_restore_point(restore_health)
    assert finding is not None and not vol.restore_point_is_justified(finding)


def test_restore_requires_approval_admin_switch(ps, monkeypatch):
    fake = ps()
    assert restore(approval=None)["status"] == "awaiting_approval"
    assert restore(approval=approved(DISK, "D:"))["status"] == "awaiting_approval"
    assert restore(admin=False)["status"] == "blocked"
    monkeypatch.setattr(config, "OS_ALLOW_RESTORE_POINT", False)
    assert restore()["status"] == "blocked"
    assert fake.scripts == []


def test_restore_never_enables_protection(ps):
    fake = ps(restore_state(protected=False))
    result = restore()
    assert result["status"] == "blocked" and "never turns it on" in result["reason"]
    assert len(fake.scripts) == 1 and "Enable-ComputerRestore" not in fake.scripts[0]


def test_recent_point_means_already_healthy(ps):
    ps(restore_state(days_ago=1))
    assert restore()["status"] == "already_healthy"


def test_restore_point_created_and_verified(ps):
    fake = ps(restore_state(), restore_state(),
              ok(""), restore_state(sequence=11, days_ago=0, description=disk.RESTORE_DESCRIPTION))
    result = restore()
    assert result["status"] == "completed" and result["verification"]["restore_point_sequence"] == 11
    assert "Checkpoint-Computer -Description 'AutoHeal AI protective restore point'" in fake.scripts[2]
    assert analyze_outcome(RESTORE, result)["outcome"] == "resolved"


def test_restore_point_first_ever(ps):
    ps(restore_state(sequence=None), restore_state(sequence=None),
       ok(""), restore_state(sequence=1, days_ago=0, description=disk.RESTORE_DESCRIPTION))
    assert restore()["status"] == "completed"


def test_restore_throttled_by_windows_is_not_claimed(ps):
    ps(restore_state(), restore_state(), ok(""), restore_state())
    result = restore()
    assert result["status"] == "verification_failed" and "No new restore point" in result["reason"]


def test_restore_command_failure(ps):
    ps(restore_state(), restore_state(), {"returncode": 1, "stdout": "", "stderr": "disabled"})
    assert restore()["status"] == "failed"


# ---- registry / routing / scan / validator ----------------------------------------------------

def test_registry_entries():
    assert get_capability(DISK).target_kind == TARGET_VOLUME and get_capability(DISK).risk_level == "high"
    assert get_capability(RESTORE).target_kind == TARGET_NONE
    for action in (DISK, RESTORE):
        assert get_capability(action).requires_admin and action in agent_controller.OS_DECISION_ACTIONS


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_routing_binds_exact_volume():
    with patch.object(disk, "repair_disk_volume", return_value={"status": "completed"}) as mocked:
        assert auto_repair.execute_auto_repair(DISK, {}, target_device="D:")["status"] == "awaiting_approval"
        assert auto_repair.execute_auto_repair(DISK, {}, target_device="E:",
                                               approval=approved(DISK, "D:"))["status"] == "awaiting_approval"
        approval = approved(DISK, "D:")
        assert auto_repair.execute_auto_repair(DISK, {}, target_device="D:", approval=approval)["status"] == "completed"
    mocked.assert_called_once_with("D:", approval=approval)


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_gate_rejects_malformed_volume_before_healer():
    with patch.object(disk, "repair_disk_volume") as mocked:
        approval = approved(DISK, "D:\\x")
        result = auto_repair.execute_auto_repair(DISK, {}, target_device="D:\\x", approval=approval)
    assert result["status"] == "blocked" and not mocked.called


def scan_report(monkeypatch, restore_points=None):
    monkeypatch.setenv("SystemDrive", "C:")
    return os_repairs.collect_os_repair_scan({
        "disk_health": disk_health(),
        "restore_health": {"shadow_storage": [{"near_limit": False}], "shadow_copies": [],
                           "restore_points": restore_points or [], "errors": []},
        "event_logs": {"events": [ntfs_event(55)]},
    })


@pytest.fixture
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def test_scan_proposes_volume_and_restore_point(clean_cooldown, monkeypatch):
    scan_result = scan_report(monkeypatch)
    actions = {item["selected_action"]: item for item in scan_result["proposals"]}
    assert actions[DISK]["target_device"] == "D:" and RESTORE in actions
    assigned = os_repairs.assign_os_proposals(scan_result["issues"], scan_result["proposals"])
    categories = {scan_result["issues"][index]["category"]: proposal["selected_action"]
                  for index, proposal in assigned.items()}
    assert categories["Disk volume"] == DISK and categories["Restore points"] == RESTORE
    assert os_repairs.os_repair_action_label(actions[DISK]) == "Repair Filesystem on D:"


def test_scan_has_no_restore_proposal_with_recent_point(clean_cooldown, monkeypatch):
    recent = [{"created": wmi_time(1)}]
    assert RESTORE not in {item["selected_action"] for item in scan_report(monkeypatch, recent)["proposals"]}


def decision(issue, action, target, tool="investigate_disk_restore_health"):
    return {"issue_id": agent_controller._os_finding_id(issue), "diagnosis": "NTFS corruption on D:.",
            "supporting_evidence": [{"tool": tool, "path": "/volumes/0/drive_letter"}],
            "possible_causes": [], "unknowns": [], "repair_required": True, "selected_action": action,
            "target": target, "parameters": {}, "reason": "Spot fix.", "confidence": "medium",
            "manual_review": {"required": False, "recommendation": ""}}


def validate(monkeypatch, category, action, target):
    scan_result = scan_report(monkeypatch)
    issue = next(item for item in scan_result["issues"] if item["category"] == category)
    investigations = [{"tool": "investigate_disk_restore_health",
                       "result": {"volumes": [{"drive_letter": "D:"}]}}]
    chosen = decision(issue, action, target)
    # The AI must name the Python-built candidate it chose (candidate_id).
    chosen["candidate_id"] = next((item["proposal_id"] for item in agent_controller.os_repair_candidates(
        issue, scan_result["proposals"]) if item["selected_action"] == action), None)
    return agent_controller.validate_os_decision(
        chosen, {"os_findings": [issue], "os_proposals": scan_result["proposals"]},
        investigations)


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_volume_target_must_match(clean_cooldown, monkeypatch):
    good = validate(monkeypatch, "Disk volume", DISK, {"drive_letter": "D:"})
    assert good["selected_action"] == DISK and good["target_device"] == "D:"
    for target in ({}, {"drive_letter": "C:"}, {"drive_letter": "d:"}, {"drive_letter": "D:", "mode": "full"}):
        assert validate(monkeypatch, "Disk volume", DISK, target)["selected_action"] == "manual_review"
    restore_ok = validate(monkeypatch, "Restore points", RESTORE, {})
    assert restore_ok["selected_action"] == RESTORE
    assert validate(monkeypatch, "Restore points", DISK, {"drive_letter": "D:"})["selected_action"] == "manual_review"
