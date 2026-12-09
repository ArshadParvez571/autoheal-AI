"""Mocked tests for Windows Update component reset (extended OS repair 1/10).

No test touches the real system: services, folders, commands, the clock,
administrator checks and the safety gate's privilege checks are all faked.
"""

import subprocess
from datetime import datetime
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from dashboard.approval_dispatch import dispatch_approved_repair
from healing import auto_repair, os_command, os_recovery_cooldown, os_update_healing
from healing.os_extended_repairs import EXTENDED_OS_ACTIONS, finding_justifies
from healing.outcome_analysis import analyze_outcome
from healing.repair_approval import build_approval_request
from healing.repair_registry import TARGET_NONE, describe_for_ai, get_capability

ACTION = "reset_windows_update_components"
ROOT = r"C:\FakeWindows"
FOLDER = ROOT + r"\SoftwareDistribution"


def approved():
    return {**build_approval_request(ACTION), "approved": True}


class FakeWindows:
    """In-memory services + folders standing in for Windows."""

    def __init__(self):
        self.services = {"wuauserv": ["running", "manual"], "BITS": ["running", "manual"],
                         "TrustedInstaller": ["stopped", "manual"]}
        self.dirs = {FOLDER}
        self.commands = []
        self.stuck = set()            # services that never stop
        self.start_fails = set()      # services whose start returns an error
        self.start_no_effect = set()  # start returns 0 but the service stays stopped
        self.rename_error = None
        self.timeout_on = None

    def run(self, argv, timeout=60):
        self.commands.append(list(argv))
        if self.timeout_on and argv[1] == self.timeout_on:
            raise subprocess.TimeoutExpired(argv, timeout)
        verb, name = argv[1], argv[2]
        if verb == "stop" and name not in self.stuck:
            self.services[name][0] = "stopped"
        if verb == "start":
            if name in self.start_fails:
                return {"returncode": 1058, "stdout": "", "stderr": "disabled"}
            if name not in self.start_no_effect:
                self.services[name][0] = "running"
        return {"returncode": 0, "stdout": "", "stderr": ""}

    def state(self, name):
        status, start = self.services[name]
        return status, start

    def rename(self, source, destination):
        if self.rename_error:
            raise self.rename_error
        self.dirs.remove(source)
        self.dirs.add(destination)


@pytest.fixture
def win(monkeypatch):
    fake = FakeWindows()
    monkeypatch.setattr(os_update_healing, "_run", fake.run)
    monkeypatch.setattr(os_update_healing, "_service_state", fake.state)
    monkeypatch.setattr(os_update_healing, "_exists", lambda path: path in fake.dirs)
    monkeypatch.setattr(os_update_healing, "_rename", fake.rename)
    monkeypatch.setattr(os_update_healing, "_folder_path", lambda: FOLDER)
    monkeypatch.setattr(os_update_healing, "_now", lambda: datetime(2026, 12, 5, 10, 30, 0))
    monkeypatch.setattr(os_update_healing, "_sleep", lambda seconds: None)
    monkeypatch.setattr(os_command, "system_root", lambda: ROOT)
    monkeypatch.setattr(os_command, "run_fixed",
                        lambda *a, **k: pytest.fail("real command attempted"))
    monkeypatch.setattr(config, "OS_ALLOW_UPDATE_RESET", True)
    os_recovery_cooldown.clear()
    yield fake
    os_recovery_cooldown.clear()


def run(approval=None, admin=True):
    return os_update_healing.reset_windows_update_components(
        None, approval=approval, is_administrator=lambda: admin)


BACKUP = ROOT + r"\SoftwareDistribution.autoheal-20261205-103000.bak"


# ---- eligibility policy -----------------------------------------------------

@pytest.mark.parametrize("finding, expected", [
    ({"status": "historical_repeated_failure", "occurrences": 2, "error_code": "0x80070002"}, True),
    ({"status": "pending_after_failure", "occurrences": 3, "error_code": "0x800f0922"}, True),
    ({"status": "historical_repeated_failure", "occurrences": 1, "error_code": "0x1"}, False),
    ({"status": "historical_repeated_failure", "occurrences": 4, "error_code": None}, False),
    ({"status": "pending", "occurrences": 4, "error_code": "0x1"}, False),
    ({"status": "failed_attempt", "occurrences": 4, "error_code": "0x1"}, False),
    ({"status": "pending_after_failure", "occurrences": "many", "error_code": "0x1"}, False),
    ({}, False), (None, False), ("text", False),
])
def test_update_reset_eligibility(finding, expected):
    assert os_update_healing.update_reset_is_justified(finding) is expected
    if isinstance(finding, dict) and finding:
        assert finding_justifies(ACTION, finding) is expected


# ---- healer: approval / privileges / config / precheck ----------------------

def test_missing_approval_runs_nothing(win):
    result = run(approval=None)
    assert result["status"] == "awaiting_approval"
    assert result["approval_request"]["action"] == ACTION
    assert result["execution_attempted"] is False and win.commands == []


def test_approval_for_other_action_is_rejected(win):
    other = {**build_approval_request("start_windows_service", target_process="wuauserv"), "approved": True}
    assert run(approval=other)["status"] == "awaiting_approval"
    assert run(approval={**approved(), "approved": "yes"})["status"] == "awaiting_approval"
    assert win.commands == []


def test_not_administrator_is_blocked(win):
    result = run(approved(), admin=False)
    assert result["status"] == "blocked" and "Administrator" in result["reason"]
    assert win.commands == [] and FOLDER in win.dirs


def test_admin_check_error_fails_closed(win):
    def broken():
        raise OSError("no token")
    result = os_update_healing.reset_windows_update_components(None, approval=approved(),
                                                                is_administrator=broken)
    assert result["status"] == "blocked" and win.commands == []


def test_config_switch_off_is_blocked(win, monkeypatch):
    monkeypatch.setattr(config, "OS_ALLOW_UPDATE_RESET", False)
    result = run(approved())
    assert result["status"] == "blocked" and "OS_ALLOW_UPDATE_RESET" in result["reason"]
    assert win.commands == []


def test_trusted_installer_running_blocks_without_cooldown(win):
    win.services["TrustedInstaller"][0] = "running"
    result = run(approved())
    assert result["status"] == "blocked" and "Modules Installer" in result["reason"]
    assert win.commands == [] and not os_recovery_cooldown.active(ACTION, "")


def test_disabled_update_service_is_blocked(win):
    win.services["wuauserv"][1] = "disabled"
    result = run(approved())
    assert result["status"] == "blocked" and "disabled" in result["reason"]
    assert win.commands == []


def test_missing_folder_is_blocked(win):
    win.dirs.clear()
    assert run(approved())["status"] == "blocked"
    assert win.commands == []


def test_precheck_error_is_blocked(win, monkeypatch):
    def broken(name):
        raise RuntimeError("service query failed")
    monkeypatch.setattr(os_update_healing, "_service_state", broken)
    result = run(approved())
    assert result["status"] == "blocked" and result["execution_attempted"] is False


# ---- healer: execution, verification, outcome ------------------------------

def test_approved_reset_uses_exact_commands_and_keeps_backup(win):
    result = run(approved())
    assert win.commands == [
        ["sc.exe", "stop", "wuauserv"], ["sc.exe", "stop", "BITS"],
        ["sc.exe", "start", "BITS"], ["sc.exe", "start", "wuauserv"],
    ]
    assert BACKUP in win.dirs and FOLDER not in win.dirs      # renamed, never deleted
    assert result["status"] == "partial"
    assert result["verification_outcome"] == "partial"
    assert result["verification"]["backup_kept"] is True
    assert result["verification"]["bits"] == "running"
    assert "Retry the update" in result["reason"]
    assert result["execution_attempted"] is True
    # Honest outcome: the reset is verified, the original failure is not yet.
    analysis = analyze_outcome(ACTION, result)
    assert analysis["outcome"] == "partially_resolved" and analysis["verified"] is False


def test_never_touches_crypto_components(win):
    run(approved())
    flat = " ".join(" ".join(cmd) for cmd in win.commands).lower()
    assert "cryptsvc" not in flat and "catroot" not in flat


def test_cooldown_blocks_second_attempt(win):
    assert run(approved())["status"] == "partial"
    second = run(approved())
    assert second["status"] == "blocked" and "cooldown" in second["reason"]
    assert len(win.commands) == 4


def test_service_that_will_not_stop_fails_without_rename(win, monkeypatch):
    monkeypatch.setattr(os_update_healing, "STOP_TIMEOUT_SECONDS", 0)
    win.stuck.add("BITS")
    result = run(approved())
    assert result["status"] == "failed" and "BITS" in result["reason"]
    assert FOLDER in win.dirs and BACKUP not in win.dirs
    assert result["rollback_attempted"] is True and result["rollback_verified"] is True
    assert ["sc.exe", "start", "wuauserv"] in win.commands          # services restarted
    assert analyze_outcome(ACTION, result)["outcome"] == "rolled_back"


def test_start_failure_rolls_folder_back(win):
    win.start_fails.add("wuauserv")
    result = run(approved())
    assert result["status"] == "failed" and "wuauserv" in result["reason"]
    assert FOLDER in win.dirs and BACKUP not in win.dirs
    assert result["rollback_verified"] is True


def test_rename_error_fails_and_rolls_back(win):
    win.rename_error = PermissionError("in use")
    result = run(approved())
    assert result["status"] == "failed" and "PermissionError" in result["reason"]
    assert FOLDER in win.dirs and result["rollback_attempted"] is True


def test_command_timeout_is_reported_as_failure(win):
    win.timeout_on = "stop"
    result = run(approved())
    assert result["status"] == "failed" and "timed out" in result["reason"]
    assert FOLDER in win.dirs


def test_verification_failure_when_bits_does_not_run(win, monkeypatch):
    monkeypatch.setattr(os_update_healing, "STOP_TIMEOUT_SECONDS", 0)
    win.start_no_effect.add("BITS")
    result = run(approved())
    assert result["status"] == "verification_failed"
    assert result["verification"]["bits"] == "not running"
    assert analyze_outcome(ACTION, result)["outcome"] == "failed"


# ---- command allowlist ----------------------------------------------------------

def test_run_fixed_rejects_unlisted_or_shell_commands():
    with pytest.raises(os_command.CommandRejected):
        os_command.run_fixed(["cmd.exe", "/c", "rd", "/s"], timeout=5, runner=lambda *a, **k: None)
    with pytest.raises(os_command.CommandRejected):
        os_command.run_fixed("sc.exe stop wuauserv", timeout=5, runner=lambda *a, **k: None)


# ---- registry, routing, gate ------------------------------------------------------

def test_registered_as_admin_os_capability():
    capability = get_capability(ACTION)
    assert capability.domain == "os" and capability.target_kind == TARGET_NONE
    assert capability.requires_admin is True and capability.requires_approval is True
    assert capability.parameters == () and capability.config_switches == ("OS_ALLOW_UPDATE_RESET",)
    assert ACTION in EXTENDED_OS_ACTIONS and ACTION in agent_controller.OS_DECISION_ACTIONS
    assert any(item["action"] == ACTION for item in describe_for_ai({"os"}))


def test_execute_auto_repair_without_approval_never_reaches_healer():
    with patch.object(os_update_healing, "reset_windows_update_components") as healer:
        result = auto_repair.execute_auto_repair(ACTION, {}, approval=None)
    assert result["status"] == "awaiting_approval" and not healer.called


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_execute_auto_repair_routes_approved_reset():
    approval = approved()
    with patch.object(os_update_healing, "reset_windows_update_components",
                      return_value={"status": "partial"}) as healer:
        result = auto_repair.execute_auto_repair(ACTION, {}, approval=approval)
    assert result == {"status": "partial"}
    healer.assert_called_once_with(None, approval=approval)


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: False)
def test_safety_gate_blocks_before_healer_without_admin():
    with patch.object(os_update_healing, "reset_windows_update_components") as healer:
        result = auto_repair.execute_auto_repair(ACTION, {}, approval=approved())
    assert result["status"] == "blocked" and not healer.called


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_dashboard_dispatch_routes_through_execute_auto_repair():
    decision = {"selected_action": ACTION, "target_pid": None, "target_process": None,
                "target_device": None, "issue": "Windows Update Issue"}
    with patch.object(os_update_healing, "reset_windows_update_components",
                      return_value={"status": "partial"}) as healer:
        result = dispatch_approved_repair(decision, {}, approved(), "OS")
    assert result == {"status": "partial"} and healer.call_count == 1


# ---- OS scan proposal + AI validation ------------------------------------------

def update_report(failures=2, pending=False):
    activity = [{"update_id": "upd-1", "title": "KB5000001 Cumulative Update",
                 "timestamp": f"2026-12-0{day}T10:00:00", "result_code": 4,
                 "error_code": "0x80070002", "kb_ids": ["KB5000001"]}
                for day in range(1, failures + 1)]
    pending_records = [{"update_id": "upd-1", "title": "KB5000001 Cumulative Update"}] if pending else []
    return {"windows_update": {"recent_activity": activity, "pending_update_records": pending_records}}


@pytest.fixture
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def update_scan(**kwargs):
    scan = os_repairs.collect_os_repair_scan(update_report(**kwargs))
    issue = next(item for item in scan["issues"] if item["category"] == "Windows Update")
    proposal = next((item for item in scan["proposals"] if item["selected_action"] == ACTION), None)
    return scan, issue, proposal


@pytest.mark.parametrize("pending", [False, True])
def test_scan_proposes_reset_for_repeated_failure(clean_cooldown, pending):
    scan, issue, proposal = update_scan(pending=pending)
    assert proposal is not None and proposal["decision_source"] == "deterministic_rule"
    assert proposal["approval_request"]["approval_id"] == build_approval_request(ACTION)["approval_id"]
    assert proposal["finding_target"] == issue["target"] and issue["occurrences"] == 2
    assert issue["repairability"] == "approval_required"
    assigned = os_repairs.assign_os_proposals(scan["issues"], scan["proposals"])
    assert any(item is proposal for item in assigned.values())
    assert os_repairs.os_repair_action_label(proposal) == "Reset Windows Update Components"


def test_scan_does_not_propose_for_single_failure(clean_cooldown):
    _, issue, proposal = update_scan(failures=1)
    assert proposal is None and issue["repairability"] == "manual_recovery"


def test_scan_does_not_propose_during_cooldown(clean_cooldown):
    os_recovery_cooldown.record(ACTION, "")
    assert update_scan()[2] is None


def ai_decision(issue, **overrides):
    decision = {
        "issue_id": agent_controller._os_finding_id(issue),
        "diagnosis": "The same cumulative update failed twice with 0x80070002.",
        "supporting_evidence": [{"tool": "investigate_windows_updates", "path": "/findings/0/status"}],
        "possible_causes": ["Corrupted update download cache"], "unknowns": [],
        "repair_required": True, "selected_action": ACTION, "target": {}, "parameters": {},
        "reason": "Reset the update cache.", "confidence": "high",
        "candidate_id": build_approval_request(ACTION)["approval_id"],
        "manual_review": {"required": False, "recommendation": ""},
    }
    decision.update(overrides)
    return decision


def investigations(issue):
    return [{"tool": "investigate_windows_updates",
             "result": {"findings": [{"status": issue["status"]}]}}]


def validate(issue, proposal, decision):
    data = {"os_findings": [issue], "os_proposals": [proposal] if proposal else []}
    return agent_controller.validate_os_decision(decision, data, investigations(issue))


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_accepts_exact_ai_reset(clean_cooldown):
    _, issue, proposal = update_scan()
    result = validate(issue, proposal, ai_decision(issue))
    assert result["selected_action"] == ACTION and result["requires_approval"] is True
    assert result["target_process"] is None and result["target_device"] is None


@pytest.mark.parametrize("change, message", [
    ({"target": {"service_name": "wuauserv"}}, "no target"),
    ({"parameters": {"command": "rd /s"}}, "unsupported parameters"),
    ({"supporting_evidence": []}, "must cite"),
    ({"supporting_evidence": [{"tool": "investigate_hardware_devices", "path": "/x"}]}, "incompatible"),
    ({"confidence": "low"}, "Low-confidence"),
])
@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_rejects_bad_ai_decisions(clean_cooldown, change, message):
    _, issue, proposal = update_scan()
    result = validate(issue, proposal, ai_decision(issue, **change))
    assert result["selected_action"] == "manual_review" and message in result["reason"]


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_requires_existing_proposal(clean_cooldown):
    _, issue, _ = update_scan()
    assert validate(issue, None, ai_decision(issue))["selected_action"] == "manual_review"


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_rechecks_finding_eligibility(clean_cooldown):
    _, issue, proposal = update_scan()
    weaker = {**issue, "occurrences": 1}
    result = validate(weaker, proposal, ai_decision(weaker))
    assert result["selected_action"] == "manual_review" and "eligibility" in result["reason"]


@patch("healing.os_command.is_administrator", new=lambda: False)
def test_validator_requires_administrator(clean_cooldown):
    _, issue, proposal = update_scan()
    result = validate(issue, proposal, ai_decision(issue))
    assert result["selected_action"] == "manual_review" and "Administrator" in result["reason"]


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_respects_config_and_cooldown(clean_cooldown, monkeypatch):
    _, issue, proposal = update_scan()
    monkeypatch.setattr(config, "OS_ALLOW_UPDATE_RESET", False)
    assert "disabled" in validate(issue, proposal, ai_decision(issue))["reason"]
    monkeypatch.setattr(config, "OS_ALLOW_UPDATE_RESET", True)
    os_recovery_cooldown.record(ACTION, "")
    assert "cooldown" in validate(issue, proposal, ai_decision(issue))["reason"]


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
@patch("healing.os_command.is_administrator", new=lambda: True)
def test_prepare_os_ai_approval_binds_exact_reset(clean_cooldown):
    scan, issue, proposal = update_scan()
    finding_id = agent_controller._os_finding_id(issue)
    prepared = os_repairs.prepare_os_ai_approval(
        scan, ai_decision(issue), investigations(issue), finding_id, proposal["proposal_id"])
    assert prepared["status"] == "ready"
    assert prepared["approval_request"]["approval_id"] == proposal["approval_request"]["approval_id"]
    assert prepared["binding"]["action"] == ACTION and prepared["binding"]["target"] == {}


def test_rollback_never_claims_a_restore_when_windows_recreated_the_folder(win):
    # BITS fails to start, wuauserv starts and Windows creates a fresh folder.
    win.start_fails.add("BITS")
    original_run = win.run

    def run_and_recreate(argv, timeout=60):
        result = original_run(argv, timeout)
        if argv[1] == "start" and argv[2] == "wuauserv":
            win.dirs.add(FOLDER)
        return result
    win.run = run_and_recreate
    os_update_healing._run = run_and_recreate
    result = run(approved())
    assert result["status"] == "failed"
    assert FOLDER in win.dirs and BACKUP in win.dirs          # nothing overwritten or deleted
    assert result["rollback_verified"] is False
    assert "kept at" in str(result) and "Original update folder restored" not in str(result)

