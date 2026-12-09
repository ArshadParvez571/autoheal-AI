"""Mocked tests for DISM component store repair and SFC (extended OS repairs 2-3/10).

Every DISM/SFC call goes to a fake runner; no real command ever runs.
"""

import subprocess
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import os_integrity_diagnosis as diag
from healing import auto_repair, os_command, os_integrity_healing as integrity, os_recovery_cooldown
from healing.outcome_analysis import analyze_outcome
from healing.repair_approval import build_approval_request
from healing.repair_registry import TARGET_NONE, get_capability

DISM, SFC = "repair_component_store", "repair_system_files"
ROOT = r"C:\FakeWindows"
DISM_EXE = ROOT + r"\System32\dism.exe"
SFC_EXE = ROOT + r"\System32\sfc.exe"

DISM_HEALTHY = "No component store corruption detected.\nThe operation completed successfully."
DISM_REPAIRABLE = "The component store is repairable.\nThe operation completed successfully."
DISM_UNREPAIRABLE = "The component store cannot be repaired."
DISM_RESTORED = "The restore operation completed successfully.\nThe operation completed successfully."
SFC_CLEAN = "Windows Resource Protection did not find any integrity violations."
SFC_VIOLATIONS = "Windows Resource Protection found integrity violations."
SFC_REPAIRED = "Windows Resource Protection found corrupt files and successfully repaired them."
SFC_UNFIXED = "Windows Resource Protection found corrupt files but was unable to fix some of them."
SFC_PENDING = "There is a system repair pending which requires reboot to complete."


def approved(action):
    return {**build_approval_request(action), "approved": True}


class FakeRunner:
    """Maps the last argument of each command (e.g. /ScanHealth) to scripted outputs."""

    def __init__(self, script):
        self.script = {key: list(value) for key, value in script.items()}
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        outputs = self.script.get(argv[-1])
        if not outputs:
            raise AssertionError(f"unexpected command {argv}")
        item = outputs.pop(0)
        if isinstance(item, Exception):
            raise item
        code, text = item if isinstance(item, tuple) else (0, item)
        return {"returncode": code, "stdout": text, "stderr": ""}


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(os_command, "system_root", lambda: ROOT)
    monkeypatch.setattr(os_command, "run_fixed", lambda *a, **k: pytest.fail("real command attempted"))
    monkeypatch.setattr(config, "OS_ALLOW_DISM_REPAIR", True)
    monkeypatch.setattr(config, "OS_ALLOW_SFC_REPAIR", True)
    os_recovery_cooldown.clear()

    def install(script):
        runner = FakeRunner(script)
        monkeypatch.setattr(integrity, "_run", runner)
        return runner
    yield install
    os_recovery_cooldown.clear()


def dism(approval=None, admin=True):
    return integrity.repair_component_store(None, approval=approval, is_administrator=lambda: admin)


def sfc(approval=None, admin=True):
    return integrity.repair_system_files(None, approval=approval, is_administrator=lambda: admin)


# ---- diagnosis / eligibility ---------------------------------------------------

def test_no_corruption_code_means_no_integrity_finding():
    assert diag.diagnose_system_integrity([{"error_code": "0x80070005"}, {"error_code": None}]) == []
    assert diag.diagnose_system_integrity(None) == []


def test_corruption_code_produces_store_and_file_findings():
    findings = diag.diagnose_system_integrity([{"error_code": "0x800f081f", "title": "KB1"}])
    assert [item["target"] for item in findings] == [diag.COMPONENT_STORE_TARGET, diag.SYSTEM_FILES_TARGET]
    assert [item["repair_action"] for item in findings] == [DISM, SFC]
    assert findings[0]["corruption_codes"] == ["0x800F081F"]
    assert diag.component_store_repair_is_justified(findings[0])
    assert not diag.component_store_repair_is_justified(findings[1])
    assert diag.system_file_repair_is_justified(findings[1])


@pytest.mark.parametrize("finding", [
    {}, None, {"category": "System Integrity", "target": diag.COMPONENT_STORE_TARGET, "corruption_codes": []},
    {"category": "System Integrity", "target": diag.COMPONENT_STORE_TARGET, "corruption_codes": ["0xDEAD"]},
    {"category": "Windows Update", "target": diag.COMPONENT_STORE_TARGET, "corruption_codes": ["0x800F081F"]},
])
def test_eligibility_fails_closed(finding):
    assert diag.component_store_repair_is_justified(finding) is False


# ---- command construction -----------------------------------------------------------

def test_commands_are_fixed_system32_argument_lists(monkeypatch):
    monkeypatch.setattr(os_command, "system_root", lambda: ROOT)
    assert integrity.dism_command("/RestoreHealth") == [DISM_EXE, "/Online", "/Cleanup-Image", "/RestoreHealth"]
    assert integrity.sfc_command("/scannow") == [SFC_EXE, "/scannow"]
    with pytest.raises(os_command.CommandRejected):
        integrity.dism_command("/Source:\\\\evil\\share")
    with pytest.raises(os_command.CommandRejected):
        integrity.sfc_command("/offbootdir=C:\\")


def test_sfc_utf16_output_is_decoded():
    raw = SFC_CLEAN.encode("utf-16-le")
    assert integrity.sfc_state({"stdout": os_command._decode(raw), "stderr": ""}) == "clean"


# ---- DISM healer ----------------------------------------------------------------------

def test_dism_requires_approval_and_runs_nothing(fake):
    runner = fake({})
    result = dism()
    assert result["status"] == "awaiting_approval" and runner.calls == []
    assert dism(approved(SFC))["status"] == "awaiting_approval" and runner.calls == []


def test_dism_requires_admin_and_config(fake, monkeypatch):
    runner = fake({})
    assert dism(approved(DISM), admin=False)["status"] == "blocked"
    monkeypatch.setattr(config, "OS_ALLOW_DISM_REPAIR", False)
    assert "OS_ALLOW_DISM_REPAIR" in dism(approved(DISM))["reason"]
    assert runner.calls == []


def test_dism_healthy_store_is_not_repaired(fake):
    runner = fake({"/ScanHealth": [DISM_HEALTHY]})
    result = dism(approved(DISM))
    assert result["status"] == "already_healthy" and result["execution_attempted"] is False
    assert [call[-1] for call in runner.calls] == ["/ScanHealth"]
    assert not os_recovery_cooldown.active(DISM, "")


@pytest.mark.parametrize("scan", [DISM_UNREPAIRABLE, "Fehler: 87", (87, "Error: 87")])
def test_dism_unrepairable_or_unknown_scan_is_blocked(fake, scan):
    runner = fake({"/ScanHealth": [scan]})
    result = dism(approved(DISM))
    assert result["status"] == "blocked" and result["execution_attempted"] is False
    assert len(runner.calls) == 1


def test_dism_scan_timeout_blocks(fake):
    fake({"/ScanHealth": [subprocess.TimeoutExpired("dism", 1800)]})
    result = dism(approved(DISM))
    assert result["status"] == "blocked" and "timed out" in result["reason"]


def test_dism_repair_verified(fake):
    runner = fake({"/ScanHealth": [DISM_REPAIRABLE], "/RestoreHealth": [DISM_RESTORED],
                   "/CheckHealth": [DISM_HEALTHY]})
    result = dism(approved(DISM))
    assert [call[-1] for call in runner.calls] == ["/ScanHealth", "/RestoreHealth", "/CheckHealth"]
    assert all(call[0] == DISM_EXE for call in runner.calls)
    assert result["status"] == "completed" and result["verification_outcome"] == "verified"
    assert analyze_outcome(DISM, result)["outcome"] == "resolved"
    assert os_recovery_cooldown.active(DISM, "")


def test_dism_restart_needed_is_pending_restart(fake):
    fake({"/ScanHealth": [DISM_REPAIRABLE], "/RestoreHealth": [(3010, DISM_RESTORED)],
          "/CheckHealth": [DISM_HEALTHY]})
    result = dism(approved(DISM))
    assert result["status"] == "pending_restart"
    assert analyze_outcome(DISM, result)["outcome"] == "pending_restart"


def test_dism_restore_failure_is_failed(fake):
    runner = fake({"/ScanHealth": [DISM_REPAIRABLE], "/RestoreHealth": [(0x800F081F, "Error: 0x800f081f")]})
    result = dism(approved(DISM))
    assert result["status"] == "failed" and "rollback_attempted" not in result
    assert len(runner.calls) == 2


def test_dism_restore_timeout_is_failed(fake):
    fake({"/ScanHealth": [DISM_REPAIRABLE], "/RestoreHealth": [subprocess.TimeoutExpired("dism", 7200)]})
    result = dism(approved(DISM))
    assert result["status"] == "failed" and "timed out" in result["reason"]


def test_dism_still_corrupt_after_repair_fails_verification(fake):
    fake({"/ScanHealth": [DISM_REPAIRABLE], "/RestoreHealth": [DISM_RESTORED],
          "/CheckHealth": [DISM_REPAIRABLE]})
    result = dism(approved(DISM))
    assert result["status"] == "verification_failed"
    assert analyze_outcome(DISM, result)["outcome"] == "failed"


# ---- SFC healer --------------------------------------------------------------------------

def test_sfc_requires_approval_and_admin(fake):
    runner = fake({})
    assert sfc()["status"] == "awaiting_approval"
    assert sfc(approved(DISM))["status"] == "awaiting_approval"
    assert sfc(approved(SFC), admin=False)["status"] == "blocked"
    assert runner.calls == []


def test_sfc_clean_system_is_not_repaired(fake):
    runner = fake({"/verifyonly": [SFC_CLEAN]})
    assert sfc(approved(SFC))["status"] == "already_healthy"
    assert [call[-1] for call in runner.calls] == ["/verifyonly"]


def test_sfc_pending_reboot_is_blocked_without_restart(fake):
    runner = fake({"/verifyonly": [SFC_PENDING]})
    result = sfc(approved(SFC))
    assert result["status"] == "blocked" and "restart" in result["reason"].lower()
    assert len(runner.calls) == 1


def test_sfc_repair_verified(fake):
    runner = fake({"/verifyonly": [SFC_VIOLATIONS, SFC_CLEAN], "/scannow": [SFC_REPAIRED]})
    result = sfc(approved(SFC))
    assert [call[-1] for call in runner.calls] == ["/verifyonly", "/scannow", "/verifyonly"]
    assert all(call[0] == SFC_EXE for call in runner.calls)
    assert result["status"] == "completed"
    assert analyze_outcome(SFC, result)["outcome"] == "resolved"


def test_sfc_repair_finishing_after_restart(fake):
    fake({"/verifyonly": [SFC_VIOLATIONS, SFC_PENDING], "/scannow": [SFC_REPAIRED]})
    assert sfc(approved(SFC))["status"] == "pending_restart"


def test_sfc_unfixed_files_fail_and_point_to_dism(fake):
    fake({"/verifyonly": [SFC_VIOLATIONS], "/scannow": [SFC_UNFIXED]})
    result = sfc(approved(SFC))
    assert result["status"] == "failed" and "DISM" in result["reason"]


def test_sfc_still_violations_fails_verification(fake):
    fake({"/verifyonly": [SFC_VIOLATIONS, SFC_VIOLATIONS], "/scannow": [SFC_REPAIRED]})
    assert sfc(approved(SFC))["status"] == "verification_failed"


def test_only_one_integrity_repair_at_a_time(fake):
    runner = fake({})
    assert integrity._LOCK.acquire(blocking=False)
    try:
        assert sfc(approved(SFC))["status"] == "blocked"
        assert dism(approved(DISM))["status"] == "blocked"
    finally:
        integrity._LOCK.release()
    assert runner.calls == []


# ---- registry / routing / scan / validator ---------------------------------------

@pytest.mark.parametrize("action, switch", [(DISM, "OS_ALLOW_DISM_REPAIR"), (SFC, "OS_ALLOW_SFC_REPAIR")])
def test_registered_irreversible_admin_capabilities(action, switch):
    capability = get_capability(action)
    assert capability.domain == "os" and capability.target_kind == TARGET_NONE
    assert capability.requires_admin and capability.reversible is False
    assert capability.config_switches == (switch,) and capability.parameters == ()
    assert action in agent_controller.OS_DECISION_ACTIONS


@pytest.mark.parametrize("action, healer", [(DISM, "repair_component_store"), (SFC, "repair_system_files")])
@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_execute_auto_repair_routes_only_approved(action, healer):
    with patch.object(integrity, healer, return_value={"status": "completed"}) as mocked:
        assert auto_repair.execute_auto_repair(action, {}, approval=None)["status"] == "awaiting_approval"
        assert not mocked.called
        approval = approved(action)
        assert auto_repair.execute_auto_repair(action, {}, approval=approval) == {"status": "completed"}
    mocked.assert_called_once_with(None, approval=approval)


def integrity_report(code="0x800F081F"):
    activity = [{"update_id": "u1", "title": "KB1 Update", "timestamp": f"2026-12-0{day}T10:00:00",
                 "result_code": 4, "error_code": code} for day in (1, 2)]
    return {"windows_update": {"recent_activity": activity, "pending_update_records": []}}


@pytest.fixture
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def test_scan_proposes_dism_and_sfc_for_their_own_findings(clean_cooldown):
    scan = os_repairs.collect_os_repair_scan(integrity_report())
    issues = [item for item in scan["issues"] if item["category"] == "System Integrity"]
    assert [item["target"] for item in issues] == [diag.COMPONENT_STORE_TARGET, diag.SYSTEM_FILES_TARGET]
    assigned = os_repairs.assign_os_proposals(scan["issues"], scan["proposals"])
    by_target = {scan["issues"][index]["target"]: proposal["selected_action"]
                 for index, proposal in assigned.items()}
    assert by_target[diag.COMPONENT_STORE_TARGET] == DISM
    assert by_target[diag.SYSTEM_FILES_TARGET] == SFC
    labels = {os_repairs.os_repair_action_label(item) for item in scan["proposals"]}
    assert {"Repair Windows Component Store (DISM)", "Repair System Files (SFC)"} <= labels


def test_scan_without_corruption_code_has_no_integrity_proposal(clean_cooldown):
    scan = os_repairs.collect_os_repair_scan(integrity_report("0x80070005"))
    assert not [item for item in scan["issues"] if item["category"] == "System Integrity"]
    assert not {DISM, SFC} & {item["selected_action"] for item in scan["proposals"]}


def test_scan_skips_only_the_repair_in_cooldown(clean_cooldown):
    os_recovery_cooldown.record(DISM, "")
    scan = os_repairs.collect_os_repair_scan(integrity_report())
    actions = {item["selected_action"] for item in scan["proposals"]}
    assert DISM not in actions and SFC in actions


def ai_decision(issue, action, **overrides):
    decision = {
        "issue_id": agent_controller._os_finding_id(issue),
        "diagnosis": "Update error 0x800F081F points to component store damage.",
        "supporting_evidence": [{"tool": "investigate_windows_updates", "path": "/findings/0/error_code"}],
        "possible_causes": ["Damaged component store"], "unknowns": [],
        "repair_required": True, "selected_action": action, "target": {}, "parameters": {},
        "reason": "Run the integrity repair.", "confidence": "high",
        "manual_review": {"required": False, "recommendation": ""},
    }
    decision.update(overrides)
    return decision


def validate(scan, target, decision):
    issue = next(item for item in scan["issues"] if item.get("target") == target)
    data = {"os_findings": [issue], "os_proposals": scan["proposals"]}
    investigations = [{"tool": "investigate_windows_updates",
                       "result": {"findings": [{"error_code": "0x800F081F"}]}}]
    chosen = decision(issue)
    # The AI must name the Python-built candidate it chose (candidate_id).
    chosen.setdefault("candidate_id", next((item["proposal_id"] for item in agent_controller.os_repair_candidates(
        issue, scan["proposals"]) if item["selected_action"] == chosen["selected_action"]), None))
    return agent_controller.validate_os_decision(chosen, data, investigations)


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_accepts_matching_actions_only(clean_cooldown):
    scan = os_repairs.collect_os_repair_scan(integrity_report())
    ok = validate(scan, diag.COMPONENT_STORE_TARGET, lambda issue: ai_decision(issue, DISM))
    assert ok["selected_action"] == DISM
    # SFC proposed for the component-store finding has no matching proposal there.
    crossed = validate(scan, diag.COMPONENT_STORE_TARGET, lambda issue: ai_decision(issue, SFC))
    assert crossed["selected_action"] == "manual_review"
    targeted = validate(scan, diag.SYSTEM_FILES_TARGET,
                        lambda issue: ai_decision(issue, SFC, target={"path": "C:\\Windows"}))
    assert targeted["selected_action"] == "manual_review"


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_blocks_disabled_switch(clean_cooldown, monkeypatch):
    scan = os_repairs.collect_os_repair_scan(integrity_report())
    monkeypatch.setattr(config, "OS_ALLOW_SFC_REPAIR", False)
    result = validate(scan, diag.SYSTEM_FILES_TARGET, lambda issue: ai_decision(issue, SFC))
    assert result["selected_action"] == "manual_review" and "disabled" in result["reason"]
