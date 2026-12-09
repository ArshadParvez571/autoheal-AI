"""Mocked end-to-end tests of the DISM component store capability.

Detection (DISM /CheckHealth monitor) -> diagnosis -> proposal -> approval ->
safety checks -> RestoreHealth routing -> verification -> reported outcome.

Every DISM call goes to a scripted fake. ``subprocess.run`` is replaced so any
attempt to start a real process fails the test. These tests prove the Python
logic only; they do NOT prove that a real Windows repair works.
"""

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import os_integrity_diagnosis as diag
from healing import auto_repair, os_command, os_integrity_healing as integrity, os_recovery_cooldown
from healing.repair_approval import build_approval_request
from monitoring import os_integrity_monitor as monitor

ACTION = "repair_component_store"
ROOT = "C:" + chr(92) + "FakeWindows"
HEALTHY = "Deployment Image Servicing and Management tool\nNo component store corruption detected.\nThe operation completed successfully."
REPAIRABLE = "Deployment Image Servicing and Management tool\nThe component store is repairable.\nThe operation completed successfully."
UNREPAIRABLE = "Deployment Image Servicing and Management tool\nThe component store cannot be repaired."
ERROR_87 = "Deployment Image Servicing and Management tool\n\nError: 87\n\nThe parameter is incorrect."
RESTORED = "The restore operation completed successfully.\nThe operation completed successfully."


@pytest.fixture(autouse=True)
def no_real_processes(monkeypatch):
    """Any real process start fails the test; config and cooldowns are pinned."""
    def forbidden(*args, **kwargs):
        raise AssertionError(f"real process attempted: {args[:1]}")
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os_command, "system_root", lambda: ROOT)
    monkeypatch.setattr(config, "OS_ALLOW_DISM_REPAIR", True)
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


# ---------------------------------------------------------------- detection
def fake_check(text, returncode=0):
    """A fake subprocess runner for the monitor's single /CheckHealth call."""
    calls = []

    def runner(argv, **kwargs):
        calls.append(list(argv))
        return SimpleNamespace(returncode=returncode, stdout=text.encode("utf-8"), stderr=b"")
    return runner, calls


def detect(text="", returncode=0, *, error=None, admin=True):
    runner, calls = fake_check(text, returncode)
    if error is not None:
        def runner(argv, **kwargs):          # noqa: F811 - raising variant
            calls.append(list(argv))
            raise error
    health = monitor.get_component_store_health(runner=runner, is_administrator=lambda: admin)
    report = {"services": {"services": []}, "event_logs": {"events": []}, "integrity": health}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        scan = os_repairs.collect_os_repair_scan(report=report)
    return health, scan, calls


def store_cards(scan):
    return [item for item in scan["issues"]
            if item["category"] == diag.CATEGORY and item["target"] == diag.COMPONENT_STORE_TARGET]


def bucket(scan):
    return next(item["finding_bucket"] for item in os_repairs.build_unified_issue_register(scan)
                if item["category"] == diag.CATEGORY)


def test_1_healthy_store_gets_no_repair_proposal():
    health, scan, calls = detect(HEALTHY)
    assert calls == [[ROOT + chr(92) + "System32" + chr(92) + "dism.exe", "/Online", "/Cleanup-Image",
                      "/CheckHealth"]]                            # read-only check only
    assert health["status"] == "healthy"
    assert scan["proposals"] == [] and store_cards(scan) == []


def test_2_repairable_store_gets_exactly_the_dism_proposal():
    health, scan, _ = detect(REPAIRABLE)
    assert health["status"] == "repairable"
    assert [item["selected_action"] for item in scan["proposals"]] == [ACTION]
    proposal = scan["proposals"][0]
    assert proposal["target_process"] is None and proposal["target_device"] is None
    assert proposal["approval_request"]["action"] == ACTION
    assert proposal["approval_request"].get("approved") is not True          # never pre-approved
    assert proposal["evidence"]["dism_check"]["status"] == "repairable"
    assert len(store_cards(scan)) == 1 and bucket(scan) == "repairable_active"
    # No System File Checker repair from a DISM result alone.
    assert "repair_system_files" not in [item["selected_action"] for item in scan["proposals"]]


def test_3_unrepairable_store_is_manual_recovery_only():
    health, scan, _ = detect(UNREPAIRABLE)
    assert health["status"] == "unrepairable"
    assert scan["proposals"] == []
    card = store_cards(scan)[0]
    assert "installation media" in card["next_step"] and bucket(scan) == "manual_recovery"


def test_4_dism_error_87_is_a_diagnostic_failure_not_corruption():
    health, scan, _ = detect(ERROR_87, returncode=87)
    assert health["status"] == "unknown" and health["diagnostic_failure"] is True
    assert "exit code 87" in health["reason"] and health["errors"]
    assert scan["proposals"] == []
    assert bucket(scan) == "monitoring_limitation"
    assert store_cards(scan)[0]["classification"] == "unknown"


@pytest.mark.parametrize("text", [REPAIRABLE, HEALTHY])
def test_4b_a_failed_dism_run_never_counts_as_repairable_or_healthy(text):
    health, scan, _ = detect(text, returncode=87)
    assert health["status"] == "unknown" and scan["proposals"] == []


@pytest.mark.parametrize("kind", ["timeout", "no_admin", "error"])
def test_5_timeout_or_unavailable_is_a_limitation_never_healthy(kind):
    if kind == "timeout":
        health, scan, calls = detect(error=subprocess.TimeoutExpired("dism", 120))
    elif kind == "no_admin":
        health, scan, calls = detect(REPAIRABLE, admin=False)
        assert calls == []                                         # nothing run without admin
    else:
        health, scan, calls = detect(error=OSError("cannot start"))
    assert health["status"] == "unavailable" and health["status"] != "healthy"
    assert scan["proposals"] == []
    card = store_cards(scan)[0]
    assert card["status"] == "Unavailable" and bucket(scan) == "monitoring_limitation"


# ------------------------------------------------------------ repair workflow
class ScriptedDism:
    """Scripted outputs for the healer's DISM steps, keyed by the last argument."""

    def __init__(self, **steps):
        self.steps = {f"/{key}": list(value) for key, value in steps.items()}
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append(argv[-1])
        outputs = self.steps.get(argv[-1])
        if not outputs:
            raise AssertionError(f"unexpected DISM step {argv[-1]}")
        item = outputs.pop(0)
        if isinstance(item, Exception):
            raise item
        code, text = item if isinstance(item, tuple) else (0, item)
        return {"returncode": code, "stdout": text, "stderr": ""}


def approved():
    return {**build_approval_request(ACTION), "approved": True}


def run_repair(dism, approval, *, admin=True):
    with patch.object(integrity, "_run", dism), \
            patch("healing.os_command.is_administrator", return_value=admin), \
            patch("healing.safety_gate._is_admin", return_value=admin), \
            patch("healing.safety_gate._remote_session", return_value=False):
        return auto_repair.execute_auto_repair(ACTION, {}, approval=approval)


def test_approval_is_required_and_nothing_runs_without_it():
    dism = ScriptedDism()
    result = run_repair(dism, None)
    assert result["status"] == "awaiting_approval" and dism.calls == []
    wrong = {**build_approval_request("repair_system_files"), "approved": True}
    assert run_repair(dism, wrong)["status"] in {"awaiting_approval", "blocked"} and dism.calls == []


@pytest.mark.parametrize("setup, text", [
    ("no_admin", "Administrator"),
    ("switch_off", "Disabled"),
    ("cooldown", "cooldown"),
])
def test_safety_checks_block_before_any_dism_step(setup, text, monkeypatch):
    dism = ScriptedDism(ScanHealth=[REPAIRABLE], RestoreHealth=[RESTORED], CheckHealth=[HEALTHY])
    if setup == "switch_off":
        monkeypatch.setattr(config, "OS_ALLOW_DISM_REPAIR", False)
    if setup == "cooldown":
        os_recovery_cooldown.record(ACTION, "")
    result = run_repair(dism, approved(), admin=setup != "no_admin")
    assert result["status"] == "blocked" and dism.calls == []
    assert result.get("execution_attempted") is not True
    assert text.casefold() in str(result.get("reason") or result).casefold()


@pytest.mark.parametrize("scan_output", [HEALTHY, UNREPAIRABLE, (87, ERROR_87)])
def test_live_scanhealth_precheck_gates_restorehealth(scan_output):
    dism = ScriptedDism(ScanHealth=[scan_output])
    result = run_repair(dism, approved())
    assert dism.calls == ["/ScanHealth"]                           # RestoreHealth never reached
    assert result["execution_attempted"] is False
    assert result["status"] in {"already_healthy", "blocked"}


def test_restorehealth_is_routed_in_order_and_verified():
    dism = ScriptedDism(ScanHealth=[REPAIRABLE], RestoreHealth=[RESTORED], CheckHealth=[HEALTHY])
    result = run_repair(dism, approved())
    assert dism.calls == ["/ScanHealth", "/RestoreHealth", "/CheckHealth"]
    assert result["status"] == "completed" and result["verification_outcome"] == "verified"
    assert result["execution_attempted"] is True


@pytest.mark.parametrize("check_output", [REPAIRABLE, UNREPAIRABLE, (87, ERROR_87), "unexpected text"])
def test_failed_verification_is_never_reported_as_success(check_output):
    dism = ScriptedDism(ScanHealth=[REPAIRABLE], RestoreHealth=[RESTORED], CheckHealth=[check_output])
    result = run_repair(dism, approved())
    assert result["status"] == "verification_failed" and result["verification_outcome"] == "failed"
    view = os_repairs.os_repair_outcome_view(result["status"], result["verification_outcome"])
    assert view["level"] == "error" and "successful" not in view["text"].casefold()


@pytest.mark.parametrize("restore", [(87, ERROR_87), subprocess.TimeoutExpired("dism", 7200)])
def test_restorehealth_failure_is_failed_and_skips_verification(restore):
    dism = ScriptedDism(ScanHealth=[REPAIRABLE], RestoreHealth=[restore])
    result = run_repair(dism, approved())
    assert dism.calls == ["/ScanHealth", "/RestoreHealth"]
    assert result["status"] == "failed" and result["verification_outcome"] == "failed"


def test_restart_needed_after_repair_is_pending_restart_not_success():
    dism = ScriptedDism(ScanHealth=[REPAIRABLE], RestoreHealth=[(3010, RESTORED)], CheckHealth=[HEALTHY])
    result = run_repair(dism, approved())
    assert result["status"] == "pending_restart"
    assert os_repairs.os_repair_outcome_view(result["status"], result["verification_outcome"])["level"] == "info"


# ------------------------------------- full approved path (AI → approval → result)
def _decision(finding, proposal):
    return {"issue_id": agent_controller._os_finding_id(finding), "diagnosis": "DISM reports repairable.",
            "supporting_evidence": [{"tool": "investigate_system_integrity", "path": "/component_store/status"}],
            "possible_causes": [], "unknowns": [], "repair_required": True, "selected_action": ACTION,
            "candidate_id": proposal["proposal_id"], "target": {}, "parameters": {},
            "reason": "Repairable component store.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""}}


@pytest.mark.parametrize("check_output, expected", [
    (HEALTHY, "completed_and_verified"),
    (REPAIRABLE, "attempted_failed"),
])
def test_staged_approval_runs_through_the_real_dispatcher_and_verification(check_output, expected):
    _, scan, _ = detect(REPAIRABLE)
    finding = store_cards(scan)[0]
    proposal = scan["proposals"][0]

    def evidence(scan_value, *args):
        return [{"tool": "investigate_system_integrity", "result": agent_controller.execute_investigation(
            "investigate_system_integrity", {}, scan_value["report"])}]

    dism = ScriptedDism(ScanHealth=[REPAIRABLE], RestoreHealth=[RESTORED], CheckHealth=[check_output])
    with patch.object(integrity, "_run", dism), \
            patch("healing.os_command.is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True), \
            patch("healing.safety_gate._remote_session", return_value=False):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, _decision(finding, proposal), evidence(scan),
            agent_controller._os_finding_id(finding), proposal["proposal_id"])
        assert prepared["status"] == "ready", prepared
        assert dism.calls == []                                        # approval staging runs nothing
        pending = {}
        os_repairs.stage_os_ai_approval(pending, prepared, token="tok")
        result = os_repairs.execute_staged_os_ai_repair(
            pending, prepared["binding"]["binding_id"], "tok",
            scan_collector=lambda: detect(REPAIRABLE)[1], evidence_collector=evidence)
    assert dism.calls == ["/ScanHealth", "/RestoreHealth", "/CheckHealth"]
    assert result["status"] == expected
    assert result["execution_result"]["action"] == ACTION
    # The one-use approval cannot run the repair a second time.
    again = os_repairs.execute_staged_os_ai_repair(
        pending, prepared["binding"]["binding_id"], "tok",
        scan_collector=lambda: detect(REPAIRABLE)[1], evidence_collector=evidence)
    assert again["status"] == "blocked_before_execution" and len(dism.calls) == 3
