"""Phase 2: read-only DISM /CheckHealth detection for the component store repair.

Every command is faked: DISM never runs, nothing is repaired.
"""

import os
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard import os_repairs
from diagnosis import os_integrity_diagnosis as diag
from diagnosis.os_investigation_tools import os_investigation_tools_for
from healing import os_command, os_integrity_healing, os_recovery_cooldown
from monitoring import os_integrity_monitor as monitor

HEALTHY = "Deployment Image Servicing and Management tool\nNo component store corruption detected.\nThe operation completed successfully."
REPAIRABLE = "Deployment Image Servicing and Management tool\nThe component store is repairable.\nThe operation completed successfully."
UNREPAIRABLE = "The component store cannot be repaired."
GERMAN = "Der Komponentenspeicher kann repariert werden."


@pytest.fixture(autouse=True)
def clean_state():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


class FakeRun:
    def __init__(self, text="", returncode=0, error=None):
        self.text, self.returncode, self.error, self.calls = text, returncode, error, []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.error:
            raise self.error
        return SimpleNamespace(returncode=self.returncode, stdout=self.text.encode("utf-8"), stderr=b"")


def check(text="", *, admin=True, **kwargs):
    run = FakeRun(text, **kwargs)
    return monitor.get_component_store_health(runner=run, is_administrator=lambda: admin), run


# ------------------------------------------------------------------- monitor
@pytest.mark.parametrize("text, status", [
    (HEALTHY, "healthy"), (REPAIRABLE, "repairable"), (UNREPAIRABLE, "unrepairable"),
    (GERMAN, "unknown"), ("", "unknown"),
])
def test_monitor_classifies_the_dism_result(text, status):
    result, run = check(text)
    assert result["status"] == status and result["checked"] is True
    argv, kwargs = run.calls[0]
    assert argv == [os.path.join(os_command.system_root(), "System32", "dism.exe"),
                    "/Online", "/Cleanup-Image", "/CheckHealth"]
    assert kwargs["timeout"] == monitor.CHECK_TIMEOUT_SECONDS and len(run.calls) == 1


def test_monitor_runs_nothing_without_administrator_rights():
    result, run = check(REPAIRABLE, admin=False)
    assert result["status"] == "unavailable" and result["needs_admin"] is True and run.calls == []


def test_monitor_fails_closed_when_the_admin_check_breaks():
    def broken():
        raise OSError("token")
    run = FakeRun(REPAIRABLE)
    result = monitor.get_component_store_health(runner=run, is_administrator=broken)
    assert result["status"] == "unavailable" and run.calls == []


@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("dism", 120), OSError("boom")])
def test_monitor_reports_errors_and_timeouts_as_unavailable(error):
    result, _ = check(error=error)
    assert result["status"] == "unavailable" and result["errors"]


def test_monitor_skips_while_an_integrity_repair_runs():
    assert os_integrity_healing._LOCK.acquire(blocking=False)
    try:
        result, run = check(REPAIRABLE)
    finally:
        os_integrity_healing._LOCK.release()
    assert result["status"] == "unavailable" and run.calls == []
    assert os_integrity_healing._LOCK.acquire(blocking=False)          # released again afterwards
    os_integrity_healing._LOCK.release()


# ----------------------------------------------------------------- diagnosis
def updates(code):
    return [{"update_id": "KB1", "error_code": code, "status": "historical_repeated_failure"}]


def by_target(findings):
    return {item["target"]: item for item in findings}


def test_repairable_dism_result_creates_only_the_component_store_finding():
    findings = by_target(diag.diagnose_system_integrity([], {"status": "repairable", "reason": "r"}))
    assert set(findings) == {diag.COMPONENT_STORE_TARGET}                        # no SFC finding
    store = findings[diag.COMPONENT_STORE_TARGET]
    assert store["repair_action"] == "repair_component_store"
    assert store["status"] == "repairable_reported" and store["dism_check"]["status"] == "repairable"
    assert diag.component_store_repair_is_justified(store) is True


def test_update_codes_and_dism_merge_into_one_component_store_finding():
    findings = diag.diagnose_system_integrity(updates("0x800F0831"), {"status": "repairable"})
    targets = [item["target"] for item in findings]
    assert targets.count(diag.COMPONENT_STORE_TARGET) == 1 and diag.SYSTEM_FILES_TARGET in targets
    store = by_target(findings)[diag.COMPONENT_STORE_TARGET]
    assert "DISM /CheckHealth" in store["diagnosis"] and "0x800F0831" in store["diagnosis"]


def test_unrepairable_store_is_manual_recovery_without_a_proposal():
    findings = by_target(diag.diagnose_system_integrity(updates("0x800F0831"), {"status": "unrepairable"}))
    store = findings[diag.COMPONENT_STORE_TARGET]
    assert store["repair_action"] is None and "installation media" in store["next_step"]
    assert diag.component_store_repair_is_justified(store) is False
    assert findings[diag.SYSTEM_FILES_TARGET]["repair_action"] == "repair_system_files"


@pytest.mark.parametrize("status", ["unavailable", "unknown"])
def test_unknown_store_health_is_a_limitation_never_healthy(status):
    findings = diag.diagnose_system_integrity([], {"status": status, "reason": "No admin."})
    assert len(findings) == 1
    assert findings[0]["classification"] == "unknown" and findings[0]["repair_action"] is None
    assert diag.component_store_repair_is_justified(findings[0]) is False


def test_healthy_store_and_no_codes_give_no_finding():
    assert diag.diagnose_system_integrity([], {"status": "healthy"}) == []
    assert diag.diagnose_system_integrity([], None) == []


def test_update_codes_alone_keep_the_old_behaviour():
    findings = by_target(diag.diagnose_system_integrity(updates("0x80073712")))
    assert set(findings) == {diag.COMPONENT_STORE_TARGET, diag.SYSTEM_FILES_TARGET}
    assert findings[diag.COMPONENT_STORE_TARGET]["status"] == "suspected_corruption"


def test_forged_findings_are_not_justified():
    assert diag.component_store_repair_is_justified({"category": "WMI", "dism_check_status": "repairable",
                                                     "target": diag.COMPONENT_STORE_TARGET}) is False
    assert diag.component_store_repair_is_justified({"category": diag.CATEGORY, "dism_check_status": "repairable",
                                                     "target": diag.SYSTEM_FILES_TARGET}) is False
    assert diag.system_file_repair_is_justified({"category": diag.CATEGORY, "dism_check_status": "repairable",
                                                 "target": diag.SYSTEM_FILES_TARGET,
                                                 "corruption_codes": []}) is False


# ---------------------------------------------------------------------- scan
def scan_with(integrity, extra=None):
    report = {"services": {"services": []}, "event_logs": {"events": []}, "integrity": integrity,
              **(extra or {})}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return os_repairs.collect_os_repair_scan(report=report)


def integrity_cards(scan):
    return [item for item in scan["issues"] if item["category"] == diag.CATEGORY]


def bucket(scan):
    entry = next(item for item in os_repairs.build_unified_issue_register(scan)
                 if item["category"] == diag.CATEGORY)
    return entry["finding_bucket"]


def test_repairable_store_is_offered_the_dism_repair_with_approval():
    scan = scan_with({"status": "repairable", "reason": "DISM reports the component store is repairable."})
    assert [item["selected_action"] for item in scan["proposals"]] == ["repair_component_store"]
    proposal = scan["proposals"][0]
    assert proposal["approval_request"].get("approved") is not True                  # never pre-approved
    assert proposal["evidence"]["dism_check"]["status"] == "repairable"
    assert len(integrity_cards(scan)) == 1 and bucket(scan) == "repairable_active"


def test_unavailable_store_check_is_a_monitoring_limitation():
    scan = scan_with({"status": "unavailable", "reason": "DISM needs administrator rights.", "needs_admin": True})
    assert scan["proposals"] == [] and bucket(scan) == "monitoring_limitation"


def test_unrepairable_store_is_manual_recovery():
    scan = scan_with({"status": "unrepairable", "reason": "Cannot be repaired online."})
    assert scan["proposals"] == [] and bucket(scan) == "manual_recovery"


def test_healthy_store_shows_no_integrity_card():
    assert integrity_cards(scan_with({"status": "healthy"})) == []


# ------------------------------------------------------------------------ AI
def test_ai_tool_reads_the_scan_result_and_never_runs_dism():
    with patch("monitoring.os_integrity_monitor.get_component_store_health",
               side_effect=AssertionError("must not run DISM")):
        present = agent_controller._investigate_system_integrity(
            {"integrity": {"status": "repairable", "reason": "r", "output_excerpt": "x"}})
        missing = agent_controller._investigate_system_integrity({})
    assert present["component_store"]["status"] == "repairable"
    assert missing["component_store"]["status"] == "unavailable"


def test_system_integrity_findings_get_the_new_tool_first():
    assert os_investigation_tools_for({"category": diag.CATEGORY})[0] == "investigate_system_integrity"
    assert "investigate_system_integrity" in agent_controller.OS_INVESTIGATION_TOOLS


def _ai_decision(finding, proposal):
    return {"issue_id": agent_controller._os_finding_id(finding), "diagnosis": "Component store repairable.",
            "supporting_evidence": [{"tool": "investigate_system_integrity", "path": "/component_store/status"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "repair_component_store", "candidate_id": proposal["proposal_id"],
            "target": {}, "parameters": {}, "reason": "DISM reports repairable.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""}}


def test_ai_recommendation_citing_dism_evidence_can_be_staged_for_approval():
    scan = scan_with({"status": "repairable", "reason": "r"})
    finding = integrity_cards(scan)[0]
    proposal = scan["proposals"][0]
    investigations = [{"tool": "investigate_system_integrity",
                       "result": agent_controller.execute_investigation("investigate_system_integrity", {},
                                                                        scan["report"])}]
    with patch("healing.os_command.is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, _ai_decision(finding, proposal), investigations,
            agent_controller._os_finding_id(finding), proposal["proposal_id"])
    assert prepared["status"] == "ready", prepared


def test_ai_cannot_get_a_dism_repair_without_admin():
    scan = scan_with({"status": "repairable", "reason": "r"})
    finding = integrity_cards(scan)[0]
    proposal = scan["proposals"][0]
    investigations = [{"tool": "investigate_system_integrity",
                       "result": agent_controller.execute_investigation("investigate_system_integrity", {},
                                                                        scan["report"])}]
    with patch("healing.os_command.is_administrator", return_value=False):
        result = agent_controller.validate_os_decision(
            _ai_decision(finding, proposal), {"os_findings": [finding], "os_proposals": [proposal]},
            investigations)
    assert result["selected_action"] == "manual_review"


# ------------------------------------------------------------- health report
def test_health_report_collects_the_integrity_section():
    from monitoring import system_health_report as shr
    result = {"status": "repairable", "reason": "r", "checked": True, "errors": []}
    with patch.object(shr, "get_component_store_health", return_value=result) as collector:
        names = [name for name in dir(shr) if name.startswith("get_") and name not in
                 {"get_system_health_report", "get_component_store_health"}]
        patches = [patch.object(shr, name, return_value={}) for name in names]
        patches += [patch.object(shr, "check_network", return_value={})]
        for item in patches:
            item.start()
        try:
            report = shr.get_system_health_report(precollected={"resources": {}})
        finally:
            for item in patches:
                item.stop()
    collector.assert_called_once()
    assert report["integrity"] == result
    assert "system_integrity" in report["timings"]["groups"]
