"""Phase E: dashboard views for the service start path (display helpers only).

No Windows query, no sc.exe; failure memory uses the conftest temp file.
"""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import config
from dashboard import os_repairs
from diagnosis import service_state_classifier as clf
from healing import os_recovery_cooldown, os_service_healing as svc, service_start_memory as memory

INVENTORY = clf.INVENTORY_FINDING_CATEGORY
EVALUATION = {
    "purpose": "Applies visual themes.", "role": "User experience.",
    "core_or_security_critical": False, "expected_state": "running",
    "trigger_start_assessment": "Not trigger-started.", "dependency_assessment": "RpcSs is running.",
    "failure_evidence_assessment": "No failure events.", "recommendation": "start",
}


@pytest.fixture(autouse=True)
def clean_cooldown():
    """Start attempts record a cooldown; never leak it into other test files."""
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def ai_result(evaluation=EVALUATION, **extra):
    return {"decision_source": "ai", "decision": {"selected_action": "start_windows_service",
                                                   "service_evaluation": evaluation}, **extra}


# ------------------------------------------------------------ AI evaluation
def test_validated_ai_evaluation_is_shown_in_plain_words():
    rows = {row["label"]: row["value"] for row in os_repairs.service_evaluation_view(ai_result())}
    assert rows["Purpose"] == "Applies visual themes."
    assert rows["Core or security-critical (AI's view)"] == "No"
    assert rows["Expected state"] == "Should be running"
    assert rows["AI recommendation"] == "Start the service"
    assert len(rows) == len(os_repairs.SERVICE_EVALUATION_FIELDS)


@pytest.mark.parametrize("result", [
    ai_result(decision_source="ai_rejected"),
    ai_result(ai_unavailable=True),
    {"decision_source": "manual", "decision": {"service_evaluation": EVALUATION}},
    ai_result(evaluation=None),
    None,
])
def test_evaluation_is_never_shown_for_a_rejected_unavailable_or_missing_ai_reply(result):
    assert os_repairs.service_evaluation_view(result) == []


def test_unexpected_evaluation_values_are_left_out():
    rows = os_repairs.service_evaluation_view(ai_result({**EVALUATION, "expected_state": "maybe",
                                                         "core_or_security_critical": "no", "role": "  "}))
    labels = {row["label"] for row in rows}
    assert not {"Expected state", "Core or security-critical (AI's view)", "Role"} & labels


# --------------------------------------------------------------- start path
def finding(name="Themes", category=INVENTORY, **extra):
    return {"category": category, "target": name, **extra}


def test_path_labels_for_each_kind_of_service_finding():
    gated = {"selected_action": "start_windows_service", "target_process": "Themes", "requires_ai_decision": True}
    assert os_repairs.service_start_path(finding(), gated)["kind"] == "needs_ai_evaluation"
    assert os_repairs.service_start_path(finding(decision_state="needs_ai_evaluation"))["kind"] == "needs_ai_evaluation"
    built_in = {"selected_action": "start_windows_service", "target_process": "BITS"}
    assert os_repairs.service_start_path(finding("BITS", "Windows service"), built_in)["kind"] == "built_in"
    blocked = finding(start_policy={"eligible": False, "blocked_reasons": ["Protected service."]})
    assert os_repairs.service_start_path(blocked)["kind"] == "blocked"
    assert os_repairs.service_start_path(finding())["kind"] == "manual"


def test_extra_list_path_label():
    proposal = {"selected_action": "start_windows_service", "target_process": "Themes"}
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ("Themes",)):
        assert os_repairs.service_start_path(finding(), proposal)["kind"] == "config_extra"
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):
        assert os_repairs.service_start_path(finding(), proposal)["kind"] == "manual"


def test_non_service_findings_get_no_path_label():
    assert os_repairs.service_start_path({"category": "Device", "target": "x"}) is None
    assert os_repairs.service_start_path(None) is None


# ----------------------------------------------------------- failure memory
def test_failure_memory_is_shown_with_its_retry_time():
    memory.record_start_failure("Themes", "did not stay running", now=1_800_000_000.0)
    view = os_repairs.service_failure_memory_view(finding(), now=1_800_000_000.0 + 60)
    assert view["reason"] == "did not stay running" and view["hours"] == 24
    assert view["retry_after"] != "unknown time"


def test_no_failure_memory_view_without_a_recent_failure_or_for_other_findings():
    assert os_repairs.service_failure_memory_view(finding()) is None
    memory.record_start_failure("Themes", "x")
    assert os_repairs.service_failure_memory_view({"category": "Device", "target": "Themes"}) is None
    assert os_repairs.service_failure_memory_view(finding("Other")) is None


# --------------------------------------------------------- execution outcome
def test_outcome_lines_for_a_verified_ai_start():
    lines = os_repairs.service_start_outcome_lines({
        "allowlist_source": "ai_evaluated_policy", "live_policy_check": {"eligible": True, "blocked_reasons": []},
        "stability_check": "passed", "stability_check_seconds": 30})
    assert lines[0].startswith("Start path: AI recommendation")
    assert "passed" in lines[1] and "30 seconds" in lines[2]


def test_outcome_lines_for_a_failed_and_remembered_start():
    lines = os_repairs.service_start_outcome_lines({
        "allowlist_source": "ai_evaluated_policy", "stability_check": "failed",
        "stability_check_seconds": 30, "failure_remembered": True})
    assert any("did not stay running" in line for line in lines)
    assert any("will not offer this start again for 24 hours" in line for line in lines)


def test_outcome_lines_for_a_blocked_live_check_and_other_sources():
    blocked = os_repairs.service_start_outcome_lines({
        "allowlist_source": "ai_evaluated_policy",
        "live_policy_check": {"eligible": False, "blocked_reasons": ["Dependency RpcSs is not running."]}})
    assert "blocked (Dependency RpcSs is not running.)" in blocked[1]
    assert os_repairs.service_start_outcome_lines({"allowlist_source": "built_in"}) == [
        "Start path: built-in start list (rule-based, no AI)."]
    assert os_repairs.service_start_outcome_lines({"action": "flush_dns"}) == []
    assert os_repairs.service_start_outcome_lines(None) == []
    unsaved = os_repairs.service_start_outcome_lines({"allowlist_source": "config_extra",
                                                      "failure_remembered": False})
    assert "could not be saved" in unsaved[-1]


# ------------------------------------------- executor reports what it saved
def _failed_start(name, live):
    approval = {**svc.build_service_approval(name), "approved": True}
    return svc.start_approved_service(
        name, approval, is_administrator=lambda: True,
        service_get=lambda _: SimpleNamespace(as_dict=lambda: {"status": "stopped", "start_type": "automatic"}),
        command_runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="boom"),
        clock=lambda: 0.0, sleeper=lambda s: None, stability_seconds=30, inventory_reader=lambda: live)


def test_executor_reports_whether_the_failure_was_remembered():
    svchost = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
    live = {"services": [
        {"name": "RpcSs", "display_name": "RpcSs", "status": "running", "start_type": "automatic"},
        {"name": "Themes", "display_name": "Themes", "status": "stopped", "start_type": "automatic",
         "start_type_detail": "automatic", "trigger_start": False, "delayed_start": False,
         "win32_exit_code": 0, "service_specific_exit_code": 0, "binary_path": svchost,
         "service_type": "Share Process", "dependencies": ["RpcSs"], "dependency_groups": [],
         "dependents": [], "last_exit_code_nonzero": False, "monitored_by_autoheal": False,
         "access_denied": False, "errors": []}]}
    result = _failed_start("Themes", live)
    assert result["status"] == "start_failed" and result["failure_remembered"] is True
    memory.MEMORY_PATH.unlink()                      # forget it, so the live check passes again
    with patch.object(memory, "record_start_failure", return_value=False):
        assert _failed_start("Themes", live)["failure_remembered"] is False
    built_in = _failed_start("BITS", live)
    assert built_in["status"] == "start_failed" and "failure_remembered" not in built_in


# ----------------------------------------------------------- dashboard wiring
def test_dashboard_compiles_and_uses_the_views():
    path = Path(__file__).resolve().parent / "dashboard" / "app.py"
    source = path.read_text(encoding="utf-8")
    compile(source, str(path), "exec")          # syntax check only; nothing is run
    for name in ("service_evaluation_view(ai_result)", "service_start_path(issue, proposal)",
                 "service_failure_memory_view(issue)", "service_start_outcome_lines(execution_result)"):
        assert name in source
