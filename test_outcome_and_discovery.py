"""Phase 6: outcome analysis, non-executable repair discovery, integration.

Mocked only: no Windows command, no repair, no real AI request.
"""

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from agent import agent_controller, decision_engine, repair_discovery
from dashboard import os_repairs
from healing import auto_repair
from healing.outcome_analysis import analyze_outcome, summarize_outcomes
from healing.repair_approval import build_approval_request


@pytest.fixture(autouse=True)
def no_commands():
    with patch.object(subprocess, "run", side_effect=AssertionError("no command may run")), \
         patch.object(subprocess, "Popen", side_effect=AssertionError("no command may run")):
        yield


def _client(payload):
    client = Mock()
    client.chat.completions.create.return_value = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))], usage=None)
    return client


# ---------------------------------------------------------------------------
# Outcome analysis
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("result, outcome, verified", [
    ({"status": "completed", "network_recovered": True}, "resolved", True),
    ({"status": "completed", "network_recovered": False}, "not_resolved", False),
    ({"status": "completed", "verification_outcome": "verified"}, "resolved", True),
    ({"status": "verification_failed", "verification_outcome": "failed"}, "failed", False),
    ({"status": "completed", "verification": {"status": "verified"}}, "resolved", True),
    ({"status": "partial", "verification": {"status": "verified"}}, "partially_resolved", True),
    ({"status": "completed", "verification": {"status": "not_improved"}}, "not_resolved", False),
    ({"status": "completed", "cpu_verification": {"status": "both_improved"}}, "resolved", True),
    ({"status": "completed", "cpu_verification": {"status": "mixed_result"}}, "partially_resolved", False),
    ({"status": "completed", "cpu_verification": {"status": "worsened"}}, "not_resolved", False),
    ({"status": "failed", "reason": "x"}, "failed", False),
    ({"status": "failed", "rollback_attempted": True, "rollback_verified": True}, "rolled_back", False),
])
def test_executed_outcomes_follow_measured_verification(result, outcome, verified):
    report = analyze_outcome("any", result)
    assert report["outcome"] == outcome and report["verified"] is verified
    assert report["execution_attempted"] is True


def test_command_success_without_verification_is_not_recovery():
    report = analyze_outcome("flush_dns", {"status": "completed", "message": "Command ran."})
    assert report["outcome"] == "unverified" and report["verified"] is None


@pytest.mark.parametrize("status, outcome", [
    ("awaiting_approval", "awaiting_approval"), ("blocked", "blocked"), ("rejected", "blocked"),
    ("skipped", "skipped"), ("test_mode", "skipped")])
def test_non_executed_results(status, outcome):
    report = analyze_outcome("x", {"status": status})
    assert report["outcome"] == outcome and report["execution_attempted"] is False


@pytest.mark.parametrize("value", [None, "completed", 5, []])
def test_missing_or_malformed_result_is_not_executed(value):
    assert analyze_outcome("x", value)["outcome"] == "not_executed"


def test_history_summary_counts_verified_successes_only():
    history = [{"repair_results": [
        {"action": "flush_dns", "status": "completed", "verification_outcome": "verified"},
        {"action": "flush_dns", "status": "completed"},
        {"action": "flush_dns", "status": "awaiting_approval"},
        {"action": "renew_ip", "status": "completed", "verification_outcome": "not_verified"},
        "junk", {"status": "completed"},
    ]}, None]
    summary = summarize_outcomes(history)
    assert summary["flush_dns"] == {"total": 3, "resolved": 1, "unverified": 1,
                                    "awaiting_approval": 1, "verified_success_rate": 0.5}
    assert summary["renew_ip"]["verified_success_rate"] == 0.0


# ---------------------------------------------------------------------------
# Repair discovery store
# ---------------------------------------------------------------------------

IDEA = {"domain": "os", "title": "Reset print spooler queue",
        "rationale": "Stuck print jobs keep the spooler failing.", "risk": "medium"}


def test_valid_idea_is_stored_as_non_executable(tmp_path):
    path = tmp_path / "d.json"
    outcome = repair_discovery.record_discoveries([IDEA], None, path)
    stored = repair_discovery.load_discoveries(path)
    assert outcome["recorded"][0]["slug"] == "reset_print_spooler_queue"
    assert stored[0]["executable"] is False and stored[0]["status"] == "proposed"
    assert stored[0]["proposed_by"] == "ai"


def test_repeated_idea_increments_occurrences(tmp_path):
    path = tmp_path / "d.json"
    repair_discovery.record_discoveries([IDEA], None, path)
    repair_discovery.record_discoveries([IDEA], None, path)
    stored = repair_discovery.load_discoveries(path)
    assert len(stored) == 1 and stored[0]["occurrences"] == 2


@pytest.mark.parametrize("idea", [
    {**IDEA, "command": "net stop spooler"},
    {**IDEA, "PowerShell": "Restart-Service Spooler"},
    {**IDEA, "script": "x"},
    {**IDEA, "title": "flush dns"},            # collides with a registered repair
    {**IDEA, "title": "Manual Review"},
    {**IDEA, "domain": "kernel"},
    {**IDEA, "title": ""},
    {**IDEA, "rationale": None},
    "just text",
])
def test_unsafe_or_invalid_ideas_are_rejected(tmp_path, idea):
    outcome = repair_discovery.record_discoveries([idea], None, tmp_path / "d.json")
    assert outcome["recorded"] == [] and len(outcome["rejected"]) == 1
    assert not (tmp_path / "d.json").exists()


def test_discovered_repairs_can_never_be_approved_or_executed(tmp_path):
    repair_discovery.record_discoveries([IDEA], None, tmp_path / "d.json")
    slug = repair_discovery.load_discoveries(tmp_path / "d.json")[0]["slug"]
    assert repair_discovery.is_executable(slug) is False
    assert build_approval_request(slug) is None
    result = auto_repair.execute_auto_repair(slug, {}, approval={"approved": True, "action": slug})
    assert result.get("status") != "completed"


def test_tampered_file_cannot_make_a_discovery_executable(tmp_path):
    path = tmp_path / "d.json"
    path.write_text(json.dumps([{**IDEA, "executable": True}]), encoding="utf-8")
    assert repair_discovery.load_discoveries(path)[0]["executable"] is False


def test_corrupt_store_loads_as_empty(tmp_path):
    path = tmp_path / "d.json"
    path.write_text("{not json", encoding="utf-8")
    assert repair_discovery.load_discoveries(path) == []


def test_only_three_ideas_per_request(tmp_path):
    ideas = [{**IDEA, "title": f"Idea number {i}"} for i in range(6)]
    assert len(repair_discovery.record_discoveries(ideas, None, tmp_path / "d.json")["recorded"]) == 3


@pytest.mark.parametrize("client", [None, _client({"wrong": 1}),
                                    Mock(**{"chat.completions.create.side_effect": OSError()})])
def test_discovery_request_failures_return_no_ideas(client):
    assert repair_discovery.request_discoveries(client, "os", {}) == []


def test_discovery_prompt_forbids_commands():
    client = _client({"ideas": []})
    repair_discovery.request_discoveries(client, "os", {"x": 1})
    prompt = client.chat.completions.create.call_args.kwargs["messages"][1]["content"]
    assert "Do not include commands" in prompt


# ---------------------------------------------------------------------------
# Decision engine + discovery
# ---------------------------------------------------------------------------

def _manual(**_):
    return [{"issue": "High CPU Usage", "selected_action": "manual_review", "reason": "nothing fits",
             "decision_source": "ai"}]


def test_engine_records_discoveries_only_when_asked_and_nothing_can_proceed(tmp_path):
    path = tmp_path / "d.json"
    with patch.object(agent_controller, "client", _client({"ideas": [IDEA]})), \
         patch.object(agent_controller, "decide_healing_actions", return_value=_manual()):
        off = decision_engine.decide("console", {"issues": ["High CPU Usage"]}, [], discovery_path=path)
        on = decision_engine.decide("console", {"issues": ["High CPU Usage"]}, [],
                                    discover=True, discovery_path=path)
    assert off["repair_discoveries"] is None
    assert on["repair_discoveries"]["recorded"][0]["executable"] is False
    assert on["decisions"][0]["status"] == "no_repair"


def test_engine_skips_discovery_without_ai(tmp_path):
    with patch.object(agent_controller, "decide_healing_actions", return_value=_manual()):
        result = decision_engine.decide("console", {"issues": []}, [], discover=True,
                                        discovery_path=tmp_path / "d.json")
    assert result["repair_discoveries"] is None


def test_engine_skips_discovery_when_a_repair_can_proceed(tmp_path):
    proposal = [{"selected_action": "reduce_process_priority", "target_pid": 4321,
                 "target_process": "game.exe", "decision_source": "ai"}]
    client = _client({"ideas": [IDEA]})
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "decide_healing_actions", return_value=proposal), \
         patch.object(agent_controller, "validate_decision", side_effect=lambda d, *a: d):
        result = decision_engine.decide("console", {}, [], discover=True, admin=True,
                                        remote_session=False, discovery_path=tmp_path / "d.json")
    assert result["decisions"][0]["status"] == "awaiting_approval"
    assert result["repair_discoveries"] is None
    client.chat.completions.create.assert_not_called()


# ---------------------------------------------------------------------------
# Integration points
# ---------------------------------------------------------------------------

def test_os_dashboard_result_carries_an_advisory_safety_gate():
    finding = {"category": "Windows service", "target": "BITS"}
    decision = {"issue_id": agent_controller._os_finding_id(finding), "selected_action": "manual_review",
                "repair_required": False, "manual_review": {"required": True}}
    with patch.object(agent_controller, "execute_investigation",
                      return_value={"status": "completed", "result": {}}), \
         patch.object(agent_controller, "decide_os_healing_actions", return_value=[decision]), \
         patch.object(agent_controller, "validate_os_decision", side_effect=lambda d, *_: d):
        result = os_repairs.investigate_os_finding({"report": {}}, finding)
    assert result["safety_gate"]["passed"] is False and result["safety_gate"]["repair"] is False


def test_gate_fails_closed_when_measurements_error():
    from healing import safety_gate
    with patch("healing.network_repair.is_admin", side_effect=OSError()), \
         patch("healing.network_repair.remote_session_detected", side_effect=OSError()), \
         patch("config.NETWORK_ALLOW_RENEW_IP", True):
        report = safety_gate.evaluate({"selected_action": "renew_ip"}, domain="network", validated=True)
    failed = {c["name"] for c in report["checks"] if not c["passed"]}
    assert {"administrator", "no_remote_session"} <= failed


def test_console_rows_include_outcome_and_gate():
    import inspect
    from monitoring import system_monitoring
    source = inspect.getsource(system_monitoring.monitor_system)
    assert '"outcome_analysis": analyze_outcome(' in source
    assert 'safety_gate.evaluate(' in source and 'domain="console"' in source
