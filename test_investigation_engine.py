"""Phase 4: bounded AI investigation planner.

Every AI reply is a fake client; every tool is a mock or reads a synthetic
report. Nothing here runs a Windows command or a repair.
"""

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

from agent import agent_controller, investigation_engine
from agent.investigation_engine import SOURCE_AI, SOURCE_FIXED, plan_investigations
from dashboard import os_repairs


ALLOWED = {"investigate_os_event_logs": "events", "investigate_windows_updates": "updates"}
BASELINE = [{"tool": "investigate_windows_services", "result": {"status": "completed"}}]


@pytest.fixture(autouse=True)
def no_commands():
    with patch.object(subprocess, "run", side_effect=AssertionError("no command may run")), \
         patch.object(subprocess, "Popen", side_effect=AssertionError("no command may run")):
        yield


def _response(content):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
                           usage=None)


def replies(*contents, error=None):
    """Fake client returning each reply in turn (dicts are sent as JSON)."""
    client = Mock()
    if error is not None:
        client.chat.completions.create.side_effect = error
    else:
        client.chat.completions.create.side_effect = [
            _response(item if isinstance(item, str) else json.dumps(item)) for item in contents]
    return client


def tool_runner():
    return MagicMock(side_effect=lambda name: {"status": "completed", "tool": name,
                                               "result": {"marker": name}})


def plan(client, **overrides):
    runner = overrides.pop("run_tool", None) or tool_runner()
    allowed = overrides.pop("allowed_tools", ALLOWED)
    outcome = plan_investigations(client, context={"category": "Windows service"},
                                  baseline=BASELINE, allowed_tools=allowed, run_tool=runner,
                                  **overrides)
    return outcome, runner


# ---------------------------------------------------------------------------
# Positive: AI adds allowed evidence on top of the baseline
# ---------------------------------------------------------------------------

def test_ai_requested_allowed_tool_is_added_after_baseline():
    outcome, runner = plan(replies({"tool_requests": ["investigate_os_event_logs"], "done": True}))
    assert [item["tool"] for item in outcome["investigations"]] == [
        "investigate_windows_services", "investigate_os_event_logs"]
    runner.assert_called_once_with("investigate_os_event_logs")
    assert outcome["plan"]["source"] == SOURCE_AI
    assert outcome["plan"]["ai_requested_tools"] == ["investigate_os_event_logs"]
    assert outcome["plan"]["stop_reason"] == "ai_done"


def test_ai_can_say_baseline_is_enough():
    outcome, runner = plan(replies({"tool_requests": [], "done": True, "reasoning": "Enough."}))
    runner.assert_not_called()
    assert outcome["investigations"] == BASELINE
    assert outcome["plan"]["source"] == SOURCE_AI and outcome["plan"]["reasoning"] == "Enough."


def test_second_round_sees_new_evidence_then_stops():
    client = replies({"tool_requests": ["investigate_os_event_logs"], "done": False},
                     {"tool_requests": ["investigate_windows_updates"], "done": True})
    outcome, runner = plan(client)
    assert outcome["plan"]["rounds"] == 2 and outcome["plan"]["ai_calls"] == 2
    second_prompt = client.chat.completions.create.call_args_list[1].kwargs["messages"][1]["content"]
    assert "investigate_os_event_logs" in second_prompt and "marker" in second_prompt
    assert runner.call_count == 2


# ---------------------------------------------------------------------------
# Negative / safety: only allowlisted names, bounded, no arguments
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["run_powershell", "analyze_network", "analyze_high_cpu",
                                  "start_windows_service", "", 5, None, {"tool": "x"}])
def test_unknown_or_not_allowed_tools_are_refused_and_never_run(name):
    outcome, runner = plan(replies({"tool_requests": [name], "done": True}))
    runner.assert_not_called()
    assert outcome["plan"]["refused_tools"][0]["reason"] == "not_allowed"
    assert outcome["investigations"] == BASELINE


def test_already_collected_tool_is_reused_not_rerun():
    client = replies({"tool_requests": ["investigate_windows_services"], "done": True})
    outcome, runner = plan(client, allowed_tools={**ALLOWED, "investigate_windows_services": "s"})
    runner.assert_not_called()
    assert outcome["investigations"] == BASELINE


def test_tool_call_limit_is_enforced():
    client = replies({"tool_requests": list(ALLOWED), "done": True})
    outcome, runner = plan(client, max_tool_calls=1)
    assert runner.call_count == 1
    assert outcome["plan"]["refused_tools"] == [{"tool": "investigate_windows_updates",
                                                 "reason": "tool_limit"}]


def test_round_limit_is_enforced():
    client = replies({"tool_requests": ["investigate_os_event_logs"], "done": False},
                     {"tool_requests": ["investigate_windows_updates"], "done": False})
    outcome, _ = plan(client, max_rounds=2)
    assert client.chat.completions.create.call_count == 2
    assert outcome["plan"]["stop_reason"] == "round_limit"


def test_tools_are_called_by_name_only():
    outcome, runner = plan(replies({"tool_requests": ["investigate_os_event_logs"],
                                    "arguments": {"cmd": "del"}, "done": True}))
    runner.assert_called_once_with("investigate_os_event_logs")


def test_large_evidence_is_trimmed_in_the_prompt():
    big = [{"tool": "investigate_windows_services", "result": {"text": "x" * 50_000}}]
    client = replies({"tool_requests": [], "done": True})
    plan_investigations(client, context={}, baseline=big, allowed_tools=ALLOWED,
                        run_tool=tool_runner())
    prompt = client.chat.completions.create.call_args.kwargs["messages"][1]["content"]
    assert "[trimmed]" in prompt and len(prompt) < 10_000


# ---------------------------------------------------------------------------
# Missing AI / unusable replies: baseline only, labelled fixed_map
# ---------------------------------------------------------------------------

def test_missing_client_returns_baseline_without_any_request():
    outcome, runner = plan(None)
    runner.assert_not_called()
    assert outcome["investigations"] == BASELINE
    assert outcome["plan"]["source"] == SOURCE_FIXED
    assert outcome["plan"]["stop_reason"] == "ai_unavailable"


@pytest.mark.parametrize("client, stop", [
    (replies(error=TimeoutError("slow")), "ai_failed"),
    (replies("not json"), "ai_invalid_json"),
    (replies({"decisions": []}), "ai_invalid_shape"),
    (replies({"tool_requests": "investigate_os_event_logs"}), "ai_invalid_shape"),
    (replies({"tool_requests": [], "done": "yes"}), "ai_invalid_shape"),
])
def test_unusable_first_reply_falls_back_to_fixed_map(client, stop):
    outcome, runner = plan(client)
    runner.assert_not_called()
    assert outcome["investigations"] == BASELINE
    assert outcome["plan"]["source"] == SOURCE_FIXED and outcome["plan"]["stop_reason"] == stop


def test_failure_in_second_round_keeps_first_round_evidence():
    client = Mock()
    client.chat.completions.create.side_effect = [
        _response(json.dumps({"tool_requests": ["investigate_os_event_logs"], "done": False})),
        RuntimeError("offline")]
    outcome, _ = plan(client)
    assert [item["tool"] for item in outcome["investigations"]][-1] == "investigate_os_event_logs"
    assert outcome["plan"]["source"] == SOURCE_AI and outcome["plan"]["stop_reason"] == "ai_failed"


def test_tool_error_is_recorded_not_raised():
    runner = MagicMock(side_effect=RuntimeError("boom"))
    outcome, _ = plan(replies({"tool_requests": ["investigate_os_event_logs"], "done": True}),
                      run_tool=runner)
    assert outcome["investigations"][-1]["result"] == {
        "status": "failed", "tool": "investigate_os_event_logs", "reason": "RuntimeError"}


def test_engine_module_cannot_execute_anything():
    source = open(investigation_engine.__file__, encoding="utf-8").read()
    for forbidden in ("import subprocess", "import os", "from healing", "exec(", "eval("):
        assert forbidden not in source


# ---------------------------------------------------------------------------
# OS dashboard integration (investigate_os_finding)
# ---------------------------------------------------------------------------

def _finding():
    return {"category": "Windows service", "target": "BITS", "issue": "BITS is stopped.",
            "status": "Stopped"}


def _run_dashboard(client, decide_return=None):
    finding = _finding()
    issue_id = agent_controller._os_finding_id(finding)
    decision = {"issue_id": issue_id, "selected_action": "manual_review", "repair_required": False,
                "manual_review": {"required": True, "recommendation": ""}}
    execute = MagicMock(side_effect=lambda name, **kw: {"status": "completed", "tool": name,
                                                        "result": {"marker": name}})
    decide = MagicMock(return_value=decide_return or [decision])
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "execute_investigation", execute), \
         patch.object(agent_controller, "decide_os_healing_actions", decide), \
         patch.object(agent_controller, "validate_os_decision", side_effect=lambda d, *_: d), \
         patch.object(agent_controller, "execute_auto_repair") as repair:
        result = os_repairs.investigate_os_finding({"report": {"r": 1}}, finding)
    repair.assert_not_called()
    return result, execute, decide


def test_dashboard_passes_ai_planned_evidence_to_the_decision():
    client = replies({"tool_requests": ["investigate_os_event_logs"], "done": True})
    result, execute, decide = _run_dashboard(client)
    tools = [item["tool"] for item in decide.call_args.args[1]]
    assert tools == ["investigate_windows_services", "investigate_os_event_logs"]
    assert result["investigation_plan"]["source"] == SOURCE_AI
    assert [c.args[0] for c in execute.call_args_list] == tools
    for c in execute.call_args_list:
        assert c.kwargs == {"arguments": {}, "health_report": {"r": 1}}


def test_dashboard_never_lets_the_planner_run_live_network_probes():
    client = replies({"tool_requests": ["analyze_network", "analyze_high_ram",
                                        "preview_temp_cleanup"], "done": True})
    result, execute, _ = _run_dashboard(client)
    assert [c.args[0] for c in execute.call_args_list] == ["investigate_windows_services"]
    assert {item["tool"] for item in result["investigation_plan"]["refused_tools"]} == {
        "analyze_network", "analyze_high_ram", "preview_temp_cleanup"}


def test_dashboard_without_ai_uses_fixed_map_only():
    result, execute, decide = _run_dashboard(None)
    assert [item["tool"] for item in decide.call_args.args[1]] == ["investigate_windows_services"]
    assert result["investigation_plan"]["source"] == SOURCE_FIXED


def test_dashboard_planner_crash_keeps_baseline():
    with patch("agent.investigation_engine.plan_investigations", side_effect=RuntimeError("x")):
        result, _, decide = _run_dashboard(replies({"tool_requests": [], "done": True}))
    assert [item["tool"] for item in decide.call_args.args[1]] == ["investigate_windows_services"]
    assert result["investigation_plan"]["source"] == SOURCE_FIXED
    assert result["investigation_plan"]["stop_reason"] == "planner_error_RuntimeError"


def test_planner_label_is_separate_from_the_decision_source():
    # The AI planned the investigation, but the decision came back unusable.
    client = replies({"tool_requests": [], "done": True})
    unusable = [{**agent_controller._os_manual_decision(
        _finding(), agent_controller._os_finding_id(_finding()), "r"),
        "ai_reply_unusable": True, "decision_source": "manual"}]
    result, _, _ = _run_dashboard(client, decide_return=unusable)
    assert result["investigation_plan"]["source"] == SOURCE_AI
    assert result["decision_source"] == "manual"


def test_validator_still_only_cites_fixed_map_tools():
    # Extra AI-requested evidence informs the decision but is not citable support
    # for a repair: compatible tools still come from the shared fixed map.
    from diagnosis.os_investigation_tools import os_investigation_tools_for
    assert "investigate_os_event_logs" not in os_investigation_tools_for(_finding())


def test_conftest_blocks_the_real_client_by_default():
    assert agent_controller.client is None
