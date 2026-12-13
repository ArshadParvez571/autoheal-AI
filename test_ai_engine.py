"""Phase 3: shared AI engine (agent/ai_engine.py) and the OS decision migration.

The LLM client is always a mock; no network request is made and nothing runs.
"""

import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from agent import agent_controller, ai_engine
from dashboard import os_repairs
from healing import os_recovery_cooldown, os_service_healing


def fake_client(content=None, *, error=None, usage=None):
    client = Mock()
    if error is not None:
        client.chat.completions.create.side_effect = error
    else:
        response = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
                                   usage=usage)
        client.chat.completions.create.return_value = response
    return client


MESSAGES = [{"role": "user", "content": "hello"}]


# ---------------------------------------------------------------------------
# Engine statuses
# ---------------------------------------------------------------------------

def test_missing_client_sends_nothing():
    result = ai_engine.request_json(None, MESSAGES, purpose="t")
    assert result["status"] == "unavailable" and result["data"] is None


def test_completed_reply_returns_data_and_usage():
    usage = SimpleNamespace(prompt_tokens=12, completion_tokens=5, total_tokens=17)
    result = ai_engine.request_json(fake_client('{"a": 1}', usage=usage), MESSAGES, purpose="t")
    assert result["status"] == "completed" and result["data"] == {"a": 1}
    assert result["usage"] == {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}
    assert ai_engine.reply_is_usable(result)


def test_request_failure_reports_only_the_error_type():
    secret = "sk-or-v1-THIS-MUST-NOT-LEAK"
    result = ai_engine.request_json(fake_client(error=RuntimeError(secret)), MESSAGES, purpose="t")
    assert result["status"] == "failed" and result["error_type"] == "RuntimeError"
    assert secret not in json.dumps(result)


@pytest.mark.parametrize("content", [None, "", "not json", "[1, 2]", "{broken"])
def test_unreadable_reply_is_invalid_json(content):
    result = ai_engine.request_json(fake_client(content), MESSAGES, purpose="t")
    assert result["status"] == "invalid_json" and result["data"] is None
    assert not ai_engine.reply_is_usable(result)


def test_wrong_shape_is_rejected_by_validate():
    result = ai_engine.request_json(fake_client('{"x": 1}'), MESSAGES, purpose="t",
                                    validate=lambda d: None if "decisions" in d else "no decisions")
    assert result["status"] == "invalid_shape" and result["data"] is None


def test_a_crashing_validator_fails_closed():
    result = ai_engine.request_json(fake_client('{"x": 1}'), MESSAGES, purpose="t",
                                    validate=lambda d: d["missing"])
    assert result["status"] == "invalid_shape"


def test_oversized_prompt_is_never_sent():
    client = fake_client('{"a": 1}')
    big = [{"role": "user", "content": "x" * (ai_engine.MAX_PROMPT_CHARS + 1)}]
    result = ai_engine.request_json(client, big, purpose="t")
    assert result["status"] == "over_budget"
    client.chat.completions.create.assert_not_called()


def test_output_tokens_are_capped():
    client = fake_client('{"a": 1}')
    ai_engine.request_json(client, MESSAGES, purpose="t", max_tokens=99_999)
    assert client.chat.completions.create.call_args.kwargs["max_tokens"] == ai_engine.MAX_OUTPUT_TOKENS
    assert client.chat.completions.create.call_args.kwargs["model"] == ai_engine.DEFAULT_MODEL


@pytest.mark.parametrize("text,expected", [
    ('{"a": 1}', {"a": 1}),
    ('```json\n{"a": 1}\n```', {"a": 1}),
    ('Here you go: {"a": 1} thanks', {"a": 1}),
])
def test_parser_accepts_the_same_formats_as_before(text, expected):
    assert ai_engine.parse_json_object(text) == expected
    assert agent_controller.parse_decision_json(text) == expected   # delegated, identical


@pytest.mark.parametrize("text", ["", "no braces", "[1]", "{bad json}"])
def test_parser_rejects_the_same_inputs_as_before(text):
    with pytest.raises(ValueError):
        agent_controller.parse_decision_json(text)


# ---------------------------------------------------------------------------
# OS decision call (decide_os_healing_actions) now uses the engine
# ---------------------------------------------------------------------------

BITS = {"name": "BITS", "display_name": "BITS", "status": "Stopped", "start_type": "automatic",
        "healthy": False, "state_expectation": "should_run"}


@pytest.fixture(autouse=True)
def clean():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def _scan():
    return os_repairs.collect_os_repair_scan({
        "services": {"services": [dict(BITS)]}, "device_health": {"devices": []},
        "event_logs": {"events": []},
        "restart": {"restart_required": False, "history": {"status": "no_restart_history"}},
        "errors": []})


def _finding_and_proposal():
    scan = _scan()
    finding = next(i for i in scan["issues"] if i["category"] == "Windows service")
    return scan, finding, scan["proposals"][0]


def _decide(client):
    scan, finding, proposal = _finding_and_proposal()
    with patch.object(agent_controller, "client", client):
        return agent_controller.decide_os_healing_actions(
            {"os_findings": [finding], "os_proposals": [proposal]}, [])


def _ai_reply(finding):
    return json.dumps({"decisions": [{
        "issue_id": agent_controller._os_finding_id(finding), "diagnosis": "d",
        "supporting_evidence": [], "possible_causes": [], "unknowns": [],
        "repair_required": False, "selected_action": "manual_review", "target": {},
        "parameters": {}, "reason": "unclear", "confidence": "medium",
        "manual_review": {"required": True, "recommendation": "check it"}}]})


@pytest.mark.parametrize("client,kind", [
    (fake_client(error=TimeoutError("slow")), "TimeoutError"),
    (fake_client("I think you should start BITS."), "ValueError"),
])
def test_os_request_failure_keeps_the_existing_manual_fallback(client, kind):
    [decision] = _decide(client)
    assert decision["selected_action"] == "manual_review"
    assert decision["ai_unavailable"] is True
    assert f"could not be parsed safely ({kind})" in decision["reason"]


def test_os_oversized_prompt_falls_back_without_a_request():
    client = fake_client('{"decisions": []}')
    with patch.object(ai_engine, "MAX_PROMPT_CHARS", 10):
        [decision] = _decide(client)
    client.chat.completions.create.assert_not_called()
    assert decision["ai_unavailable"] is True and decision["selected_action"] == "manual_review"


@pytest.mark.parametrize("content", ['{"decisions": []}', '{"other": 1}'])
def test_os_reply_without_a_decision_is_labelled_manual_not_ai(content):
    [decision] = _decide(fake_client(content))
    assert decision["selected_action"] == "manual_review"
    assert decision["decision_source"] == "manual"
    assert decision["ai_reply_unusable"] is True
    assert "ai_unavailable" not in decision        # the AI was reachable


def test_os_real_ai_decision_is_still_validated_and_not_relabelled():
    scan, finding, proposal = _finding_and_proposal()
    with patch.object(agent_controller, "client", fake_client(_ai_reply(finding))):
        [decision] = agent_controller.decide_os_healing_actions(
            {"os_findings": [finding], "os_proposals": [proposal]}, [])
    assert decision["selected_action"] == "manual_review"
    assert decision["reason"] == "check it"
    assert "decision_source" not in decision and "ai_reply_unusable" not in decision


def test_os_ai_still_cannot_start_a_service_without_evidence():
    scan, finding, proposal = _finding_and_proposal()
    reply = json.loads(_ai_reply(finding))
    reply["decisions"][0].update(selected_action="start_windows_service", repair_required=True,
                                 target={"service_name": "BITS"}, confidence="high",
                                 manual_review={"required": False, "recommendation": ""})
    with patch.object(agent_controller, "client", fake_client(json.dumps(reply))), \
         patch.object(os_service_healing, "_is_administrator", return_value=True):
        [decision] = agent_controller.decide_os_healing_actions(
            {"os_findings": [finding], "os_proposals": [proposal]}, [])
    assert decision["selected_action"] == "manual_review"     # no cited evidence -> rejected


# ---------------------------------------------------------------------------
# Dashboard label (investigate_os_finding)
# ---------------------------------------------------------------------------

def _dashboard(client):
    scan, finding, proposal = _finding_and_proposal()
    with patch.object(agent_controller, "client", client), \
         patch.object(os_repairs, "collect_os_finding_investigations", return_value=[]):
        return os_repairs.investigate_os_finding(scan, finding, proposal)


def test_dashboard_labels_an_empty_ai_reply_as_manual():
    result = _dashboard(fake_client('{"decisions": []}'))
    assert result["decision_source"] == "manual"
    assert result["ai_unavailable"] is False


def test_dashboard_labels_a_real_ai_decision_as_ai():
    scan, finding, proposal = _finding_and_proposal()
    result = _dashboard(fake_client(_ai_reply(finding)))
    assert result["decision_source"] == "ai"


def test_dashboard_labels_missing_key_as_manual_unavailable():
    result = _dashboard(None)
    assert result["decision_source"] == "manual" and result["ai_unavailable"] is True


# ---------------------------------------------------------------------------
# Phase 3b: reraise / text mode, and every remaining call site migrated
# ---------------------------------------------------------------------------

import inspect                                         # noqa: E402
from diagnosis import ai_diagnosis                     # noqa: E402
from network_test_support import diagnostics, network_test_safety  # noqa: E402,F401


def test_reraise_raises_for_missing_client_budget_and_request_errors():
    with pytest.raises(ai_engine.AIUnavailableError):
        ai_engine.request_json(None, MESSAGES, purpose="t", reraise=True)
    with patch.object(ai_engine, "MAX_PROMPT_CHARS", 1), pytest.raises(ai_engine.AIBudgetExceededError):
        ai_engine.request_json(fake_client("{}"), MESSAGES, purpose="t", reraise=True)
    with pytest.raises(TimeoutError):
        ai_engine.request_json(fake_client(error=TimeoutError()), MESSAGES, purpose="t", reraise=True)


def test_reraise_never_raises_for_a_bad_reply():
    assert ai_engine.request_json(fake_client("nope"), MESSAGES, purpose="t",
                                  reraise=True)["status"] == "invalid_json"


def test_broken_response_object_is_an_invalid_reply_not_a_request_failure():
    client = Mock()
    client.chat.completions.create.return_value = SimpleNamespace(choices=[])
    assert ai_engine.request_json(client, MESSAGES, purpose="t")["status"] == "invalid_json"


def test_timeout_is_passed_only_when_given():
    client = fake_client("{}")
    ai_engine.request_json(client, MESSAGES, purpose="t")
    assert "timeout" not in client.chat.completions.create.call_args.kwargs
    ai_engine.request_json(client, MESSAGES, purpose="t", timeout=30.0)
    assert client.chat.completions.create.call_args.kwargs["timeout"] == 30.0


def test_request_text_statuses():
    assert ai_engine.request_text(fake_client("hello"), MESSAGES, purpose="t")["data"] == "hello"
    assert ai_engine.request_text(None, MESSAGES, purpose="t")["status"] == "unavailable"
    assert ai_engine.request_text(fake_client(error=OSError()), MESSAGES, purpose="t")["status"] == "failed"


def test_only_the_phase4_tool_loop_still_calls_the_client_directly():
    sources = {
        "agent_controller": inspect.getsource(agent_controller),
        "ai_diagnosis": inspect.getsource(ai_diagnosis),
        "os_repairs": inspect.getsource(os_repairs),
    }
    assert sources["agent_controller"].count("chat.completions.create(") == 0
    assert "tools=REPAIR_TOOLS" in inspect.getsource(agent_controller.run_agent)
    assert "ai_engine.request_tool_round" in inspect.getsource(agent_controller.run_agent)
    assert "chat.completions.create(" not in sources["ai_diagnosis"]
    assert "chat.completions.create(" not in sources["os_repairs"]


# --- console / CPU / RAM decisions -----------------------------------------

def test_console_request_failure_still_propagates_to_the_offline_fallback():
    with patch.object(agent_controller, "client", fake_client(error=TimeoutError("slow"))), \
         pytest.raises(TimeoutError):
        agent_controller.decide_healing_actions({"issues": ["High RAM Usage"]}, [])


def test_console_unreadable_reply_is_manual():
    with patch.object(agent_controller, "client", fake_client("garbage")):
        [decision] = agent_controller.decide_healing_actions({"issues": []}, [])
    assert decision["selected_action"] == "manual_review" and decision["decision_source"] == "manual"
    assert decision["reason"].startswith("Automatic repair blocked:")


def test_cpu_decision_fenced_unreadable_reply_is_manual_and_errors_propagate():
    with patch.object(agent_controller, "client", fake_client("```json\nnot json\n```")):
        [decision] = agent_controller.decide_healing_actions({"cpu": 90}, [])
    assert decision["selected_action"] == "manual_review"
    with patch.object(agent_controller, "client", fake_client(error=ConnectionError())), \
         pytest.raises(ConnectionError):
        agent_controller.decide_healing_actions({"cpu": 90}, [])


def test_single_object_reply_still_goes_through_validate_decision():
    reply = '{"issue": "High CPU Usage", "selected_action": "run_powershell", "reason": "x"}'
    with patch.object(agent_controller, "client", fake_client(reply)):
        [decision] = agent_controller.decide_healing_actions({"cpu": 90}, [])
    assert decision["selected_action"] == "manual_review"
    assert "unsupported" in decision["reason"].lower()


# --- network decision ------------------------------------------------------

def test_network_request_failure_switches_to_local_recovery(network_test_safety):
    with patch.object(agent_controller, "client", fake_client(error=TimeoutError())):
        decision = agent_controller.ask_ai_for_network_repair(diagnostics("flush_dns"), [])
    assert decision["selected_action"] == "manual_review" and decision["_cloud_unavailable"] is True


def test_network_unreadable_reply_blocks_without_local_recovery(network_test_safety):
    with patch.object(agent_controller, "client", fake_client("no json here")):
        decision = agent_controller.ask_ai_for_network_repair(diagnostics("flush_dns"), [])
    assert decision["selected_action"] == "manual_review"
    assert "invalid network decision" in decision["reason"]
    assert "_cloud_unavailable" not in decision


def test_network_valid_reply_keeps_timeout_and_allowlist(network_test_safety):
    client = fake_client('{"selected_action": "flush_dns", "reason": "DNS failing"}')
    with patch.object(agent_controller, "client", client):
        decision = agent_controller.ask_ai_for_network_repair(diagnostics("flush_dns"), [])
    assert decision["selected_action"] == "flush_dns"
    assert client.chat.completions.create.call_args.kwargs["timeout"] == 30.0
    with patch.object(agent_controller, "client", fake_client('{"selected_action": "run_powershell"}')):
        blocked = agent_controller.ask_ai_for_network_repair(diagnostics("flush_dns"), [])
    assert blocked["selected_action"] == "manual_review"


# --- explanations ----------------------------------------------------------

def test_single_request_diagnosis_failure_message_is_unchanged():
    with patch.object(agent_controller, "client", fake_client(error=TimeoutError())), \
         patch.object(agent_controller, "get_system_health_report", return_value={}):
        result = agent_controller.run_agent({}, diagnosis_only=True, single_request=True)
    text = json.dumps(result, default=str)
    assert "Cloud AI diagnosis failed (TimeoutError). No repair was attempted." in text


def test_os_explanation_failure_message_is_unchanged():
    with patch.object(agent_controller, "client", fake_client(error=OSError())):
        answer = os_repairs.explain_os_issue({"category": "Device"}, question="why?")
    assert answer.startswith("AI explanation is unavailable right now (OSError)")
    with patch.object(agent_controller, "client", fake_client("  It is a driver fault.  ")):
        assert os_repairs.explain_os_issue({"category": "Device"}) == "It is a driver fault."


def test_unified_explanation_keeps_its_strict_json_check():
    issues = [{"issue_id": "i1", "category": "Device"}]
    fenced = '```json\n{"items": [{"issue_id": "i1", "explanation": "e", "confidence": "low", "priority": "low"}]}\n```'
    result = ai_diagnosis.diagnose_unified_issues(issues, llm_client=fake_client(fenced))
    assert result["status"] == "unavailable"                     # strict json.loads, as before
    plain = fenced.strip("`").removeprefix("json\n")
    assert ai_diagnosis.diagnose_unified_issues(issues, llm_client=fake_client(plain))["status"] == "completed"


def test_system_diagnosis_errors_still_propagate():
    with patch.object(ai_diagnosis, "client", fake_client(error=ConnectionError())), \
         pytest.raises(ConnectionError):
        ai_diagnosis.diagnose_system(90, 50, 40, ["High CPU Usage"], [])
