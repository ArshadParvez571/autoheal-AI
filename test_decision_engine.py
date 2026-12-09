"""Phase 5: run_agent on the shared engine, unified decision engine, safety gate.

All AI replies are fakes, validators are real unless stated, and subprocess
is blocked. Nothing here executes a repair.
"""

import subprocess
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

import config
from agent import agent_controller, ai_engine, decision_engine
from healing import auto_repair, safety_gate
from healing.repair_registry import REPAIR_CAPABILITIES


@pytest.fixture(autouse=True)
def no_commands():
    with patch.object(subprocess, "run", side_effect=AssertionError("no command may run")), \
         patch.object(subprocess, "Popen", side_effect=AssertionError("no command may run")), \
         patch.object(agent_controller, "execute_auto_repair",
                      side_effect=AssertionError("no repair may execute")), \
         patch.object(auto_repair, "execute_auto_repair",
                      side_effect=AssertionError("no repair may execute")):
        yield


def _message(content=None, tool_calls=None):
    return SimpleNamespace(content=content, tool_calls=tool_calls)


def _client(*messages):
    client = Mock()
    client.chat.completions.create.side_effect = [
        SimpleNamespace(choices=[SimpleNamespace(message=m)], usage=None) for m in messages]
    return client


# ---------------------------------------------------------------------------
# 5a: native tool round goes through ai_engine
# ---------------------------------------------------------------------------

def test_tool_round_passes_tools_and_returns_message():
    client = _client(_message("done"))
    reply = ai_engine.request_tool_round(client, [{"role": "user", "content": "x"}],
                                         purpose="t", tools=[{"type": "function"}])
    assert reply["status"] == "completed" and reply["data"].content == "done"
    kwargs = client.chat.completions.create.call_args.kwargs
    assert kwargs["tools"] == [{"type": "function"}] and kwargs["tool_choice"] == "auto"
    assert kwargs["max_tokens"] <= ai_engine.MAX_OUTPUT_TOKENS


@pytest.mark.parametrize("client, status", [(None, "unavailable"),
                                             (Mock(**{"chat.completions.create.side_effect": OSError()}), "failed")])
def test_tool_round_failures_do_not_raise_without_reraise(client, status):
    assert ai_engine.request_tool_round(client, [], purpose="t", tools=[])["status"] == status


def test_tool_round_budget_blocks_huge_prompts():
    client = Mock()
    reply = ai_engine.request_tool_round(
        client, [{"role": "user", "content": "x" * (ai_engine.MAX_PROMPT_CHARS + 1)}],
        purpose="t", tools=[])
    assert reply["status"] == "over_budget"
    client.chat.completions.create.assert_not_called()


def test_run_agent_tool_loop_dispatches_only_through_execute_investigation():
    call = SimpleNamespace(id="1", function=SimpleNamespace(name="analyze_high_cpu", arguments="{}"))
    client = _client(_message(None, [call]), _message("assessment"))
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "execute_investigation",
                      return_value={"status": "completed", "tool": "analyze_high_cpu", "result": {}}) as inv:
        result = agent_controller.run_agent({"issues": ["High CPU Usage"]}, diagnosis_only=True)
    inv.assert_called_once_with("analyze_high_cpu")
    assert client.chat.completions.create.call_args_list[0].kwargs["tools"] == agent_controller.REPAIR_TOOLS
    assert result["investigations"][0]["tool"] == "analyze_high_cpu"


def test_run_agent_falls_back_offline_when_tool_round_fails():
    client = Mock(**{"chat.completions.create.side_effect": TimeoutError()})
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "run_offline_agent_fallback",
                      return_value={"type": "offline"}) as offline:
        assert agent_controller.run_agent({"issues": []}) == {"type": "offline"}
    assert "TimeoutError" in offline.call_args.args[1]


def test_unreadable_tool_reply_now_falls_back_instead_of_crashing():
    client = Mock()
    client.chat.completions.create.return_value = SimpleNamespace(choices=[], usage=None)
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "run_offline_agent_fallback",
                      return_value={"type": "offline"}):
        assert agent_controller.run_agent({"issues": []}) == {"type": "offline"}


# ---------------------------------------------------------------------------
# Safety gate
# ---------------------------------------------------------------------------

def _gate(decision, domain="console", **kw):
    kw.setdefault("admin", True)
    kw.setdefault("remote_session", False)
    return safety_gate.evaluate(decision, domain=domain, validated=kw.pop("validated", True), **kw)


def _blocked(report):
    return {c["name"] for c in report["checks"] if not c["passed"]}


def test_gate_passes_a_complete_registered_decision():
    report = _gate({"selected_action": "reduce_process_priority", "target_pid": 4321,
                    "target_process": "game.exe"})
    assert report["passed"] is True and report["blocked_reasons"] == []


@pytest.mark.parametrize("action", ["manual_review", "no_action"])
def test_gate_never_passes_no_repair(action):
    report = _gate({"selected_action": action})
    assert report["passed"] is False and report["repair"] is False


@pytest.mark.parametrize("action", ["run_powershell", "network_heal", "Remove-Item", "", None])
def test_gate_blocks_unregistered_actions(action):
    assert "registered_capability" in _blocked(_gate({"selected_action": action}))


def test_gate_blocks_unvalidated_decisions():
    report = _gate({"selected_action": "temp_cleanup"}, domain="disk", validated=False)
    assert "python_validation" in _blocked(report)


def test_gate_blocks_out_of_domain_actions():
    report = _gate({"selected_action": "start_windows_service", "target_process": "BITS"},
                   domain="console")
    assert "domain_scope" in _blocked(report)


@pytest.mark.parametrize("decision", [
    {"selected_action": "reduce_process_priority", "target_pid": None, "target_process": "a.exe"},
    {"selected_action": "reduce_process_priority", "target_pid": 4, "target_process": "System"},
    {"selected_action": "reduce_process_priority", "target_pid": True, "target_process": "a.exe"},
    {"selected_action": "close_approved_app", "target_pid": 100, "target_process": ""},
    {"selected_action": "rescan_windows_device", "target_device": None},
    {"selected_action": "reconnect_wifi", "target_device": "  "},
])
def test_gate_requires_exact_targets(decision):
    domain = "os" if decision["selected_action"] == "rescan_windows_device" else "console"
    assert "exact_target" in _blocked(_gate(decision, domain=domain))


def test_gate_blocks_protected_processes():
    protected = sorted(config.PROTECTED_PROCESSES)[0]
    report = _gate({"selected_action": "reduce_process_priority", "target_pid": 999,
                    "target_process": protected.upper()})
    assert "not_protected" in _blocked(report)


@pytest.mark.parametrize("claim", [{"approved": True}, {"user_approved": True},
                                   {"approval": {"approved": True}},
                                   {"approval_request": {"approved": True}}])
def test_ai_cannot_approve_its_own_repair(claim):
    report = _gate({"selected_action": "flush_dns", **claim})
    assert "no_self_approval" in _blocked(report)


def test_python_built_unapproved_request_is_not_a_self_approval_claim():
    report = _gate({"selected_action": "flush_dns", "approval_request": {"approved": False}})
    assert "no_self_approval" not in _blocked(report)


def test_gate_rejects_model_parameters():
    report = _gate({"selected_action": "flush_dns", "parameters": {"server": "1.2.3.4"}})
    assert "no_model_parameters" in _blocked(report)


def test_gate_requires_administrator_when_the_repair_does():
    assert "administrator" in _blocked(_gate({"selected_action": "flush_dns"}, admin=False))
    report = _gate({"selected_action": "enable_wifi_radio"}, admin=False)
    assert "administrator" not in _blocked(report)


def test_gate_blocks_disruptive_network_repairs_in_remote_sessions():
    with patch.object(config, "NETWORK_ALLOW_RENEW_IP", True):
        assert "no_remote_session" in _blocked(_gate({"selected_action": "renew_ip"},
                                                     remote_session=True))
    assert "no_remote_session" not in _blocked(_gate({"selected_action": "flush_dns"},
                                                     remote_session=True))


def test_gate_respects_config_switches():
    with patch.object(config, "NETWORK_ALLOW_ADAPTER_RESTART", False):
        report = _gate({"selected_action": "restart_network_adapter"})
    assert "config_switches" in _blocked(report)


def test_gate_measures_admin_and_remote_when_not_supplied():
    with patch("healing.network_repair.is_admin", return_value=False) as admin, \
         patch("healing.network_repair.remote_session_detected", return_value=False):
        report = safety_gate.evaluate({"selected_action": "flush_dns"}, domain="network", validated=True)
    admin.assert_called_once()
    assert "administrator" in _blocked(report)


@pytest.mark.parametrize("action", sorted(REPAIR_CAPABILITIES))
def test_every_registered_capability_has_a_reachable_domain(action):
    domain = REPAIR_CAPABILITIES[action].domain
    assert any(domain in scope for scope in safety_gate.DOMAIN_SCOPE.values())


# ---------------------------------------------------------------------------
# Decision engine
# ---------------------------------------------------------------------------

def _decide(domain, proposals, validate=None, **kw):
    decider = "decide_os_healing_actions" if domain == "os" else "decide_healing_actions"
    validator = "validate_os_decision" if domain == "os" else "validate_decision"
    patches = [patch.object(agent_controller, decider,
                            **({"side_effect": proposals} if isinstance(proposals, Exception)
                               else {"return_value": proposals}))]
    if validate is not None:
        patches.append(patch.object(agent_controller, validator, side_effect=validate))
    kw.setdefault("admin", True)
    kw.setdefault("remote_session", False)
    with ExitStack() as stack:
        for item in patches:
            stack.enter_context(item)
        return decision_engine.decide(domain, kw.pop("system_data", {"issues": []}), [], **kw)


def test_validated_ai_decision_gets_an_unapproved_exact_request():
    proposal = {"issue": "High CPU Usage", "selected_action": "reduce_process_priority",
                "target_pid": 4321, "target_process": "game.exe", "decision_source": "ai"}
    result = _decide("console", [proposal], validate=lambda d, *a: d)
    entry = result["decisions"][0]
    assert entry["decision_source"] == "ai" and entry["status"] == "awaiting_approval"
    assert entry["approval_request"]["approved"] is False
    assert entry["approval_request"]["target_pid"] == 4321
    assert entry["capability"]["risk_level"] == "low" and "executor" not in entry["capability"]
    assert entry["executed"] is False and result["executed"] is False


def test_real_validator_blocks_an_invented_action():
    result = _decide("console", [{"issue": "High CPU Usage", "selected_action": "run_powershell",
                                  "reason": "x", "decision_source": "ai"}])
    entry = result["decisions"][0]
    assert entry["decision"]["selected_action"] == "manual_review"
    assert entry["validation"]["changed"] is True
    assert entry["approval_request"] is None and entry["status"] == "no_repair"


def test_gate_block_means_no_approval_request():
    proposal = {"selected_action": "flush_dns", "decision_source": "ai"}
    result = _decide("console", [proposal], validate=lambda d, *a: d, admin=False)
    entry = result["decisions"][0]
    assert entry["status"] == "blocked" and entry["approval_request"] is None
    assert any("administrator" in reason for reason in entry["safety_gate"]["blocked_reasons"])


def test_validator_exception_becomes_manual_review():
    result = _decide("console", [{"selected_action": "flush_dns"}],
                     validate=MagicMock(side_effect=KeyError("x")))
    assert result["decisions"][0]["decision"]["selected_action"] == "manual_review"


def test_ai_failure_uses_labelled_deterministic_network_fallback():
    system = {"issues": ["Network Issue", "High RAM Usage"], "network": {"internet": False}}
    with patch.object(agent_controller, "select_local_network_action",
                      return_value="enable_wifi_radio") as selector:
        result = _decide("console", RuntimeError("cloud down"), validate=lambda d, *a: d,
                         system_data=system)
    selector.assert_called_once()
    network, ram = result["decisions"]
    assert network["decision_source"] == "deterministic_rule"
    assert network["proposal"]["source"] == "offline_policy"
    assert ram["decision_source"] == "manual" and ram["status"] == "no_repair"
    assert result["ai_unavailable"] is True


def test_os_domain_uses_os_validator_and_failure_is_manual():
    finding = {"category": "Windows service", "target": "BITS"}
    result = _decide("os", RuntimeError("down"), system_data={"os_findings": [finding]})
    entry = result["decisions"][0]
    assert entry["decision_source"] == "manual" and entry["status"] == "no_repair"


def test_unknown_domain_is_rejected():
    with pytest.raises(ValueError):
        decision_engine.decide("kernel", {}, [])


def test_engine_never_marks_anything_approved():
    import inspect
    source = inspect.getsource(decision_engine)
    assert '"approved": True' not in source and "approved=True" not in source
    assert "execute_auto_repair(" not in source and "import auto_repair" not in source
