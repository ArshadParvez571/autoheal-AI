"""End-to-end mocked workflows driven by the unified decision engine.

Real pieces: agent_controller decision functions and Python validators, the
decision engine, the safety gate, approval building/matching, the dashboard
analysis and dispatcher. Mocked: the AI client (scripted replies), read-only
investigations, administrator status and the final healer functions.
No Windows command, real repair or real AI request runs.
"""

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

import config
from agent import agent_controller, decision_engine
from dashboard import os_repairs
from dashboard.analysis import _engine_decision, agent_investigation_envelope, analyze_subsystem
from dashboard.approval_dispatch import dispatch_approved_repair
from healing import auto_repair
from healing.repair_approval import build_approval_request
from healing.repair_registry import REPAIR_CAPABILITIES, actions_for_domains


CPU = config.CPU_THRESHOLD + 10
PROTECTED = sorted(config.PROTECTED_PROCESSES)[0]
CPU_PROCESSES = [{"pid": 4321, "name": "game.exe", "cpu": 80.0},
                 {"pid": 700, "name": PROTECTED, "cpu": 5.0}]


@pytest.fixture(autouse=True)
def safe_environment():
    with patch.object(subprocess, "run", side_effect=AssertionError("no command may run")), \
         patch.object(subprocess, "Popen", side_effect=AssertionError("no command may run")), \
         patch.object(agent_controller, "get_system_health_report", return_value={}):
        yield


def _response(message):
    return SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=None)


def _text(content):
    return _response(SimpleNamespace(content=content, tool_calls=None))


def _tool_call(name):
    call = SimpleNamespace(id="call-1", function=SimpleNamespace(name=name, arguments="{}"))
    return _response(SimpleNamespace(content=None, tool_calls=[call]))


def _decisions(*items):
    return _text(json.dumps({"decisions": list(items)}))


def ai_decision(**fields):
    base = {"issue": "High CPU Usage", "selected_action": "reduce_process_priority",
            "target_pid": 4321, "target_process": "game.exe", "root_cause": "game.exe is busy",
            "reason": "Top CPU consumer.", "risk_level": "low", "requires_approval": True}
    return {**base, **fields}


def cpu_investigation(tool, *args, **kwargs):
    return {"status": "completed", "tool": tool, "result": CPU_PROCESSES}


def scripted_client(*responses):
    client = Mock()
    client.chat.completions.create.side_effect = list(responses)
    return client


# ---------------------------------------------------------------------------
# Console workflow: monitor -> run_agent -> engine -> gate -> approval -> execute
# ---------------------------------------------------------------------------

def _console(decision, approved_actions=None, admin=True):
    client = scripted_client(_tool_call("analyze_high_cpu"), _text("CPU investigated."),
                             _decisions(decision))
    healer = MagicMock(return_value={"status": "completed", "cpu_verification": {"status": "both_improved"}})
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "execute_investigation", side_effect=cpu_investigation), \
         patch("healing.safety_gate._is_admin", new=lambda: admin), \
         patch.object(auto_repair, "reduce_process_priority", healer):
        result = agent_controller.run_agent({"cpu": CPU, "issues": ["High CPU Usage"]},
                                            approved_actions=approved_actions)
    return result, client, healer


def test_console_ai_decision_is_validated_gated_and_waits_for_approval():
    result, client, healer = _console(ai_decision())
    repair = result["repairs"][0]
    assert repair["decision"]["decision_source"] == "ai"
    assert repair["decision"]["engine_status"] == "awaiting_approval"
    assert repair["decision"]["safety_gate"]["passed"] is True
    assert repair["repair_result"]["status"] == "awaiting_approval"
    assert repair["decision"]["approval_request"]["approved"] is False
    healer.assert_not_called()
    prompt = client.chat.completions.create.call_args_list[2].kwargs["messages"][1]["content"]
    assert "REGISTERED REPAIR CAPABILITIES" in prompt
    for action in actions_for_domains("cpu", "ram", "network", "disk"):
        assert action in prompt


def test_console_executes_only_after_exact_user_approval():
    first, _, _ = _console(ai_decision())
    request = first["repairs"][0]["decision"]["approval_request"]
    result, _, healer = _console(ai_decision(), approved_actions=[{**request, "approved": True}])
    healer.assert_called_once()
    assert healer.call_args.args[0] == 4321
    assert result["repairs"][0]["repair_result"]["status"] == "completed"


def test_console_approval_for_a_different_target_does_not_execute():
    wrong = {**build_approval_request("reduce_process_priority", 9999, "game.exe"), "approved": True}
    result, _, healer = _console(ai_decision(), approved_actions=[wrong])
    healer.assert_not_called()
    assert result["repairs"][0]["repair_result"]["status"] == "awaiting_approval"


@pytest.mark.parametrize("bad", [
    {"selected_action": "kill_process"},                         # not a registered repair
    {"selected_action": "Stop-Process -Force"},
    {"target_pid": 700, "target_process": PROTECTED},            # protected process
    {"target_pid": 5555},                                        # PID not in the evidence
])
def test_console_unsupported_or_unsafe_ai_choices_never_execute(bad):
    approval = [{**build_approval_request("reduce_process_priority", 4321, "game.exe"), "approved": True}]
    result, _, healer = _console(ai_decision(**bad), approved_actions=approval)
    healer.assert_not_called()
    decision = result["repairs"][0]["decision"]
    assert decision["selected_action"] == "manual_review"
    assert decision["engine_status"] == "no_repair"


def test_console_ai_cannot_self_approve():
    result, _, healer = _console(ai_decision(approved=True))
    healer.assert_not_called()
    assert result["repairs"][0]["repair_result"]["status"] == "blocked"


def test_console_ai_outage_keeps_the_offline_fallback():
    client = scripted_client(_text("done"), TimeoutError("cloud down"))
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "run_offline_agent_fallback",
                      return_value={"type": "offline_policy"}) as offline:
        result = agent_controller.run_agent({"cpu": CPU, "issues": ["High CPU Usage"]})
    assert result == {"type": "offline_policy"}
    assert "TimeoutError" in offline.call_args.args[1]


def test_console_rule_based_os_candidates_are_gated_as_os_not_blocked_by_scope():
    service = {"selected_action": "start_windows_service", "target_process": "BITS",
               "target_pid": None, "decision_source": "deterministic_rule",
               "issue": "Windows Service Issue"}
    entry = decision_engine.review("console", [service], {}, [], admin=True, remote_session=False)[0]
    assert entry["status"] == "awaiting_approval"
    assert entry["approval_request"]["service_name"] == "BITS"
    # The same action proposed by the AI in the console is not supported there.
    ai = decision_engine.review("console", [{**service, "decision_source": "ai"}], {}, [],
                                admin=True, remote_session=False)[0]
    assert ai["status"] == "no_repair"


def test_console_event_log_groups_are_gated_at_execution():
    event = {"selected_action": "start_windows_service", "target_process": "BITS",
             "decision_source": "deterministic_rule", "event_log_group": {"group_id": "g"}}
    entry = decision_engine.review("console", [event], {}, [])[0]
    assert entry["status"] == "event_dispatch" and entry["approval_request"] is None
    assert entry["safety_gate"]["deferred_to"] == "execution"


# ---------------------------------------------------------------------------
# Dashboard workflow: analyze -> stage -> approve -> fresh review -> dispatch
# ---------------------------------------------------------------------------

def _dashboard_analyze(decision, admin=True):
    client = scripted_client(_decisions(decision))
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "execute_investigation", side_effect=cpu_investigation), \
         patch("healing.safety_gate._is_admin", new=lambda: admin):
        return analyze_subsystem({"cpu": CPU, "issues": ["High CPU Usage"]}, "CPU")


def _dashboard_execute(staged, approval, admin=True):
    """Mirror of app.execute_pending for CPU/RAM/Disk/Network (without Streamlit)."""
    current = {"cpu": CPU, "issues": ["High CPU Usage"]}
    healer = MagicMock(return_value={"status": "completed"})
    with patch.object(agent_controller, "execute_investigation", side_effect=cpu_investigation), \
         patch("healing.safety_gate._is_admin", new=lambda: admin), \
         patch.object(auto_repair, "reduce_process_priority", healer):
        fresh = [agent_controller.execute_investigation("analyze_high_cpu")]
        decision = _engine_decision(decision_engine.review(
            "console", [dict(staged)], current, agent_investigation_envelope(fresh),
            default_source=staged.get("decision_source") or "ai")[0])
        if decision["selected_action"] in {"manual_review", "no_action"}:
            return {"status": "skipped", "decision": decision}, healer
        return dispatch_approved_repair(decision, current, approval, "CPU"), healer


def test_dashboard_ai_decision_flows_to_exact_approval_and_execution():
    analysis = _dashboard_analyze(ai_decision())
    decision = analysis["decisions"][0]
    assert decision["decision_source"] == "ai" and decision["safety_gate"]["passed"] is True
    request = build_approval_request(decision["selected_action"], decision["target_pid"],
                                     decision["target_process"], decision.get("target_device"))
    assert request["approved"] is False
    outcome, healer = _dashboard_execute(decision, {**request, "approved": True})
    healer.assert_called_once()
    assert outcome["status"] == "completed"


def test_dashboard_without_approval_never_executes():
    decision = _dashboard_analyze(ai_decision())["decisions"][0]
    outcome, healer = _dashboard_execute(decision, None)
    healer.assert_not_called()
    assert outcome["status"] == "awaiting_approval"


@pytest.mark.parametrize("bad", [{"selected_action": "kill_process"},
                                 {"target_pid": 700, "target_process": PROTECTED},
                                 {"parameters": {"priority": "idle"}}])
def test_dashboard_unsupported_or_unsafe_choices_cannot_be_staged(bad):
    decision = _dashboard_analyze(ai_decision(**bad))["decisions"][0]
    assert decision["selected_action"] == "manual_review"
    assert build_approval_request(decision["selected_action"]) is None


def test_dashboard_gate_block_becomes_manual_review_with_reason():
    with patch.object(agent_controller, "validate_decision", side_effect=lambda d, *a, **k: d):
        entry = decision_engine.review(
            "console", [{"selected_action": "flush_dns", "decision_source": "ai"}], {}, [],
            admin=False, remote_session=False)[0]
    assert entry["status"] == "blocked"
    decision = _engine_decision(entry)
    assert decision["selected_action"] == "manual_review"
    assert decision["blocked_action"] == "flush_dns" and "administrator" in decision["reason"]


def test_dashboard_tampered_staged_decision_is_rejected_at_execution():
    decision = _dashboard_analyze(ai_decision())["decisions"][0]
    tampered = {**decision, "target_pid": 700, "target_process": PROTECTED}
    approval = {**build_approval_request("reduce_process_priority", 700, PROTECTED), "approved": True}
    outcome, healer = _dashboard_execute(tampered, approval)
    healer.assert_not_called()
    assert outcome["status"] == "skipped"


def test_dashboard_network_ai_outage_uses_reviewed_deterministic_fallback():
    network = {"internet": False, "problems": ["Wi-Fi radio off"]}
    client = Mock(**{"chat.completions.create.side_effect": TimeoutError("down")})
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "execute_investigation",
                      side_effect=lambda tool, *a, **k: {"status": "completed", "tool": tool,
                                                         "result": network}), \
         patch.object(agent_controller, "select_local_network_action",
                      return_value="enable_wifi_radio"), \
         patch.object(agent_controller, "validate_decision", side_effect=lambda d, *a, **k: d), \
         patch("healing.safety_gate._is_admin", new=lambda: False), \
         patch("healing.safety_gate._remote_session", new=lambda: False):
        decision = analyze_subsystem({"issues": ["Network Issue"], "network": network},
                                     "Network")["decisions"][0]
    assert decision["decision_source"] == "deterministic_rule"
    assert decision["fallback_source"] == "offline_policy"
    assert decision["safety_gate"]["passed"] is True      # enable_wifi_radio needs no admin
    assert decision["selected_action"] == "enable_wifi_radio"


def test_dashboard_fallback_is_blocked_when_the_gate_fails():
    network = {"internet": False}
    client = Mock(**{"chat.completions.create.side_effect": TimeoutError("down")})
    with patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "execute_investigation",
                      side_effect=lambda tool, *a, **k: {"status": "completed", "tool": tool,
                                                         "result": network}), \
         patch.object(agent_controller, "select_local_network_action", return_value="flush_dns"), \
         patch.object(agent_controller, "validate_decision", side_effect=lambda d, *a, **k: d), \
         patch("healing.safety_gate._is_admin", new=lambda: False):
        decision = analyze_subsystem({"issues": ["Network Issue"], "network": network},
                                     "Network")["decisions"][0]
    assert decision["selected_action"] == "manual_review"
    assert decision["blocked_action"] == "flush_dns"


# ---------------------------------------------------------------------------
# Dashboard OS workflow: investigate -> engine -> gated approval staging
# ---------------------------------------------------------------------------

def _os_fixture():
    from test_dashboard_os_ai_integration import DashboardOSAIIntegrationTests
    return DashboardOSAIIntegrationTests("test_valid_ai_recommendation_is_revalidated_and_staged_once")._approval_fixture()


def test_os_investigation_goes_through_the_engine():
    finding, proposal, decision, scan, _ = _os_fixture()
    with patch.object(agent_controller, "execute_investigation",
                      return_value={"status": "completed", "result": {}}), \
         patch.object(decision_engine, "decide", wraps=decision_engine.decide) as engine, \
         patch.object(agent_controller, "decide_os_healing_actions", return_value=[dict(decision)]), \
         patch.object(agent_controller, "validate_os_decision", side_effect=lambda d, *_: d), \
         patch("healing.safety_gate._is_admin", new=lambda: True):
        result = os_repairs.investigate_os_finding(scan, finding, proposal)
    assert engine.call_args.args[0] == "os"
    assert result["safety_gate"]["passed"] is True
    assert result["decision_source"] == "ai"


@pytest.mark.parametrize("admin, status", [(True, "ready"), (False, "rejected")])
def test_os_approval_staging_enforces_the_gate(admin, status):
    _finding, proposal, decision, scan, investigation = _os_fixture()
    with patch.object(agent_controller, "validate_os_decision", return_value=dict(decision)), \
         patch("healing.safety_gate._is_admin", new=lambda: admin):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, decision, investigation, decision["issue_id"], proposal["proposal_id"])
    assert prepared["status"] == status
    if not admin:
        assert "administrator" in prepared["reason"] and "approval_request" not in prepared


def test_os_ai_failure_is_manual_and_never_labelled_ai():
    finding, proposal, _decision, scan, _ = _os_fixture()
    with patch.object(agent_controller, "execute_investigation",
                      return_value={"status": "completed", "result": {}}), \
         patch.object(agent_controller, "decide_os_healing_actions", side_effect=RuntimeError("down")):
        result = os_repairs.investigate_os_finding(scan, finding, proposal)
    assert result["decision"]["selected_action"] == "manual_review"
    assert result["decision_source"] == "manual" and result["ai_unavailable"] is True


# ---------------------------------------------------------------------------
# Wiring guards
# ---------------------------------------------------------------------------

def test_workflows_are_wired_to_the_engine():
    import inspect
    from dashboard import analysis
    assert 'decision_engine.decide(\n            "console"' in inspect.getsource(agent_controller.run_agent)
    assert "decision_engine.decide(" in inspect.getsource(analysis.analyze_subsystem)
    assert "decision_engine.review(" in inspect.getsource(analysis.analyze_subsystem)
    assert 'decision_engine.decide("os"' in inspect.getsource(os_repairs.investigate_os_finding)
    assert "safety_gate.evaluate(" in inspect.getsource(os_repairs.prepare_os_ai_approval)
    app = open("dashboard/app.py", encoding="utf-8").read()
    assert "decision_engine.review(" in app


def test_every_registered_capability_is_offered_to_some_ai_prompt():
    import inspect
    console = inspect.getsource(agent_controller.decide_healing_actions)
    os_prompt = inspect.getsource(agent_controller.decide_os_healing_actions)
    assert "describe_for_ai({'cpu', 'ram', 'network', 'disk'})" in console
    assert "describe_for_ai({'os', 'disk', 'ram', 'network'})" in os_prompt
    # The "app" domain (Not Responding apps) is offered only by its own dashboard
    # check from Windows' hung-window evidence, never to an AI prompt; the
    # "workload" domain (undo, startup and service management) likewise.
    assert set(REPAIR_CAPABILITIES) == (actions_for_domains("cpu", "ram", "network", "disk", "os")
                                        | actions_for_domains("app", "workload"))
    assert actions_for_domains("app") == {"close_not_responding_app", "end_not_responding_app"}
