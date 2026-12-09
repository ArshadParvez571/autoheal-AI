"""The safety gate is enforced, not just reported.

Layer 1: execute_auto_repair (every repair path) gates an APPROVED repair
         right before its healer runs.
Layer 2: run_agent and the dashboard dispatcher gate the validated decision
         at the handoff (domain, model parameters, self-approval, targets).
Healers are mocks; subprocess is blocked; no real AI request is made.
"""

import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

import config
from agent import agent_controller
from dashboard.approval_dispatch import dispatch_approved_repair
from healing import auto_repair
from healing.repair_approval import build_approval_request


@pytest.fixture(autouse=True)
def no_commands():
    with patch.object(subprocess, "run", side_effect=AssertionError("no command may run")), \
         patch.object(subprocess, "Popen", side_effect=AssertionError("no command may run")):
        yield


def approved(action, **target):
    return {**build_approval_request(action, **target), "approved": True}


def environment(admin=True, remote=False):
    return (patch("healing.safety_gate._is_admin", new=lambda: admin),
            patch("healing.safety_gate._remote_session", new=lambda: remote))


# ---------------------------------------------------------------------------
# Layer 1: execution choke point
# ---------------------------------------------------------------------------

def _execute(action, *, admin=True, remote=False, **target):
    a, r = environment(admin, remote)
    healer = MagicMock(return_value={"status": "completed"})
    with a, r, patch.object(auto_repair, "execute_network_repair_action", healer), \
         patch.object(auto_repair.os_service_healing, "start_approved_service", healer), \
         patch.object(auto_repair, "reduce_process_priority", healer):
        result = auto_repair.execute_auto_repair(
            action, {"cpu": 99, "ram": 99}, approval=approved(action, **target), **target)
    return result, healer


def test_approved_repair_without_admin_is_blocked_before_the_healer():
    result, healer = _execute("flush_dns", admin=False)
    healer.assert_not_called()
    assert result["status"] == "blocked" and result["execution_attempted"] is False
    assert "administrator" in result["reason"]


def test_approved_repair_with_admin_reaches_the_healer():
    result, healer = _execute("flush_dns", admin=True)
    healer.assert_called_once()
    assert result == {"status": "completed"}


def test_unapproved_repair_still_returns_awaiting_approval():
    a, r = environment(admin=False)
    with a, r:
        result = auto_repair.execute_auto_repair("flush_dns", {}, approval=None)
    assert result["status"] == "awaiting_approval"


def test_protected_process_is_blocked_even_with_approval():
    protected = sorted(config.PROTECTED_PROCESSES)[0]
    result, healer = _execute("reduce_process_priority", target_pid=1234, target_process=protected)
    healer.assert_not_called()
    assert "protected" in result["reason"]


def test_disabled_config_switch_is_blocked_even_with_approval():
    with patch.object(config, "NETWORK_ALLOW_ADAPTER_RESTART", False):
        result, healer = _execute("restart_network_adapter")
    healer.assert_not_called()
    assert "NETWORK_ALLOW_ADAPTER_RESTART" in result["reason"]


def test_remote_session_blocks_disruptive_network_repair():
    with patch.object(config, "NETWORK_ALLOW_RENEW_IP", True):
        result, healer = _execute("renew_ip", remote=True)
    healer.assert_not_called()
    assert "remote session" in result["reason"]


def test_os_service_start_is_gated_too():
    result, healer = _execute("start_windows_service", admin=False, target_process="BITS")
    healer.assert_not_called()
    assert result["status"] == "blocked"


def test_blocked_result_carries_the_gate_report():
    result, _ = _execute("flush_dns", admin=False)
    names = {c["name"] for c in result["safety_gate"]["checks"] if not c["passed"]}
    assert names == {"administrator"}


# ---------------------------------------------------------------------------
# Layer 2: run_agent handoff
# ---------------------------------------------------------------------------

def _run_agent(decisions, *, admin=True):
    client = Mock()
    client.chat.completions.create.return_value = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="done", tool_calls=None))], usage=None)
    executor = MagicMock(return_value={"status": "awaiting_approval"})
    a, r = environment(admin)
    with a, r, patch.object(agent_controller, "client", client), \
         patch.object(agent_controller, "decide_healing_actions", return_value=decisions), \
         patch.object(agent_controller, "validate_decision",  # isolate the gate under test
                      side_effect=lambda d, *a, **k: d), \
         patch.object(agent_controller, "execute_auto_repair", executor), \
         patch.object(agent_controller, "run_network_healing_loop", executor):
        result = agent_controller.run_agent({"cpu": 99, "issues": ["High CPU Usage"]})
    return result, executor


CPU_DECISION = {"issue": "High CPU Usage", "selected_action": "reduce_process_priority",
                "target_pid": 4321, "target_process": "game.exe", "reason": "r"}


def test_run_agent_passes_a_clean_decision_to_the_executor():
    result, executor = _run_agent([dict(CPU_DECISION)])
    executor.assert_called_once()
    assert result["repairs"][0]["repair_result"]["status"] == "awaiting_approval"


@pytest.mark.parametrize("bad", [{"parameters": {"priority": "idle"}}, {"approved": True},
                                 {"target_pid": 4}, {"selected_action": "start_windows_service",
                                                     "target_process": "BITS"}])
def test_run_agent_blocks_unsafe_decisions_before_execution(bad):
    result, executor = _run_agent([{**CPU_DECISION, **bad}])
    executor.assert_not_called()
    assert result["repairs"][0]["repair_result"]["status"] == "blocked"


def test_run_agent_blocks_admin_repairs_up_front_without_admin():
    decision = {"issue": "Network Issue", "selected_action": "flush_dns", "reason": "r"}
    result, executor = _run_agent([decision], admin=False)
    executor.assert_not_called()
    repair = result["repairs"][0]["repair_result"]
    assert repair["status"] == "blocked" and "administrator" in repair["reason"]
    assert "approval_request" not in result["repairs"][0]["decision"]


def test_run_agent_does_not_gate_manual_review():
    result, executor = _run_agent([{"issue": "High CPU Usage", "selected_action": "manual_review",
                                    "reason": "unclear"}])
    assert result["repairs"][0]["repair_result"] is None or \
        result["repairs"][0]["repair_result"].get("status") != "blocked"


# ---------------------------------------------------------------------------
# Layer 2: dashboard dispatcher handoff
# ---------------------------------------------------------------------------

def _dispatch(decision, subsystem="CPU", admin=True):
    action = decision["selected_action"]
    approval = approved(action, target_pid=decision.get("target_pid"),
                        target_process=decision.get("target_process"),
                        target_device=decision.get("target_device"))
    a, r = environment(admin)
    with a, r, patch("healing.auto_repair.execute_auto_repair",
                     return_value={"status": "completed"}) as execute:
        result = dispatch_approved_repair(decision, {"cpu": 99}, approval, subsystem)
    return result, execute


def test_dispatcher_runs_a_clean_approved_decision():
    result, execute = _dispatch(dict(CPU_DECISION))
    execute.assert_called_once()
    assert result == {"status": "completed"}


def test_dispatcher_blocks_model_parameters_even_with_approval():
    result, execute = _dispatch({**CPU_DECISION, "parameters": {"x": 1}})
    execute.assert_not_called()
    assert result["status"] == "blocked"


def test_dispatcher_blocks_os_action_from_a_non_os_subsystem():
    decision = {"selected_action": "start_windows_service", "target_process": "BITS",
                "target_pid": None, "target_device": None}
    result, execute = _dispatch(decision, subsystem="CPU")
    execute.assert_not_called()
    assert "domain" in result["reason"] or "os repair" in result["reason"]


def test_dispatcher_still_requires_the_exact_approval_first():
    with patch("healing.auto_repair.execute_auto_repair") as execute:
        result = dispatch_approved_repair(dict(CPU_DECISION), {}, None, "CPU")
    execute.assert_not_called()
    assert result["status"] == "awaiting_approval"
