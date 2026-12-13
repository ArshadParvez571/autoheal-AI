"""Console cycle: the agent's own assessment is the diagnosis (no duplicate AI call)."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from monitoring import system_monitoring as sm


HEALTHY_NET = {"problems": [], "internet_reachable": True, "dns_working": True,
               "latency_ms": 20, "packet_loss_pct": 0}


def _run_cycle(agent_result=None, *, test_mode=False, issues=("High RAM Usage",), agent_error=None):
    """Run monitor_system with every real reading, AI call and repair mocked."""
    run_agent = MagicMock(return_value=agent_result, side_effect=agent_error)
    save = MagicMock()
    with patch.object(sm.psutil, "cpu_percent", return_value=20.0), \
         patch.object(sm.psutil, "virtual_memory", return_value=SimpleNamespace(percent=92.0)), \
         patch.object(sm.psutil, "disk_usage", return_value=SimpleNamespace(percent=40.0)), \
         patch.object(sm, "check_network", return_value=HEALTHY_NET), \
         patch.object(sm, "detect_issues", return_value=list(issues)), \
         patch.object(sm, "analyze_processes", return_value=[{"name": "slack.exe", "ram": 9.0}]), \
         patch.object(sm, "run_agent", run_agent), \
         patch.object(sm, "save_system_log", save), \
         patch.object(sm, "TEST_MODE", test_mode), \
         patch("diagnosis.ai_diagnosis.diagnose_system",
               side_effect=AssertionError("duplicate diagnosis call")) as diagnose:
        sm.monitor_system()
    diagnosis = save.call_args.args[4]
    return diagnosis, run_agent, diagnose


def _agent(**extra):
    return {"investigations": [], "healing_decision": {"selected_action": "manual_review"},
            "repair_result": None, **extra}


def test_console_logs_agent_assessment_without_separate_diagnosis():
    diagnosis, run_agent, diagnose = _run_cycle(
        _agent(ai_assessment="Confirmed findings: Slack uses 9% of RAM."))
    assert diagnosis == "Confirmed findings: Slack uses 9% of RAM."
    run_agent.assert_called_once()
    diagnose.assert_not_called()


def test_console_module_no_longer_imports_diagnose_system():
    assert not hasattr(sm, "diagnose_system")


def test_offline_fallback_message_is_logged_honestly():
    diagnosis, _, _ = _run_cycle(_agent(ai_assessment="Cloud AI unavailable. No API key."))
    assert diagnosis == "Cloud AI unavailable. No API key."


def test_agent_exception_is_logged_as_unavailable():
    diagnosis, _, diagnose = _run_cycle(agent_error=RuntimeError("boom"))
    assert diagnosis.startswith("AI diagnosis unavailable: RuntimeError")
    diagnose.assert_not_called()


def test_test_mode_keeps_simulated_diagnosis_and_skips_ai():
    diagnosis, run_agent, diagnose = _run_cycle(test_mode=True)
    assert diagnosis.startswith("TEST DIAGNOSIS")
    run_agent.assert_not_called()
    diagnose.assert_not_called()


def test_no_issues_means_no_ai_and_default_text():
    diagnosis, run_agent, diagnose = _run_cycle(issues=())
    assert diagnosis == "No issues detected."
    run_agent.assert_not_called()
    diagnose.assert_not_called()


# ---------- console_diagnosis helper ----------

@pytest.mark.parametrize("agent_result, expected", [
    ({"ai_assessment": "  Findings.  "}, "Findings."),
    ({"ai_assessment": "", "error": "TimeoutError: slow"}, "AI diagnosis unavailable: TimeoutError: slow"),
    ({"ai_assessment": None, "error": "x" * 500}, "AI diagnosis unavailable: " + "x" * 200),
    ({"ai_assessment": ["not text"]}, "The agent returned no assessment. Review the healing decisions below."),
    ({}, "The agent returned no assessment. Review the healing decisions below."),
    (None, "AI diagnosis unavailable: the agent returned no result."),
    ("text", "AI diagnosis unavailable: the agent returned no result."),
])
def test_console_diagnosis(agent_result, expected):
    assert sm.console_diagnosis(agent_result) == expected
