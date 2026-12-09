"""One service-start eligibility policy for every OS proposal path.

Policy (healing/os_service_healing.service_start_is_justified): propose
start_windows_service only for an allowlisted service that is stopped, reported
unhealthy, expected to run, and has an Automatic/Delayed/Boot/System start type.
Idle Manual services are never offered a start.

Everything is mocked; no service is started and nothing real runs.
"""

from unittest.mock import Mock, patch

import pytest

from agent import agent_controller
from dashboard.os_repairs import collect_os_repair_scan
from healing import event_log_healing, os_recovery_cooldown, os_service_healing
from healing.os_service_healing import service_start_is_justified


START_TYPES = ["manual", "automatic", "delayed automatic", "boot", "system"]
EXPECTED = {"manual": False, "automatic": True, "delayed automatic": True,
            "boot": True, "system": True}


def stopped_service(start_type, name="BITS", **overrides):
    """Shape of monitoring/os_services.py output for a stopped service."""
    should_run = start_type != "manual"
    service = {
        "name": name, "display_name": name, "status": "Stopped",
        "start_type": start_type, "recognized": True,
        "healthy": not should_run,
        "state_expectation": "should_run" if should_run else "may_be_stopped_when_idle",
    }
    service.update(overrides)
    return service


@pytest.fixture(autouse=True)
def clean_cooldowns():
    os_recovery_cooldown.clear()
    event_log_healing.clear_cooldowns()
    yield
    os_recovery_cooldown.clear()
    event_log_healing.clear_cooldowns()


# ---------------------------------------------------------------------------
# Shared policy
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("start_type", START_TYPES)
def test_policy_by_start_type(start_type):
    assert service_start_is_justified(stopped_service(start_type)) is EXPECTED[start_type]


@pytest.mark.parametrize("start_type", ["delayed_automatic", "Automatic", "BOOT"])
def test_policy_normalises_start_type_spelling(start_type):
    assert service_start_is_justified(stopped_service(start_type)) is True


@pytest.mark.parametrize("override", [
    {"name": "EventLog"},                          # not allowlisted
    {"status": "Running"},
    {"healthy": None},                             # unknown health
    {"state_expectation": None},                   # missing evidence
    {"state_expectation": "unknown"},
    {"start_type": "disabled"},
    {"start_type": None},
])
def test_policy_fails_closed(override):
    service = stopped_service("automatic")
    service.update(override)
    assert service_start_is_justified(service) is False


def test_manual_service_reported_unhealthy_still_gets_no_start():
    service = stopped_service("manual", healthy=False, state_expectation="should_run")
    assert service_start_is_justified(service) is False


@pytest.mark.parametrize("value", [None, "BITS", []])
def test_policy_rejects_non_service_input(value):
    assert service_start_is_justified(value) is False


# ---------------------------------------------------------------------------
# Rule-based dashboard path (dashboard/os_repairs.py)
# ---------------------------------------------------------------------------

def _scan(service):
    return collect_os_repair_scan({
        "services": {"services": [service]},
        "device_health": {"devices": []},
        "event_logs": {"events": []},
        "restart": {"restart_required": False, "history": {"status": "no_restart_history"}},
        "errors": [],
    })


@pytest.mark.parametrize("start_type", START_TYPES)
def test_dashboard_proposes_start_only_for_services_expected_to_run(start_type):
    scan = _scan(stopped_service(start_type))
    starts = [p for p in scan["proposals"] if p["selected_action"] == "start_windows_service"]
    assert bool(starts) is EXPECTED[start_type]
    if starts:
        assert starts[0]["target_process"] == "BITS"
        assert starts[0]["approval_request"]["approved"] is False   # still needs approval


def test_dashboard_still_shows_idle_manual_service_without_a_start():
    scan = _scan(stopped_service("manual"))
    issue = next(i for i in scan["issues"] if i["category"] == "Windows service")
    assert "no start is proposed" in issue["rule_based_explanation"]
    assert scan["proposals"] == []


def test_dashboard_never_proposes_non_allowlisted_service():
    scan = _scan(stopped_service("automatic", name="EventLog"))
    assert scan["proposals"] == []


def test_dashboard_event_log_start_uses_the_same_policy():
    failure = {"source": "Service Control Manager", "event_id": 7031,
               "timestamp": "2026-12-01T10:00:00Z", "severity": "Error",
               "message": "The Background Intelligent Transfer Service service terminated unexpectedly."}
    for start_type in START_TYPES:
        event_log_healing.clear_cooldowns()
        scan = collect_os_repair_scan({
            "services": {"services": [stopped_service(start_type)]},
            "device_health": {"devices": []},
            "event_logs": {"events": [failure]},
            "restart": {"restart_required": False, "history": {"status": "no_restart_history"}},
            "errors": [],
        })
        starts = [p for p in scan["proposals"] if p["selected_action"] == "start_windows_service"]
        assert bool(starts) is EXPECTED[start_type], start_type


# ---------------------------------------------------------------------------
# AI validation path (validate_os_decision)
# ---------------------------------------------------------------------------

def _validate(service, admin=True):
    finding = {"category": "Windows service", "target": service["name"],
               "status": service["status"], "issue": f"{service['name']} is stopped."}
    decision = {
        "issue_id": agent_controller._os_finding_id(finding),
        "diagnosis": "The service should be running.",
        "supporting_evidence": [{"tool": "investigate_windows_services",
                                 "path": "/services/0/service/name"}],
        "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service",
        "target": {"service_name": service["name"]}, "parameters": {},
        "reason": "Evidence supports a start.", "confidence": "high",
        "manual_review": {"required": False, "recommendation": ""},
        "candidate_id": "candidate-start",  # the Python-built candidate the AI chose
    }
    investigations = [{"tool": "investigate_windows_services", "result": {
        "tool": "investigate_windows_services", "status": "completed",
        "result": {"services": [{"service": service}]}}}]
    system_data = {"os_findings": [finding], "os_proposals": [
        {"selected_action": "start_windows_service", "target_process": service["name"],
         "proposal_id": "candidate-start"}]}
    with patch.object(os_service_healing, "_is_administrator", return_value=admin):
        return agent_controller.validate_os_decision(decision, system_data, investigations)


@pytest.mark.parametrize("start_type", START_TYPES)
def test_ai_validator_matches_the_rule_based_policy(start_type):
    result = _validate(stopped_service(start_type))
    expected = "start_windows_service" if EXPECTED[start_type] else "manual_review"
    assert result["selected_action"] == expected


def test_ai_validator_still_requires_admin():
    result = _validate(stopped_service("automatic"), admin=False)
    assert result["selected_action"] == "manual_review"
    assert "Administrator" in result["reason"]


def test_ai_validator_still_respects_cooldown():
    os_recovery_cooldown.record("start_windows_service", "BITS")
    assert _validate(stopped_service("automatic"))["selected_action"] == "manual_review"


# ---------------------------------------------------------------------------
# Console rule-based path (decide_healing_actions)
# ---------------------------------------------------------------------------

def _console_decisions(service, events=()):
    report = agent_controller.summarize_system_health_report({
        "services": {"services": [service]},
        "event_logs": {"events": list(events), "summary": {"Error": len(events)}},
    })
    response = Mock()
    response.choices = [Mock(message=Mock(
        content='{"decisions": [{"issue": "Windows Service Issue", "selected_action": "no_action"}]}'))]
    with patch.object(agent_controller, "client") as client:
        client.chat.completions.create.return_value = response
        return agent_controller.decide_healing_actions({"system_health_report": report}, [])


@pytest.mark.parametrize("start_type", START_TYPES)
def test_console_path_uses_the_same_policy(start_type):
    decisions = _console_decisions(stopped_service(start_type, name="wuauserv"))
    starts = [d for d in decisions if d.get("selected_action") == "start_windows_service"]
    assert bool(starts) is EXPECTED[start_type]
    for item in starts:
        assert item["requires_approval"] is True


@pytest.mark.parametrize("start_type", START_TYPES)
def test_console_event_log_start_uses_the_same_policy(start_type):
    failure = {"source": "Service Control Manager", "event_id": 7031,
               "timestamp": "2026-12-01T10:00:00Z", "severity": "Error", "log_name": "System",
               "message": "The wuauserv service terminated unexpectedly."}
    decisions = _console_decisions(stopped_service(start_type, name="wuauserv"), [failure])
    event_starts = [d for d in decisions if d.get("event_log_group")
                    and d.get("selected_action") == "start_windows_service"]
    assert bool(event_starts) is EXPECTED[start_type]


def test_console_event_log_without_current_service_evidence_proposes_nothing():
    failure = {"source": "Service Control Manager", "event_id": 7031,
               "timestamp": "2026-12-01T10:00:00Z", "severity": "Error", "log_name": "System",
               "message": "The wuauserv service terminated unexpectedly."}
    report = agent_controller.summarize_system_health_report({
        "event_logs": {"events": [failure], "summary": {"Error": 1}},
    })
    response = Mock()
    response.choices = [Mock(message=Mock(content='{"decisions": []}'))]
    with patch.object(agent_controller, "client") as client:
        client.chat.completions.create.return_value = response
        decisions = agent_controller.decide_healing_actions({"system_health_report": report}, [])
    assert not any(d.get("selected_action") == "start_windows_service" for d in decisions)


# ---------------------------------------------------------------------------
# Execution boundary is unchanged
# ---------------------------------------------------------------------------

def test_executor_still_requires_exact_approval_and_allowlist():
    runner = Mock()
    assert os_service_healing.start_approved_service(
        "BITS", approval=None, command_runner=runner)["status"] == "awaiting_approval"
    assert os_service_healing.start_approved_service(
        "EventLog", approval=None, command_runner=runner)["status"] == "blocked"
    runner.assert_not_called()
