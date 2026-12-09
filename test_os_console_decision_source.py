"""Console decisions (decide_healing_actions) say where each proposal came from.

ai                 - proposed by the model, then checked by Python validation
deterministic_rule - built by Python rules from the health report (no AI)
manual             - no usable AI decision; manual review fallback

The LLM client is mocked; no repair runs.
"""

from unittest.mock import Mock, patch

import pytest

from agent import agent_controller
from healing import event_log_healing, os_recovery_cooldown


ELIGIBLE_SERVICE = {"name": "wuauserv", "display_name": "Windows Update", "status": "Stopped",
                    "healthy": False, "start_type": "automatic", "state_expectation": "should_run"}
RECOVERABLE_DEVICE = {"name": "USB Input Device", "device_class": "HIDClass", "status": "Error",
                      "config_manager_error_code": 43,
                      "instance_id": r"HID\VID_1234&PID_5678\7&MOCK&0&0000", "has_error": True}
SERVICE_FAILURE = {"source": "Service Control Manager", "event_id": 7031, "severity": "Error",
                   "log_name": "System", "timestamp": "2026-12-01T10:00:00Z",
                   "message": "The wuauserv service terminated unexpectedly."}
DNS_FAILURE = {"source": "Microsoft-Windows-DNS-Client", "event_id": 1014, "severity": "Error",
               "log_name": "System", "timestamp": "2026-12-01T10:00:00Z",
               "message": "Name resolution for host timed out."}


@pytest.fixture(autouse=True)
def clean_cooldowns():
    os_recovery_cooldown.clear()
    event_log_healing.clear_cooldowns()
    yield
    os_recovery_cooldown.clear()
    event_log_healing.clear_cooldowns()


def decide(ai_reply, *, services=(), devices=(), events=(), passthrough_validation=False):
    report = {}
    if services:
        report["services"] = {"services": list(services)}
    if devices:
        report["device_health"] = {"devices": list(devices),
                                   "summary": {"device_count": len(devices), "error_count": len(devices)}}
    if events:
        report["event_logs"] = {"events": list(events), "summary": {"Error": len(events)}}
    summary = agent_controller.summarize_system_health_report(report)
    response = Mock()
    response.choices = [Mock(message=Mock(content=ai_reply))]
    from contextlib import ExitStack
    with ExitStack() as stack:
        client = stack.enter_context(patch.object(agent_controller, "client"))
        if passthrough_validation:
            stack.enter_context(patch.object(
                agent_controller, "validate_decision",
                side_effect=lambda item, *args, **kwargs: dict(item)))
        client.chat.completions.create.return_value = response
        return agent_controller.decide_healing_actions({"system_health_report": summary}, [])


def by_action(decisions, action):
    return [d for d in decisions if d.get("selected_action") == action]


# ---------------------------------------------------------------------------
# Deterministic rule-based OS proposals
# ---------------------------------------------------------------------------

def test_service_start_from_rules_is_labelled_deterministic():
    decisions = decide('{"decisions": []}', services=[ELIGIBLE_SERVICE])
    [start] = by_action(decisions, "start_windows_service")
    assert start["decision_source"] == "deterministic_rule"


def test_device_rescan_from_rules_is_labelled_deterministic():
    decisions = decide('{"decisions": []}', devices=[RECOVERABLE_DEVICE])
    [rescan] = by_action(decisions, "rescan_windows_device")
    assert rescan["decision_source"] == "deterministic_rule"


def test_event_log_proposal_from_rules_is_labelled_deterministic():
    decisions = decide('{"decisions": []}', events=[DNS_FAILURE])
    [flush] = by_action(decisions, "flush_dns")
    assert flush.get("event_log_group")
    assert flush["decision_source"] == "deterministic_rule"


def test_event_evidence_merged_into_rule_proposal_stays_deterministic():
    decisions = decide('{"decisions": []}', services=[ELIGIBLE_SERVICE], events=[SERVICE_FAILURE])
    [start] = by_action(decisions, "start_windows_service")
    assert start.get("event_log_group")              # merged, not duplicated
    assert start["decision_source"] == "deterministic_rule"


def test_deterministic_proposals_are_never_labelled_ai_even_when_ai_answers():
    reply = '{"decisions": [{"issue": "Windows Service Issue", "selected_action": "no_action"}]}'
    decisions = decide(reply, services=[ELIGIBLE_SERVICE], devices=[RECOVERABLE_DEVICE],
                       events=[DNS_FAILURE])
    os_actions = {"start_windows_service", "rescan_windows_device", "flush_dns"}
    os_proposals = [d for d in decisions if d.get("selected_action") in os_actions]
    assert len(os_proposals) == 3
    assert {d["decision_source"] for d in os_proposals} == {"deterministic_rule"}


def test_labels_do_not_change_rule_proposal_content():
    [start] = by_action(decide('{"decisions": []}', services=[ELIGIBLE_SERVICE]),
                        "start_windows_service")
    content = {key: value for key, value in start.items() if key != "decision_source"}
    assert content == {
        "issue": "Windows Service Issue",
        "root_cause": "Monitored service wuauserv is stopped.",
        "selected_action": "start_windows_service",
        "target_pid": None, "target_process": "wuauserv",
        "reason": "The service is stopped, allowlisted, and has an enabled startup type. "
                  "Starting it requires explicit approval.",
        "risk_level": "medium", "requires_approval": True,
    }


# ---------------------------------------------------------------------------
# AI decisions
# ---------------------------------------------------------------------------

def test_ai_decision_is_labelled_ai():
    reply = '{"decisions": [{"issue": "Network Issue", "selected_action": "manual_review", "reason": "unclear"}]}'
    [decision] = decide(reply)
    assert decision["selected_action"] == "manual_review"
    assert decision["decision_source"] == "ai"


def test_event_evidence_merged_into_ai_proposal_keeps_ai_label():
    reply = ('{"decisions": [{"issue": "Network Issue", "selected_action": "flush_dns", '
             '"target_pid": null, "target_process": null, "reason": "DNS failing"}]}')
    decisions = decide(reply, events=[DNS_FAILURE], passthrough_validation=True)
    [flush] = by_action(decisions, "flush_dns")
    assert flush.get("event_log_group")              # rule evidence attached once
    assert flush["decision_source"] == "ai"          # but the proposal came from the AI


def test_ai_and_rule_proposals_in_one_list_are_labelled_separately():
    reply = '{"decisions": [{"issue": "Network Issue", "selected_action": "manual_review", "reason": "x"}]}'
    decisions = decide(reply, services=[ELIGIBLE_SERVICE])
    sources = {d["selected_action"]: d["decision_source"] for d in decisions}
    assert sources == {"start_windows_service": "deterministic_rule", "manual_review": "ai"}


# ---------------------------------------------------------------------------
# Manual fallback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("reply", ["not json at all", '{"decisions": []}'])
def test_unusable_ai_reply_falls_back_to_manual(reply):
    [decision] = decide(reply)
    assert decision["selected_action"] == "manual_review"
    assert decision["decision_source"] == "manual"


def test_every_console_decision_has_a_known_source():
    reply = '{"decisions": [{"issue": "Network Issue", "selected_action": "manual_review", "reason": "x"}]}'
    decisions = decide(reply, services=[ELIGIBLE_SERVICE], devices=[RECOVERABLE_DEVICE],
                       events=[DNS_FAILURE])
    assert all(d.get("decision_source") in {"ai", "deterministic_rule", "manual"} for d in decisions)
