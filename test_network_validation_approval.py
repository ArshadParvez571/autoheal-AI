"""Python validation and exact-action approval tests for network repairs.

Complements test_network_action_matrix.py (per-action accept/reject) and
test_network_evidence_policy.py (evidence policy). Here: validator blocks that
were not yet covered, repeat-blocking through validate_network_repair_decision,
and approval edge cases at the network executor.

All diagnostics are synthetic; network_test_safety blocks real commands/probes.
"""

from unittest.mock import patch

import pytest

from agent import agent_controller as controller
from healing import network_repair
from healing.repair_approval import (
    approval_status,
    build_approval_request,
    find_approved_action,
)
from network_test_support import (
    NETWORK_ACTIONS,
    diagnostics,
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    pinned_config,
    with_field,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")


def investigation(data, status="completed"):
    return [{"tool": "analyze_network", "result": {"status": status, "result": data}}]


def validate(action, data, investigations=None, **decision_fields):
    decision = {"selected_action": action, **decision_fields}
    return controller.validate_decision(
        decision, {"issues": ["Network Issue"]},
        investigation(data) if investigations is None else investigations,
    )


def approved(action, **changes):
    request = build_approval_request(action)
    request["approved"] = True
    request.update(changes)
    return request


# ---------------------------------------------------------------------------
# Python validator
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_validator_accepts_complete_evidence_baseline(action):
    assert validate(action, diagnostics(action))["selected_action"] == action


@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_validator_blocks_every_action_when_network_healing_is_disabled(action):
    with pinned_config(AUTO_HEAL_NETWORK_ENABLED=False):
        assert validate(action, diagnostics(action))["selected_action"] == "manual_review"


@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_validator_blocks_when_investigation_found_no_problem(action):
    data = with_field(diagnostics(action), "problems", [])
    assert validate(action, data)["selected_action"] == "manual_review"


@pytest.mark.parametrize("investigations", [
    [],                                                      # never investigated
    investigation(diagnostics("flush_dns"), status="error"),  # investigation failed
    [{"tool": "analyze_high_cpu", "result": {"status": "completed", "result": {}}}],
])
def test_validator_blocks_without_a_completed_network_investigation(investigations):
    result = validate("flush_dns", diagnostics("flush_dns"), investigations=investigations)
    assert result["selected_action"] == "manual_review"


@pytest.mark.parametrize("action,switch", [
    ("enable_wifi_radio", {"NETWORK_ALLOW_WIFI_RADIO_ON": False}),
    ("enable_network_adapter", {"NETWORK_ENABLE_DISABLED_ADAPTER": False}),
    ("switch_dns_server", {"NETWORK_ALLOW_DNS_SWITCH": False}),
    ("renew_ip", {"NETWORK_ALLOW_RENEW_IP": False}),
    ("restart_network_adapter", {"NETWORK_ALLOW_ADAPTER_RESTART": False}),
])
def test_validator_blocks_actions_disabled_in_config(action, switch):
    with pinned_config(**switch):
        result = validate(action, diagnostics(action))
    assert result["selected_action"] == "manual_review"
    assert "disabled or not configured" in result["reason"]


@pytest.mark.parametrize("action", ["netsh_winsock_reset", "format_disk", "", None])
def test_validator_rejects_actions_outside_the_allowlist(action):
    assert validate(action, diagnostics("flush_dns"))["selected_action"] == "manual_review"


def test_validator_strips_any_process_target_from_a_network_decision():
    # An AI proposal cannot smuggle a process target into a network repair.
    result = validate("flush_dns", diagnostics("flush_dns"),
                      target_pid=4, target_process="lsass.exe")
    assert result["selected_action"] == "flush_dns"
    assert result["issue"] == "Network Issue"
    assert result["target_pid"] is None
    assert result["target_process"] is None


@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_session_validator_blocks_any_repeated_action(action):
    result = controller.validate_network_repair_decision(
        {"selected_action": action}, diagnostics(action), [action],
    )
    assert result["selected_action"] == "manual_review"
    assert "already attempted" in result["reason"]


@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_session_validator_allows_a_first_attempt(action):
    result = controller.validate_network_repair_decision(
        {"selected_action": action}, diagnostics(action), [],
    )
    assert result["selected_action"] == action
    assert result["issue"] == "Network Issue"


# ---------------------------------------------------------------------------
# Exact-action approval at the network executor
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("approval", [
    pytest.param(build_approval_request("flush_dns"), id="denied"),
    pytest.param(approved("flush_dns", approval_id="0" * 20), id="tampered-id"),
    pytest.param(approved("flush_dns", target_pid=1234), id="extra-target"),
    pytest.param(approved("flush_dns", issue="High CPU Usage"), id="wrong-issue"),
    pytest.param(approved("flush_dns", approved="True"), id="string-true"),
    pytest.param(approved("flush_dns", approved=1), id="integer-true"),
    pytest.param({"action": "flush_dns", "approved": True}, id="no-id"),
    pytest.param(["flush_dns"], id="not-a-dict"),
])
def test_executor_rejects_anything_but_an_exact_approval(approval):
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "step_flush_dns") as step:
        result = network_repair.execute_network_repair_action("flush_dns", approval=approval)
    assert result["status"] == "awaiting_approval"
    assert result["approval_required"] is True
    check.assert_not_called()
    step.assert_not_called()


def test_denied_approval_never_executes_and_is_reported_as_denied():
    # Regression: the executor used to drop the approval, so a denial was
    # reported as "awaiting_approval".
    request = build_approval_request("renew_ip")
    assert approval_status(request, "renew_ip") == "denied"
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "step_renew_ip") as step:
        result = network_repair.execute_network_repair_action("renew_ip", approval=request)
    assert result["status"] == "awaiting_approval"
    assert result["approval_result"] == "denied"
    check.assert_not_called()
    step.assert_not_called()


def test_missing_approval_is_still_reported_as_awaiting():
    with patch.object(network_repair, "check_network") as check:
        result = network_repair.execute_network_repair_action("renew_ip")
    assert result["approval_result"] == "awaiting_approval"
    check.assert_not_called()


def test_executor_blocks_unsupported_action_even_with_an_approval():
    with patch.object(network_repair, "check_network") as check:
        result = network_repair.execute_network_repair_action(
            "netsh_winsock_reset", approval={"approved": True, "action": "netsh_winsock_reset"},
        )
    assert result["status"] == "blocked"
    check.assert_not_called()


def test_master_switch_blocks_an_approved_repair_before_any_measurement():
    with pinned_config(AUTO_HEAL_NETWORK_ENABLED=False), \
         patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "step_renew_ip") as step:
        result = network_repair.execute_network_repair_action(
            "renew_ip", approval=approved("renew_ip"),
        )
    assert result["status"] == "blocked"
    check.assert_not_called()
    step.assert_not_called()


def test_find_approved_action_returns_only_the_matching_approval():
    approvals = [approved("flush_dns"), build_approval_request("renew_ip"), approved("restore_dns_server")]
    assert find_approved_action(approvals, "flush_dns") is approvals[0]
    assert find_approved_action(approvals, "renew_ip") is None          # denied
    assert find_approved_action(approvals, "switch_dns_server") is None  # never approved
    assert find_approved_action("not a list", "flush_dns") is None
