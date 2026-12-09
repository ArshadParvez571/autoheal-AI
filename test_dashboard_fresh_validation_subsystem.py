"""Regression tests: dashboard fresh validation of an approved renew_ip.

Live symptom: Wi-Fi Up with an APIPA address, the AI recommended renew_ip, the
user approved it, and the outcome was "Skipped / manual_review" with the reason
"Fresh safety validation returned a decision for a different subsystem."

Root cause: by the time the user approved, Windows had obtained a new DHCP
lease on its own (fresh check_network(): 192.168.0.50, internet and DNS OK).
validate_decision() correctly refused ("the network investigation found no
problem") using build_manual_review_fallback(), whose issue is "Unknown". The
dashboard's subsystem check treated "Unknown" as another subsystem and replaced
the real reason with the misleading mismatch message.

Fix: dashboard.analysis.fresh_decision_for_subsystem() accepts the generic
"Unknown" issue only for non-executing results (manual_review / no_action) and
keeps their real reason; any other subsystem is still rejected.

Everything is mocked: no command, probe, adapter change or AI call runs.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from agent import agent_controller as controller
from agent import decision_engine
from dashboard import approval_dispatch
from dashboard.analysis import (
    SUBSYSTEM_MISMATCH_REASON,
    _engine_decision,
    agent_investigation_envelope,
    analyze_subsystem,
    fresh_decision_for_subsystem,
    investigate,
)
from healing.repair_approval import build_approval_request
from network_test_support import (
    diagnostics,
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
)


pytestmark = pytest.mark.usefixtures("network_test_safety")

NETWORK_ISSUE = "Network Issue"


def apipa_network():
    network = diagnostics("renew_ip")     # Up, DHCP on, APIPA 169.254.x.x only
    network["problems"] = ["No internet connectivity"]
    return network


def healthy_network():
    network = diagnostics("renew_ip")
    network.update(internet_reachable=True, dns_working=True, problems=[])
    network["target_adapter"].update(
        has_usable_ipv4=True, internet_reachable=True,
        ipv4_addresses=["192.168.0.50"], ipv4_apipa_addresses=[])
    return network


def snapshot(network):
    issues = [NETWORK_ISSUE] if network["problems"] else []
    return {"cpu": 5, "ram": 40, "disk": 50, "issues": issues, "network": network}


def stage_renew_ip(network):
    """Analysis step: AI (mocked) proposes renew_ip; Python validates it."""
    proposal = [{"issue": NETWORK_ISSUE, "selected_action": "renew_ip",
                 "reason": "APIPA address: DHCP lease missing."}]
    with patch.object(controller, "check_network", return_value=network), \
         patch.object(controller, "decide_healing_actions", return_value=proposal):
        return analyze_subsystem(snapshot(network), "Network")["decisions"][0]


def fresh_validation(staged, network_at_confirm):
    """The dashboard confirm path (app.py) with fresh evidence, nothing executed."""
    current = snapshot(network_at_confirm)
    with patch.object(controller, "check_network", return_value=network_at_confirm):
        fresh = investigate(current, "Network")
    entry = decision_engine.review(
        "console", [dict(staged)], current, agent_investigation_envelope(fresh),
        default_source=staged.get("decision_source") or "ai")[0]
    return fresh_decision_for_subsystem(_engine_decision(entry), NETWORK_ISSUE)


# ---------------------------------------------------------------------------
# APIPA -> renew_ip and subsystem matching
# ---------------------------------------------------------------------------

def test_apipa_stages_renew_ip_under_network_subsystem():
    staged = stage_renew_ip(apipa_network())
    assert staged["selected_action"] == "renew_ip"
    assert staged["issue"] == NETWORK_ISSUE
    assert staged["engine_status"] == "awaiting_approval"   # never auto-run


def test_fresh_validation_keeps_renew_ip_when_apipa_persists():
    staged = stage_renew_ip(apipa_network())
    decision = fresh_validation(staged, apipa_network())
    assert decision["selected_action"] == "renew_ip"
    assert decision["issue"] == NETWORK_ISSUE


# ---------------------------------------------------------------------------
# Healthy network at confirm -> no repair, with the real reason
# ---------------------------------------------------------------------------

def test_lease_restored_before_confirm_runs_no_repair_with_real_reason():
    staged = stage_renew_ip(apipa_network())
    decision = fresh_validation(staged, healthy_network())
    assert decision["selected_action"] == "manual_review"
    assert decision["issue"] == NETWORK_ISSUE
    assert "found no problem" in decision["reason"]
    assert decision["reason"] != SUBSYSTEM_MISMATCH_REASON


def test_healthy_network_stages_no_repair():
    network = healthy_network()
    with patch.object(controller, "check_network", return_value=network), \
         patch.object(controller, "decide_healing_actions") as ai:
        result = analyze_subsystem(snapshot(network), "Network")
    ai.assert_not_called()
    assert all(item.get("selected_action") != "renew_ip" for item in result["decisions"])


# ---------------------------------------------------------------------------
# Mismatched subsystem is still rejected
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("decision", [
    {"issue": "High CPU Usage", "selected_action": "reduce_process_priority"},
    {"issue": "High CPU Usage", "selected_action": "manual_review"},
    {"issue": "Windows Service Issue", "selected_action": "start_windows_service"},
    # The generic "Unknown" issue never authorizes an executable action.
    {"issue": "Unknown", "selected_action": "renew_ip"},
])
def test_decision_for_another_subsystem_becomes_manual_review(decision):
    result = fresh_decision_for_subsystem(decision, NETWORK_ISSUE)
    assert result == {"issue": NETWORK_ISSUE, "selected_action": "manual_review",
                      "reason": SUBSYSTEM_MISMATCH_REASON}


def test_validator_refusal_keeps_its_reason_and_subsystem():
    refusal = controller.build_manual_review_fallback("Network repair blocked: example.")
    result = fresh_decision_for_subsystem(refusal, NETWORK_ISSUE)
    assert result["selected_action"] == "manual_review"
    assert result["issue"] == NETWORK_ISSUE
    assert result["reason"] == "Network repair blocked: example."


@pytest.mark.parametrize("decision", [
    {"issue": NETWORK_ISSUE, "selected_action": "renew_ip"},
    {"selected_action": "renew_ip"},
])
def test_matching_or_unset_issue_is_unchanged(decision):
    assert fresh_decision_for_subsystem(decision, NETWORK_ISSUE) is decision


def test_no_subsystem_issue_leaves_decision_unchanged():
    decision = {"issue": "Unknown", "selected_action": "manual_review"}
    assert fresh_decision_for_subsystem(decision, None) is decision


def test_dashboard_confirm_path_uses_the_helper():
    source = Path(__file__).with_name("dashboard").joinpath("app.py").read_text(encoding="utf-8")
    assert "fresh_decision_for_subsystem(decision, issue)" in source
    assert 'decision.get("issue") not in (None, issue)' not in source


# ---------------------------------------------------------------------------
# renew_ip registration, routing and exact approval
# ---------------------------------------------------------------------------

def test_renew_ip_is_a_registered_network_action():
    assert "renew_ip" in approval_dispatch.NETWORK_ACTIONS
    assert "renew_ip" in controller.NETWORK_REPAIR_ACTIONS


def test_approved_renew_ip_routes_to_network_healing_with_exact_approval():
    decision = {"issue": NETWORK_ISSUE, "selected_action": "renew_ip",
                "target_pid": None, "target_process": None}
    approval = {**build_approval_request("renew_ip"), "approved": True}
    with patch.object(controller, "run_network_healing_loop",
                      return_value={"status": "recovered"}) as loop:
        result = approval_dispatch.dispatch_approved_repair(
            decision, snapshot(apipa_network()), approval, "Network")
    assert result == {"status": "recovered"}
    assert loop.call_args.kwargs["approved_actions"] == [approval]
    assert loop.call_args.kwargs["first_decision"]["selected_action"] == "renew_ip"


@pytest.mark.parametrize("approval", [
    None,
    build_approval_request("renew_ip"),                              # not approved
    {**build_approval_request("flush_dns"), "approved": True},       # other action
])
def test_renew_ip_without_exact_approval_never_runs(approval):
    decision = {"issue": NETWORK_ISSUE, "selected_action": "renew_ip"}
    with patch.object(controller, "run_network_healing_loop") as loop:
        result = approval_dispatch.dispatch_approved_repair(
            decision, snapshot(apipa_network()), approval, "Network")
    loop.assert_not_called()
    assert result["status"] in {"awaiting_approval", "denied"}
