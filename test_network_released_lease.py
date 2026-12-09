"""Regression tests: a released DHCP lease must lead to renew_ip, not
manual_review or reconnect_wifi.

Live symptom: after `ipconfig /release` AutoHeal saw the outage but proposed
manual_review (or reconnect_wifi) instead of renew_ip.

Root cause: after a release the Wi-Fi adapter stays "Up" (still associated
with its SSID) but has NO IPv4 address at all. The adapter inventory ran
Get-NetIPAddress with -ErrorAction Stop, which raises ObjectNotFound when an
interface has no IPv4 address; for an Up adapter that error was re-thrown, the
whole inventory failed, every target-adapter field became unknown (None) and
the fail-closed policy could never justify renew_ip.

Fix: ObjectNotFound is now recorded as "no IPv4 addresses" (real evidence);
every other error on an Up adapter still fails closed. check_network() also
names the IP/DHCP problem explicitly, and both AI prompts say that an Up
adapter without a usable IPv4 address is not a Wi-Fi disconnection.

Everything is mocked: no PowerShell, probe, adapter change or AI call runs.
"""

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent import agent_controller as controller
from healing import network_repair
from healing.repair_approval import build_approval_request
from monitoring import network_monitor
from network_test_support import (
    MISSING,
    diagnostics,
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    pinned_config,
    with_field,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")


# Inventory row PowerShell returns for Wi-Fi right after `ipconfig /release`:
# still Up, DHCP enabled, no IPv4 address and no IPv4 gateway.
RELEASED_WIFI = {
    "name": "Wi-Fi", "status": "Up", "physical": True,
    "dhcp_enabled": True, "dns_managed_by_dhcp": True,
    "ipv4_addresses": [], "ipv6_addresses": [], "ipv4_gateways": [],
    "ipv6_gateways": [], "dns_servers": [],
}


def approved(action):
    request = build_approval_request(action)
    request["approved"] = True
    return request


def released_lease_network(**detail_changes):
    """Run the real check_network() on mocked evidence of a released lease."""
    detail = {**RELEASED_WIFI, **detail_changes}
    with pinned_config(NETWORK_ADAPTER_NAME="Wi-Fi"), \
         patch.object(network_monitor, "NETWORK_ADAPTER_NAME", "Wi-Fi"), \
         patch.object(network_monitor, "tcp_probe", return_value=(False, None)), \
         patch.object(network_monitor, "dns_probe", return_value=False), \
         patch.object(network_monitor, "get_active_adapters", return_value=[
             {"name": "Wi-Fi", "ipv4_addresses": [], "ipv4_apipa_addresses": [],
              "status": "Up", "physical": None, "virtual": False}]), \
         patch.object(network_monitor, "get_network_adapter_details",
                      return_value={"adapters": [detail], "errors": []}), \
         patch.object(network_monitor, "get_dns_configuration", return_value=None), \
         patch.object(network_monitor, "gateway_probe", return_value=None), \
         patch.object(network_monitor, "get_wifi_radio_state") as radio:
        network = network_monitor.check_network()
    # The radio is only read for a Disconnected adapter; Up means associated.
    radio.assert_not_called()
    return network


# ---------------------------------------------------------------------------
# Root cause: the adapter inventory query
# ---------------------------------------------------------------------------

def _inventory_script():
    completed = SimpleNamespace(returncode=0, stdout=json.dumps([RELEASED_WIFI]), stderr="")
    with patch.object(network_monitor.platform, "system", return_value="Windows"), \
         patch.object(network_monitor.subprocess, "run", return_value=completed) as run:
        result = network_monitor.get_network_adapter_details()
    return result, run.call_args.args[0][-1]


def test_ipv4_query_treats_object_not_found_as_no_address():
    _, script = _inventory_script()
    assert (
        "if ([string]$adapter.Status -eq 'Up' -and "
        "[string]$_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }"
    ) in script


def test_other_ip_queries_still_fail_closed_for_up_adapters():
    _, script = _inventory_script()
    # Get-NetIPConfiguration and Get-NetIPInterface keep the strict guard.
    assert script.count("if ([string]$adapter.Status -eq 'Up') { throw }") == 2


def test_released_adapter_is_kept_in_inventory_with_empty_ipv4():
    result, _ = _inventory_script()
    assert result["errors"] == []
    assert result["adapters"][0]["status"] == "Up"
    assert result["adapters"][0]["ipv4_addresses"] == []


# ---------------------------------------------------------------------------
# Detection and classification (real check_network on mocked evidence)
# ---------------------------------------------------------------------------

def test_released_lease_is_classified_as_ip_dhcp_issue_not_disconnect():
    network = released_lease_network()
    target = network["target_adapter"]
    assert target["status"] == "Up" and target["active"] is True
    assert target["dhcp_enabled"] is True
    assert target["has_usable_ipv4"] is False
    assert any("no usable IPv4 address" in p for p in network["problems"])
    assert not any("not connected to a network" in p for p in network["problems"])


def test_apipa_address_is_classified_as_ip_dhcp_issue():
    network = released_lease_network(ipv4_addresses=["169.254.7.9"])
    assert network["target_adapter"]["has_usable_ipv4"] is False
    assert network["target_adapter"]["ipv4_apipa_addresses"] == ["169.254.7.9"]
    assert any("no usable IPv4 address" in p for p in network["problems"])


def test_healthy_ip_is_not_reported_as_ip_issue():
    with patch.object(network_monitor, "_probe_adapter_path", return_value=(True, 0.0)):
        network = released_lease_network(ipv4_addresses=["192.0.2.10"],
                                         ipv4_gateways=["192.0.2.1"])
    assert network["target_adapter"]["has_usable_ipv4"] is True
    assert not any("no usable IPv4 address" in p for p in network["problems"])


# ---------------------------------------------------------------------------
# Selection: deterministic fallback and Python validation agree
# ---------------------------------------------------------------------------

def test_missing_ipv4_makes_renew_ip_eligible_and_selected():
    network = released_lease_network()
    assert network_repair.network_action_is_justified("renew_ip", network) is True
    assert controller.select_local_network_action(network) == "renew_ip"
    validated = controller.validate_network_repair_decision(
        {"selected_action": "renew_ip"}, network, [])
    assert validated["selected_action"] == "renew_ip"


def test_ai_reconnect_wifi_for_released_lease_is_blocked():
    network = released_lease_network()
    validated = controller.validate_network_repair_decision(
        {"selected_action": "reconnect_wifi"}, network, [])
    assert validated["selected_action"] == "manual_review"


def test_released_lease_never_justifies_adapter_restart():
    network = released_lease_network()
    # No independent connection: restart stays a blocked last resort.
    assert network["independent_connection_available"] is not True
    assert network_repair.network_action_is_justified(
        "restart_network_adapter", network) is False


def test_disabled_adapter_does_not_select_renew_ip():
    network = with_field(diagnostics("renew_ip"), "adapter_states",
                         [{"name": "Wi-Fi", "status": "Disabled"}])
    network = with_field(network, "target_adapter.status", "Disabled")
    network = with_field(network, "target_adapter.active", False)
    assert network_repair.network_action_is_justified("renew_ip", network) is False
    assert controller.select_local_network_action(network) == "enable_network_adapter"


def test_wifi_disconnected_keeps_reconnect_logic():
    network = diagnostics("reconnect_wifi")
    with patch.object(controller, "resolve_reconnect_profile",
                      return_value=("TestProfile", None)):
        assert controller.select_local_network_action(network) == "reconnect_wifi"
    assert network_repair.network_action_is_justified("renew_ip", network) is False


def test_healthy_ip_selects_no_renewal():
    network = diagnostics("renew_ip")
    network = with_field(network, "target_adapter.has_usable_ipv4", True)
    network = with_field(network, "target_adapter.ipv4_addresses", ["192.0.2.10"])
    assert network_repair.network_action_is_justified("renew_ip", network) is False
    assert controller.select_local_network_action(network) != "renew_ip"


@pytest.mark.parametrize("path, value", [
    ("target_adapter.has_usable_ipv4", None),       # IPv4 evidence unknown
    ("target_adapter.has_usable_ipv4", MISSING),
    ("target_adapter.dhcp_enabled", None),          # DHCP state unknown
    ("target_adapter.dhcp_enabled", False),         # static IP: renew is wrong
    ("target_adapter.unique", None),                # adapter not identified
    ("target_adapter.status", MISSING),
    ("target_adapter", MISSING),
    ("internet_reachable", True),                   # internet works
    ("internet_reachable", None),
])
def test_missing_or_wrong_evidence_returns_manual_review(path, value):
    network = with_field(diagnostics("renew_ip"), path, value)
    assert network_repair.network_action_is_justified("renew_ip", network) is False
    validated = controller.validate_network_repair_decision(
        {"selected_action": "renew_ip"}, network, [])
    assert validated["selected_action"] == "manual_review"


def test_unreadable_inventory_still_fails_closed():
    network = with_field(released_lease_network(), "target_adapter.has_usable_ipv4", None)
    assert controller.select_local_network_action(network) == "manual_review"


def test_renew_ip_is_not_repeated_in_a_session():
    network = released_lease_network()
    assert controller.select_local_network_action(network, {"renew_ip"}) == "manual_review"
    validated = controller.validate_network_repair_decision(
        {"selected_action": "renew_ip"}, network, ["renew_ip"])
    assert validated["selected_action"] == "manual_review"


# ---------------------------------------------------------------------------
# AI prompt guidance (AI call mocked)
# ---------------------------------------------------------------------------

def test_network_ai_prompt_separates_ip_issue_from_wifi_disconnect():
    reply = {"status": "completed", "data": {"selected_action": "renew_ip"}}
    with patch.object(controller, "client", object()), \
         patch.object(controller.ai_engine, "request_json", return_value=reply) as ask:
        decision = controller.ask_ai_for_network_repair(released_lease_network(), [])
    prompt = ask.call_args.args[1][1]["content"]
    assert "not a Wi-Fi disconnection" in prompt
    assert "do not\nchoose reconnect_wifi" in prompt
    # The AI only proposes; Python validation still decides.
    assert decision["selected_action"] == "renew_ip"


# ---------------------------------------------------------------------------
# Approval, execution and verification (commands mocked)
# ---------------------------------------------------------------------------

def test_renew_ip_never_runs_without_exact_approval():
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "run_command") as command:
        pending = network_repair.execute_network_repair_action("renew_ip")
        wrong = network_repair.execute_network_repair_action(
            "renew_ip", approval=approved("flush_dns"))
    assert pending["status"] == "awaiting_approval"
    assert wrong["status"] == "awaiting_approval"
    check.assert_not_called()
    command.assert_not_called()


def _released_with_physical_adapter():
    network = released_lease_network()
    network["active_adapters"][0]["physical"] = True
    return network


def test_approved_renew_ip_runs_scoped_command_and_verifies_recovery():
    before = _released_with_physical_adapter()
    after = diagnostics("renew_ip")
    after.update(internet_reachable=True, dns_working=True, problems=[])
    after["target_adapter"].update(has_usable_ipv4=True, ipv4_addresses=["192.0.2.10"],
                                   ipv4_apipa_addresses=[])
    with patch.object(network_repair, "check_network", return_value=before), \
         patch.object(network_repair, "wait_for_recovery", return_value=after) as wait, \
         patch.object(network_repair, "run_command", return_value=(True, "")) as command:
        result = network_repair.execute_network_repair_action(
            "renew_ip", approval=approved("renew_ip"))
    command.assert_called_once_with(["ipconfig", "/renew", "Wi-Fi"], 60)
    wait.assert_called_once()
    assert result["status"] == "recovered"
    assert result["verification_performed"] is True
    assert result["network_after"]["target_adapter"]["has_usable_ipv4"] is True


def test_command_success_without_ip_is_not_reported_as_recovery():
    before = _released_with_physical_adapter()
    with patch.object(network_repair, "check_network", return_value=before), \
         patch.object(network_repair, "wait_for_recovery", return_value=before), \
         patch.object(network_repair, "run_command", return_value=(True, "")):
        result = network_repair.execute_network_repair_action(
            "renew_ip", approval=approved("renew_ip"))
    assert result["status"] == "no_improvement"
    assert result["network_recovered"] is False
    assert any("no usable IPv4 address" in p for p in result["problems_after"])
