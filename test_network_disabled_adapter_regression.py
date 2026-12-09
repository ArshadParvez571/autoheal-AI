"""Regression tests for the live disabled-adapter failure.

Live symptom: Wi-Fi adapter deliberately disabled, internet down, OpenRouter
unreachable (APIConnectionError) -> fallback returned manual_review instead of
enable_network_adapter.

Root cause: the adapter inventory query ran Get-NetIPAddress with
-ErrorAction Stop. A disabled adapter has no IP interface, so the cmdlet threw,
the whole query failed, adapter_states came back empty and the fallback never
saw "Wi-Fi: Disabled".

All PowerShell, adapter operations and AI calls are mocked; nothing real runs.
"""

import json
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import openai
import pytest

from agent import agent_controller as controller
from dashboard.analysis import analyze_subsystem
from healing import network_repair
from monitoring import network_monitor
from network_test_support import (
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    pinned_config,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")

DISABLED_WIFI = {
    "name": "Wi-Fi", "status": "Disabled", "physical": True,
    "dhcp_enabled": None, "dns_managed_by_dhcp": None,
    "interface_description": "Realtek 8822CE Wireless LAN 802.11ac PCI-E NIC",
    "ipv4_addresses": [], "ipv6_addresses": [], "ipv4_gateways": [],
    "ipv6_gateways": [], "dns_servers": [],
}


def _query_adapters(adapters, returncode=0):
    completed = SimpleNamespace(returncode=returncode, stdout=json.dumps(adapters), stderr="")
    with patch.object(network_monitor.platform, "system", return_value="Windows"), \
         patch.object(network_monitor.subprocess, "run", return_value=completed) as run:
        result = network_monitor.get_network_adapter_details()
    return result, run.call_args.args[0][-1]


def disabled_adapter_network():
    """Evidence shaped like the live test: adapter Disabled, no IP, AI down."""
    states = [dict(DISABLED_WIFI)]
    with patch.object(network_monitor, "NETWORK_ADAPTER_NAME", "Wi-Fi"):
        target = network_monitor._target_adapter_evidence(states, [], [])
    target.update(internet_reachable=None, packet_loss_pct=None)
    return {
        "internet_reachable": False, "dns_working": False, "packet_loss_pct": 100.0,
        "problems": ["No internet connectivity", "DNS resolution failing", "Packet loss 100%"],
        "wifi_radio": None, "adapter_states": states, "active_adapters": [],
        "target_adapter": target, "independent_connection_available": False,
        "dns_configuration": None,
    }


# ---------------------------------------------------------------------------
# Root cause: adapter inventory must survive a disabled adapter
# ---------------------------------------------------------------------------

def test_ip_address_query_tolerates_only_non_up_adapters():
    _, script = _query_adapters([DISABLED_WIFI])
    assert "$ipv4 = @()" in script
    assert "try {" in script
    # An Up adapter whose IP query fails must still fail the whole query.
    assert "if ([string]$adapter.Status -eq 'Up') { throw }" in script


@pytest.mark.parametrize("cmdlet", [
    "Get-NetIPConfiguration",  # live failure 2: ignores SilentlyContinue, raises
                               # "No MSFT_NetIPInterface objects found ... '17'"
    "Get-NetIPAddress",        # live failure 1
    "Get-NetIPInterface",
])
def test_every_ip_interface_query_is_guarded_for_non_up_adapters(cmdlet):
    import re
    _, script = _query_adapters([DISABLED_WIFI])
    guarded = re.search(
        r"try \{\s*\$\w+ = @?\(?" + cmdlet + r" -InterfaceIndex \$adapter\.ifIndex[^\n]*\n"
        # Get-NetIPAddress may also tolerate ObjectNotFound (an Up adapter with
        # no IPv4 address after a DHCP release); see test_network_released_lease.py.
        r"\s*\} catch \{\s*if \(\[string\]\$adapter\.Status -eq 'Up'"
        r"(?: -and \[string\]\$_\.CategoryInfo\.Category -ne 'ObjectNotFound')?\) \{ throw \}",
        script,
    )
    assert guarded, f"{cmdlet} is not wrapped in the non-Up guard"


def test_disabled_adapter_is_reported_in_inventory():
    result, _ = _query_adapters(DISABLED_WIFI)  # PowerShell emits one object, not a list
    assert result["errors"] == []
    assert result["adapters"][0]["name"] == "Wi-Fi"
    assert result["adapters"][0]["status"] == "Disabled"
    assert result["adapters"][0]["ipv4_addresses"] == []


def test_failed_adapter_query_still_fails_closed():
    result, _ = _query_adapters([], returncode=1)
    assert result["adapters"] == []
    assert result["errors"]


def test_disabled_target_is_never_treated_as_active():
    target = disabled_adapter_network()["target_adapter"]
    assert target["status"] == "Disabled"
    assert target["active"] is False
    # So no IP or restart repair can be justified for it.
    data = disabled_adapter_network()
    for action in ("renew_ip", "restart_network_adapter"):
        assert network_repair.network_action_is_justified(action, data) is False


# ---------------------------------------------------------------------------
# Deterministic fallback selection
# ---------------------------------------------------------------------------

def test_fallback_selects_enable_adapter_for_a_disabled_adapter():
    assert controller.select_local_network_action(disabled_adapter_network()) == "enable_network_adapter"


def test_fallback_without_admin_still_returns_manual_review():
    with patch.object(controller, "is_admin", return_value=False):
        assert controller.select_local_network_action(disabled_adapter_network()) == "manual_review"


def test_fallback_with_empty_adapter_inventory_returns_manual_review():
    # The pre-fix live evidence: no adapter states at all.
    data = disabled_adapter_network()
    data["adapter_states"] = []
    assert controller.select_local_network_action(data) == "manual_review"


def test_ai_outage_dashboard_proposes_enable_adapter_from_local_policy():
    network = disabled_adapter_network()
    error = openai.APIConnectionError(
        request=httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    )
    investigation = {"tool": "analyze_network", "status": "completed", "result": network}
    with patch.object(controller, "execute_investigation", return_value=investigation), \
         patch.object(controller, "decide_healing_actions", side_effect=error):
        result = analyze_subsystem({"issues": ["Network Issue"], "network": network}, "Network")
    decision = result["decisions"][0]
    assert decision["selected_action"] == "enable_network_adapter"
    assert decision["fallback_source"] == "offline_policy"
    assert "APIConnectionError" in decision["reason"]


# ---------------------------------------------------------------------------
# Live failing path: dashboard not running as Administrator
# ---------------------------------------------------------------------------

def _dashboard_decision_with_ai_down(network):
    error = openai.APIConnectionError(
        request=httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    )
    investigation = {"tool": "analyze_network", "status": "completed", "result": network}
    with patch.object(controller, "execute_investigation", return_value=investigation), \
         patch.object(controller, "decide_healing_actions", side_effect=error):
        result = analyze_subsystem({"issues": ["Network Issue"], "network": network}, "Network")
    return result["decisions"][0]


def test_non_admin_dashboard_keeps_manual_review_and_explains_why():
    # Live root cause: the dashboard ran without administrator rights.
    with patch.object(controller, "is_admin", return_value=False):
        decision = _dashboard_decision_with_ai_down(disabled_adapter_network())
    assert decision["selected_action"] == "manual_review"   # admin gate preserved
    assert decision["fallback_source"] is None
    assert "no safe local fallback was available" in decision["reason"]
    assert "administrator rights" in decision["reason"]
    assert "'Wi-Fi' is disabled" in decision["root_cause"]


def test_unreadable_adapter_inventory_is_explained():
    data = disabled_adapter_network()
    data.update(adapter_states=[], adapter_errors=["Get-NetAdapter failed"])
    decision = _dashboard_decision_with_ai_down(data)
    assert decision["selected_action"] == "manual_review"
    assert "could not be read" in decision["reason"]


def test_enable_adapter_disabled_in_config_is_explained():
    with pinned_config(NETWORK_ENABLE_DISABLED_ADAPTER=False):
        decision = _dashboard_decision_with_ai_down(disabled_adapter_network())
    assert decision["selected_action"] == "manual_review"
    assert "NETWORK_ENABLE_DISABLED_ADAPTER" in decision["reason"]


@pytest.mark.parametrize("network", [
    {"problems": ["x"]},                                     # no adapter evidence at all
    {"adapter_states": [{"name": "Wi-Fi", "status": "Up"}]},  # adapter is not disabled
    None,
])
def test_explainer_stays_silent_when_no_adapter_gate_applies(network):
    with patch.object(controller, "is_admin", return_value=False):
        assert controller.explain_local_network_manual_review(network) is None


def test_explainer_is_silent_when_the_repair_is_allowed():
    assert controller.explain_local_network_manual_review(disabled_adapter_network()) is None


# ---------------------------------------------------------------------------
# Approval and fresh validation still gate execution
# ---------------------------------------------------------------------------

def test_enable_adapter_proposal_passes_fresh_validation():
    validated = controller.validate_network_repair_decision(
        {"selected_action": "enable_network_adapter"}, disabled_adapter_network(), [],
    )
    assert validated["selected_action"] == "enable_network_adapter"


def test_enable_adapter_never_runs_without_exact_approval():
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.execute_network_repair_action("enable_network_adapter")
    assert result["status"] == "awaiting_approval"
    check.assert_not_called()
    command.assert_not_called()


def test_approved_enable_adapter_targets_only_the_configured_adapter():
    with pinned_config(NETWORK_ADAPTER_NAME="Wi-Fi"), \
         patch.object(network_repair, "run_command", return_value=(True, "")) as command:
        result = network_repair.step_enable_adapter(disabled_adapter_network(), True)
    assert result["status"] == "done"
    command.assert_called_once()
    assert "Enable-NetAdapter -Name 'Wi-Fi'" in command.call_args.args[0][-1]
