"""reconnect_wifi for any saved network the PC is near.

Rule: with no NETWORK_WIFI_PROFILE set, reconnect only when exactly one saved,
WPA-secured Wi-Fi network is in range. The chosen name is bound into the
approval and re-checked against fresh evidence before anything runs.

All netsh calls, connectivity checks and repairs are mocked; nothing real runs.
"""

from types import SimpleNamespace
from unittest.mock import patch

import httpx
import openai
import pytest

from agent import agent_controller as controller
from dashboard.analysis import analyze_subsystem
from healing import auto_repair, network_repair
from healing.repair_approval import approval_matches, build_approval_request
from monitoring import network_monitor
from network_test_support import (
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    diagnostics,
    pinned_config,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")

PROFILES = """
Profiles on interface Wi-Fi:

User profiles
-------------
    All User Profile     : Home
    All User Profile     : Office
    All User Profile     : Cafe Free
"""

NETWORKS = """
Interface name : Wi-Fi
There are 4 networks currently visible.

SSID 1 : Home
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP

SSID 2 : Cafe Free
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None

SSID 3 : Neighbour
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : GCMP
"""


def _netsh(profiles=PROFILES, networks=NETWORKS, returncode=0):
    outputs = iter([profiles, networks])

    def run(command, **kwargs):
        return SimpleNamespace(returncode=returncode, stdout=next(outputs), stderr="")
    return run


def _scan(adapter="Wi-Fi", **kwargs):
    with patch.object(network_monitor.subprocess, "run", side_effect=_netsh(**kwargs)) as run:
        result = network_monitor.get_saved_wifi_networks_in_range(adapter)
    return result, [call.args[0] for call in run.call_args_list]


def nearby(*candidates, error=None):
    """reconnect_wifi evidence with no configured profile."""
    data = diagnostics("reconnect_wifi")
    data["wifi_radio"] = "On"
    data["wifi_reconnect"] = {"candidates": list(candidates), "error": error}
    return data


def approved(network):
    request = build_approval_request("reconnect_wifi", target_device=network)
    request["approved"] = True
    return request


# ---------------------------------------------------------------------------
# Monitor: read-only netsh evidence
# ---------------------------------------------------------------------------

def test_only_saved_and_secured_networks_in_range_are_candidates():
    result, commands = _scan()
    # Office: saved but not in range. Cafe Free: open. Neighbour: not saved.
    assert result["candidates"] == ["Home"]
    assert result["error"] is None
    assert commands == [
        ["netsh", "wlan", "show", "profiles"],
        ["netsh", "wlan", "show", "networks", "interface=Wi-Fi"],
    ]


def test_two_secured_saved_networks_in_range_are_both_reported():
    networks = NETWORKS + "\nSSID 4 : Office\n    Authentication          : WPA2-Enterprise\n"
    result, _ = _scan(networks=networks)
    assert result["candidates"] == ["Home", "Office"]


@pytest.mark.parametrize("kwargs", [
    {"returncode": 1},
    {"profiles": "garbled output in another language"},
])
def test_unreadable_netsh_output_gives_no_candidates(kwargs):
    result, _ = _scan(**kwargs)
    assert result["candidates"] == []
    assert result["error"]


def test_netsh_timeout_fails_closed():
    import subprocess
    with patch.object(network_monitor.subprocess, "run",
                      side_effect=subprocess.TimeoutExpired("netsh", 10)):
        result = network_monitor.get_saved_wifi_networks_in_range("Wi-Fi")
    assert result["candidates"] == []
    assert "TimeoutExpired" in result["error"]


def test_unsafe_adapter_name_is_not_passed_to_netsh():
    _, commands = _scan(adapter='Wi-Fi" & calc')
    assert commands[1] == ["netsh", "wlan", "show", "networks"]


# ---------------------------------------------------------------------------
# Shared resolver
# ---------------------------------------------------------------------------

def test_configured_profile_still_wins():
    with pinned_config(NETWORK_WIFI_PROFILE="TestProfile"):
        assert network_repair.resolve_reconnect_profile(nearby("Home", "Office")) == ("TestProfile", None)


@pytest.mark.parametrize("data,expected,problem", [
    (nearby("Home"), "Home", None),
    (nearby(), None, "No saved"),
    (nearby("Home", "Office"), None, "More than one"),
    (nearby("Home", error="netsh failed"), None, "could not be read"),
    (nearby("Bad|Name"), None, "unsupported characters"),
    (diagnostics("reconnect_wifi"), None, "could not be read"),  # no evidence at all
])
def test_resolver_needs_exactly_one_safe_candidate(data, expected, problem):
    with pinned_config(NETWORK_WIFI_PROFILE=None):
        profile, reason = network_repair.resolve_reconnect_profile(data)
    assert profile == expected
    assert (reason is None) if problem is None else (problem in reason)


# ---------------------------------------------------------------------------
# Deterministic fallback selector and Python validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("data,expected", [
    (nearby("Home"), "reconnect_wifi"),
    (nearby(), "manual_review"),
    (nearby("Home", "Office"), "manual_review"),
])
def test_selector_reconnects_only_to_exactly_one_nearby_network(data, expected):
    with pinned_config(NETWORK_WIFI_PROFILE=None):
        assert controller.select_local_network_action(data) == expected


def test_validator_binds_the_chosen_network():
    with pinned_config(NETWORK_WIFI_PROFILE=None):
        result = controller.validate_network_repair_decision(
            {"selected_action": "reconnect_wifi"}, nearby("Home"), [],
        )
    assert result["selected_action"] == "reconnect_wifi"
    assert result["target_device"] == "Home"


@pytest.mark.parametrize("data,reason", [
    (nearby("Home", "Office"), "More than one"),
    (diagnostics("reconnect_wifi"), "could not be read"),
])
def test_validator_rejects_ambiguous_or_missing_evidence(data, reason):
    with pinned_config(NETWORK_WIFI_PROFILE=None):
        result = controller.validate_network_repair_decision(
            {"selected_action": "reconnect_wifi"}, data, [],
        )
    assert result["selected_action"] == "manual_review"
    assert reason in result["reason"]


def test_ai_outage_dashboard_fallback_shows_the_network_name():
    error = openai.APIConnectionError(
        request=httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    )
    network = nearby("Home")
    investigation = {"tool": "analyze_network", "status": "completed", "result": network}
    with pinned_config(NETWORK_WIFI_PROFILE=None), \
         patch.object(controller, "execute_investigation", return_value=investigation), \
         patch.object(controller, "decide_healing_actions", side_effect=error):
        decision = analyze_subsystem(
            {"issues": ["Network Issue"], "network": network}, "Network"
        )["decisions"][0]
    assert decision["selected_action"] == "reconnect_wifi"
    assert decision["target_device"] == "Home"
    assert decision["fallback_source"] == "offline_policy"


# ---------------------------------------------------------------------------
# Approval binding and execution
# ---------------------------------------------------------------------------

def test_approval_is_bound_to_one_network():
    approval = approved("Home")
    assert approval["target_network"] == "Home"
    assert approval_matches(approval, "reconnect_wifi", target_device="Home")
    assert not approval_matches(approval, "reconnect_wifi", target_device="Office")
    assert not approval_matches(approval, "reconnect_wifi")


def test_approved_reconnect_connects_to_the_approved_network_only():
    data = nearby("Home")
    recovered = dict(data, problems=[], internet_reachable=True, dns_working=True)
    with pinned_config(NETWORK_WIFI_PROFILE=None), \
         patch.object(network_repair, "check_network", return_value=data), \
         patch.object(network_repair, "wait_for_recovery", return_value=recovered), \
         patch.object(network_repair, "remote_session_detected", return_value=False), \
         patch.object(network_repair, "run_command", return_value=(True, "")) as command:
        result = network_repair.execute_network_repair_action(
            "reconnect_wifi", approval=approved("Home"), target_network="Home",
        )
    assert result["status"] == "recovered"
    command.assert_called_once()
    assert command.call_args.args[0] == [
        "netsh", "wlan", "connect", "name=Home", "interface=Wi-Fi",
    ]


@pytest.mark.parametrize("fresh", [nearby("Office"), nearby("Home", "Office"), nearby()])
def test_reconnect_is_blocked_when_fresh_evidence_no_longer_matches_the_approval(fresh):
    with pinned_config(NETWORK_WIFI_PROFILE=None), \
         patch.object(network_repair, "check_network", return_value=fresh), \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.execute_network_repair_action(
            "reconnect_wifi", approval=approved("Home"), target_network="Home",
        )
    assert result["status"] == "blocked"
    assert result["attempted"] is False
    command.assert_not_called()


def test_approval_for_another_network_never_runs():
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.execute_network_repair_action(
            "reconnect_wifi", approval=approved("Home"), target_network="Office",
        )
    assert result["status"] == "awaiting_approval"
    assert result["target_network"] == "Office"
    check.assert_not_called()
    command.assert_not_called()


def test_auto_repair_passes_the_bound_network_to_the_executor():
    approval = approved("Home")
    with patch.object(auto_repair, "execute_network_repair_action",
                      return_value={"status": "mocked"}) as execute:
        auto_repair.execute_auto_repair(
            "reconnect_wifi", {}, approval=approval, target_device="Home",
        )
    execute.assert_called_once_with("reconnect_wifi", approval=approval, target_network="Home")


def test_healing_loop_uses_the_freshly_validated_network_for_approval():
    seen = []

    def fake_repair(action, system_data, auto_heal_enabled, approval, target_device=None):
        seen.append((action, target_device, approval))
        return {"status": "awaiting_approval", "action": action, "reason": "mocked"}

    with pinned_config(NETWORK_WIFI_PROFILE=None), \
         patch.object(controller, "execute_auto_repair", fake_repair):
        controller.run_offline_network_healing_loop(
            nearby("Home"), approved_actions=[approved("Office"), approved("Home")],
        )
    action, target, approval = seen[0]
    assert (action, target) == ("reconnect_wifi", "Home")
    assert approval["target_network"] == "Home"


def test_remote_session_still_blocks_reconnect():
    with pinned_config(NETWORK_WIFI_PROFILE=None), \
         patch.object(network_repair, "remote_session_detected", return_value=True), \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.step_connect_wifi(nearby("Home"))
    assert result["status"] == "skipped"
    command.assert_not_called()
