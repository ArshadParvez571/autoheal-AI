"""Evidence-policy tests for the eight network repair actions.

Covers:
* network_action_is_justified() - the fail-closed policy shared by the
  deterministic fallback selector and the Python validator.
* select_local_network_action() - the deterministic (non-AI) fallback.
* run_offline_network_healing_loop() - repeated-action prevention.

Rules under test: unknown or malformed evidence never authorises a repair, the
two DNS policies stay distinct, restart_network_adapter is a last resort, and
an action already attempted is never selected again.

All diagnostics are synthetic. network_test_safety blocks every real Windows
command and network probe, so these tests cannot change the host network.
"""

from copy import deepcopy
from unittest.mock import patch

import pytest

from agent import agent_controller as controller
from healing import network_repair
from healing.network_repair import network_action_is_justified
from network_test_support import (
    MISSING,
    NETWORK_ACTIONS,
    RealSystemCallBlocked,
    diagnostics,
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    pinned_config,
    with_field,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")


def test_safety_net_blocks_real_windows_commands():
    # Proves the fixture works: an unmocked command fails instead of running.
    with pytest.raises(RealSystemCallBlocked):
        network_repair.run_command(["ipconfig", "/flushdns"], 5)

# Actions whose evidence is decided by network_action_is_justified().
POLICY_ACTIONS = (
    "restore_dns_server",
    "switch_dns_server",
    "renew_ip",
    "restart_network_adapter",
)


# ---------------------------------------------------------------------------
# network_action_is_justified: complete evidence (baseline)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", POLICY_ACTIONS)
def test_policy_accepts_complete_evidence(action):
    # Baseline: proves the negative tests below fail for the stated reason.
    assert network_action_is_justified(action, diagnostics(action)) is True


# ---------------------------------------------------------------------------
# Unknown evidence is never treated as safe
# ---------------------------------------------------------------------------

TARGET_IDENTITY = (
    "target_adapter",
    "target_adapter.unique",
    "target_adapter.active",
    "target_adapter.physical",
    "target_adapter.name",
)

REQUIRED_EVIDENCE = {
    "restore_dns_server": (
        "dns_working", "internet_reachable", "dns_configuration",
        "dns_configuration.servers",
        "dns_configuration.configured_server_reachable",
        "dns_configuration.adapter", "dns_configuration.dns_managed_by_dhcp",
        "target_adapter.dhcp_enabled",
    ) + TARGET_IDENTITY,
    "switch_dns_server": (
        "dns_working", "internet_reachable", "dns_configuration",
        "dns_configuration.servers",
        "dns_configuration.configured_server_reachable",
        "dns_configuration.adapter", "dns_configuration.dns_managed_by_dhcp",
        "dns_configuration.configured_dns_matches_fallback",
    ) + TARGET_IDENTITY,
    "renew_ip": (
        "internet_reachable", "target_adapter.dhcp_enabled",
        "target_adapter.has_usable_ipv4", "target_adapter.status",
    ) + TARGET_IDENTITY,
    "restart_network_adapter": (
        "independent_connection_available", "target_adapter.status",
    ) + TARGET_IDENTITY,
}

UNKNOWN_EVIDENCE_CASES = [
    pytest.param(action, path, value, id=f"{action}-{path}-{label}")
    for action, paths in REQUIRED_EVIDENCE.items()
    for path in paths
    for value, label in ((MISSING, "missing"), (None, "none"))
]


@pytest.mark.parametrize("action,path,value", UNKNOWN_EVIDENCE_CASES)
def test_policy_rejects_missing_or_unknown_required_evidence(action, path, value):
    data = with_field(diagnostics(action), path, value)
    assert network_action_is_justified(action, data) is False


def test_restart_requires_known_failure_evidence_on_the_target_adapter():
    data = diagnostics("restart_network_adapter")
    data = with_field(data, "target_adapter.internet_reachable", None)
    data = with_field(data, "target_adapter.packet_loss_pct", None)
    assert network_action_is_justified("restart_network_adapter", data) is False


@pytest.mark.parametrize("action,path,value", [
    # Malformed values must not be read as "close enough".
    ("restart_network_adapter", "target_adapter.unique", "true"),
    ("restart_network_adapter", "target_adapter.physical", 1),
    ("restart_network_adapter", "independent_connection_available", "yes"),
    ("renew_ip", "target_adapter.has_usable_ipv4", 0),
    ("renew_ip", "target_adapter.dhcp_enabled", "True"),
    ("restore_dns_server", "dns_configuration.configured_server_reachable", 0),
    ("restore_dns_server", "dns_configuration.dns_managed_by_dhcp", 0),
    ("switch_dns_server", "dns_configuration.dns_managed_by_dhcp", "true"),
])
def test_policy_rejects_malformed_evidence(action, path, value):
    data = with_field(diagnostics(action), path, value)
    assert network_action_is_justified(action, data) is False


def test_string_packet_loss_is_not_failure_evidence():
    data = diagnostics("restart_network_adapter")
    data = with_field(data, "target_adapter.internet_reachable", True)
    data = with_field(data, "target_adapter.packet_loss_pct", "100")
    assert network_action_is_justified("restart_network_adapter", data) is False


@pytest.mark.parametrize("network", [None, [], "Wi-Fi down", 42])
@pytest.mark.parametrize("action", POLICY_ACTIONS)
def test_policy_rejects_non_dictionary_diagnostics(action, network):
    assert network_action_is_justified(action, network) is False


@pytest.mark.parametrize("action", [
    "enable_wifi_radio", "flush_dns", "manual_review", "netsh_reset", "", None,
])
def test_policy_never_justifies_actions_it_does_not_own(action):
    # Non-policy and unknown actions are always False here; their own gates
    # live in the validator and the step functions.
    data = diagnostics("restart_network_adapter")
    assert network_action_is_justified(action, data) is False


# ---------------------------------------------------------------------------
# Repeated-action prevention at the policy level
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", POLICY_ACTIONS)
def test_policy_never_justifies_an_already_attempted_action(action):
    data = diagnostics(action)
    assert network_action_is_justified(action, data, attempted_actions=[action]) is False


@pytest.mark.parametrize("action", POLICY_ACTIONS)
def test_attempt_history_of_other_actions_does_not_block(action):
    others = [item for item in NETWORK_ACTIONS if item != action]
    assert network_action_is_justified(action, diagnostics(action), others) is True


# ---------------------------------------------------------------------------
# The two DNS policies stay distinct
# ---------------------------------------------------------------------------

def _dns_pair(data):
    return (
        network_action_is_justified("restore_dns_server", data),
        network_action_is_justified("switch_dns_server", data),
    )


def test_manual_dns_prefers_restore_and_never_also_justifies_switch():
    assert _dns_pair(diagnostics("restore_dns_server")) == (True, False)


def test_dhcp_managed_dns_justifies_switch_but_not_restore():
    assert _dns_pair(diagnostics("switch_dns_server")) == (False, True)


def test_manual_dns_with_restore_disabled_falls_back_to_switch_only():
    with pinned_config(NETWORK_ALLOW_DNS_RESTORE=False):
        assert _dns_pair(diagnostics("restore_dns_server")) == (False, True)


def test_both_dns_policies_disabled_justify_nothing():
    with pinned_config(NETWORK_ALLOW_DNS_RESTORE=False, NETWORK_ALLOW_DNS_SWITCH=False):
        assert _dns_pair(diagnostics("restore_dns_server")) == (False, False)
        assert _dns_pair(diagnostics("switch_dns_server")) == (False, False)


@pytest.mark.parametrize("path,value", [
    ("internet_reachable", False),                       # full outage, not DNS-only
    ("dns_working", True),                               # DNS is fine
    ("dns_configuration.configured_server_reachable", True),  # cache problem, not resolver
    ("dns_configuration.adapter", "Ethernet"),           # DNS evidence for another adapter
    ("dns_configuration.servers", []),                   # no configured resolver known
])
def test_dns_policies_require_an_isolated_resolver_failure_on_the_target(path, value):
    for action in ("restore_dns_server", "switch_dns_server"):
        data = with_field(diagnostics(action), path, value)
        assert network_action_is_justified(action, data) is False, action


def test_restore_requires_dhcp_on_the_adapter():
    data = with_field(diagnostics("restore_dns_server"), "target_adapter.dhcp_enabled", False)
    assert network_action_is_justified("restore_dns_server", data) is False


def test_switch_is_not_justified_when_fallback_is_already_configured():
    data = with_field(
        diagnostics("switch_dns_server"),
        "dns_configuration.configured_dns_matches_fallback", True,
    )
    assert network_action_is_justified("switch_dns_server", data) is False


@pytest.mark.parametrize("fallback", [
    ("1.1.1.1",),
    ("1.1.1.1", "1.0.0.1", "8.8.8.8"),
    ("1.1.1.1", "not-an-ip"),
    ("2606:4700:4700::1111", "1.0.0.1"),
    None,
])
def test_switch_requires_exactly_two_valid_ipv4_fallback_servers(fallback):
    with pinned_config(NETWORK_FALLBACK_DNS_SERVERS=fallback):
        assert network_action_is_justified(
            "switch_dns_server", diagnostics("switch_dns_server")
        ) is False


# ---------------------------------------------------------------------------
# renew_ip needs DHCP/IP assignment evidence
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path,value", [
    ("target_adapter.has_usable_ipv4", True),    # lease is fine
    ("target_adapter.dhcp_enabled", False),      # static IP: renewal cannot help
    ("internet_reachable", True),                # not an outage
    ("target_adapter.status", "Disconnected"),   # link problem, not a lease problem
    ("target_adapter.unique", False),            # adapter not uniquely identified
    ("wifi_radio", "Off"),
    ("wifi_radio", "Disabled"),
])
def test_renew_ip_rejects_evidence_that_is_not_a_dhcp_problem(path, value):
    data = with_field(diagnostics("renew_ip"), path, value)
    assert network_action_is_justified("renew_ip", data) is False


def test_renew_ip_disabled_in_config_is_never_justified():
    with pinned_config(NETWORK_ALLOW_RENEW_IP=False):
        assert network_action_is_justified("renew_ip", diagnostics("renew_ip")) is False


@pytest.mark.parametrize("radio", [None, "NoRadio"])
def test_wired_adapter_without_radio_state_can_still_renew(radio):
    # Documents current behaviour: a wired PC reports no Wi-Fi radio, so an
    # unknown radio does not block renewal. Change deliberately, not silently.
    data = with_field(diagnostics("renew_ip"), "wifi_radio", radio)
    assert network_action_is_justified("renew_ip", data) is True


# ---------------------------------------------------------------------------
# restart_network_adapter is a last resort
# ---------------------------------------------------------------------------

def test_restart_is_blocked_without_an_independent_connection():
    data = with_field(
        diagnostics("restart_network_adapter"), "independent_connection_available", False
    )
    assert network_action_is_justified("restart_network_adapter", data) is False


@pytest.mark.parametrize("loss,expected", [(49, False), (50, True), (100, True)])
def test_restart_packet_loss_threshold(loss, expected):
    data = diagnostics("restart_network_adapter")
    data = with_field(data, "target_adapter.internet_reachable", True)
    data = with_field(data, "target_adapter.packet_loss_pct", loss)
    assert network_action_is_justified("restart_network_adapter", data) is expected


@pytest.mark.parametrize("path,value", [
    ("target_adapter.physical", False),
    ("target_adapter.active", False),
    ("target_adapter.unique", False),
    ("target_adapter.status", "Disabled"),
    ("wifi_radio", "Off"),
    ("wifi_radio", "Disabled"),
])
def test_restart_rejects_unsafe_adapter_state(path, value):
    data = with_field(diagnostics("restart_network_adapter"), path, value)
    assert network_action_is_justified("restart_network_adapter", data) is False


def test_restart_disabled_in_config_is_never_justified():
    with pinned_config(NETWORK_ALLOW_ADAPTER_RESTART=False):
        assert network_action_is_justified(
            "restart_network_adapter", diagnostics("restart_network_adapter")
        ) is False


# ---------------------------------------------------------------------------
# Deterministic fallback selector
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_selector_picks_the_action_its_evidence_supports(action):
    assert controller.select_local_network_action(diagnostics(action)) == action


@pytest.mark.parametrize("network", [
    {},
    {"problems": ["something is wrong"]},
    {"problems": ["x"], "internet_reachable": None, "dns_working": None},
    {"problems": ["x"], "internet_reachable": True, "dns_working": False},  # no DNS config
])
def test_selector_returns_manual_review_when_evidence_is_missing(network):
    assert controller.select_local_network_action(network) == "manual_review"


# After an action was tried once, the selector must not choose it again.
NEXT_CHOICE_AFTER_ATTEMPT = {
    "enable_wifi_radio": "manual_review",
    "enable_network_adapter": "manual_review",
    "reconnect_wifi": "manual_review",
    "flush_dns": "manual_review",
    "restore_dns_server": "manual_review",   # switch is not justified for manual DNS
    "switch_dns_server": "manual_review",
    "renew_ip": "manual_review",             # no independent connection: no restart
    "restart_network_adapter": "manual_review",
}


@pytest.mark.parametrize("action", NETWORK_ACTIONS)
def test_selector_never_repeats_an_attempted_action(action):
    chosen = controller.select_local_network_action(diagnostics(action), [action])
    assert chosen != action
    assert chosen == NEXT_CHOICE_AFTER_ATTEMPT[action]


def test_selector_escalates_to_restart_only_after_renew_and_with_independent_link():
    data = with_field(diagnostics("renew_ip"), "independent_connection_available", True)
    # renew_ip is the gentler fix, so it is chosen first.
    assert controller.select_local_network_action(data) == "renew_ip"
    # Only once renewal was tried does the last-resort restart become eligible.
    assert controller.select_local_network_action(data, ["renew_ip"]) == "restart_network_adapter"
    assert controller.select_local_network_action(
        data, ["renew_ip", "restart_network_adapter"]
    ) == "manual_review"


def test_selector_never_restarts_the_only_connection():
    data = with_field(
        diagnostics("restart_network_adapter"), "independent_connection_available", False
    )
    assert controller.select_local_network_action(data) == "manual_review"


def test_selector_wifi_radio_off_takes_priority():
    data = with_field(diagnostics("restart_network_adapter"), "wifi_radio", "Off")
    assert controller.select_local_network_action(data) == "enable_wifi_radio"


def test_selector_does_not_touch_a_hardware_disabled_radio():
    data = with_field(diagnostics("enable_wifi_radio"), "wifi_radio", "Disabled")
    assert controller.select_local_network_action(data) == "manual_review"


def test_selector_respects_wifi_radio_config_switch():
    with pinned_config(NETWORK_ALLOW_WIFI_RADIO_ON=False):
        assert controller.select_local_network_action(
            diagnostics("enable_wifi_radio")
        ) == "manual_review"


def test_selector_requires_admin_to_enable_adapter():
    with patch.object(controller, "is_admin", return_value=False):
        assert controller.select_local_network_action(
            diagnostics("enable_network_adapter")
        ) == "manual_review"


def test_selector_respects_enable_adapter_config_switch():
    with pinned_config(NETWORK_ENABLE_DISABLED_ADAPTER=False):
        assert controller.select_local_network_action(
            diagnostics("enable_network_adapter")
        ) == "manual_review"


def test_selector_ignores_a_disabled_adapter_that_is_not_the_configured_one():
    data = diagnostics("enable_network_adapter")
    data["adapter_states"] = [{"name": "Ethernet 2", "status": "Disabled"}]
    assert controller.select_local_network_action(data) != "enable_network_adapter"


def test_selector_does_not_reconnect_without_a_saved_profile():
    with pinned_config(NETWORK_WIFI_PROFILE=None):
        assert controller.select_local_network_action(
            diagnostics("reconnect_wifi")
        ) == "manual_review"


@pytest.mark.parametrize("radio", [None, "Unknown", "Off"])
def test_selector_reconnects_only_when_radio_is_confirmed_on(radio):
    data = with_field(diagnostics("reconnect_wifi"), "wifi_radio", radio)
    assert controller.select_local_network_action(data) != "reconnect_wifi"


def test_selector_does_not_flush_when_resolver_is_unreachable_and_adapter_unclear():
    # Resolver down but adapter not uniquely identified: neither DNS policy
    # applies, and flushing the cache cannot fix an unreachable resolver.
    data = with_field(diagnostics("restore_dns_server"), "target_adapter.unique", None)
    assert controller.select_local_network_action(data) == "manual_review"


def test_selector_does_not_flush_dns_during_a_full_outage():
    data = with_field(diagnostics("flush_dns"), "internet_reachable", False)
    assert controller.select_local_network_action(data) == "manual_review"


# ---------------------------------------------------------------------------
# Offline loop: repeated-action prevention and attempt limit
# ---------------------------------------------------------------------------

def _no_improvement_repair(calls):
    """Mocked execute_auto_repair: the command 'works' but nothing improves."""
    def fake(action, system_data, auto_heal_enabled, approval, target_device=None):
        calls.append(action)
        return {
            "status": "no_improvement", "action": action,
            "attempted": True, "action_succeeded": True,
            "step": {"step": action, "status": "done"},
            "network_after": deepcopy(system_data["network"]),
        }
    return fake


def test_offline_loop_does_not_repeat_an_action_that_did_not_help():
    calls = []
    with patch.object(controller, "execute_auto_repair", _no_improvement_repair(calls)):
        result = controller.run_offline_network_healing_loop(diagnostics("flush_dns"))
    assert calls == ["flush_dns"]
    assert result["attempted_actions"] == ["flush_dns"]
    assert result["manual_review_required"] is True
    assert result["network_recovered"] is False


def test_offline_loop_skips_actions_from_prior_history():
    calls = []
    prior = [{"action": "flush_dns", "outcome": {"attempted": True}}]
    with patch.object(controller, "execute_auto_repair", _no_improvement_repair(calls)):
        result = controller.run_offline_network_healing_loop(
            diagnostics("flush_dns"), prior_history=prior,
        )
    assert calls == []
    assert result["manual_review_required"] is True


def test_offline_loop_stops_at_its_attempt_limit_without_repeating():
    data = with_field(diagnostics("renew_ip"), "independent_connection_available", True)
    calls = []
    with patch.object(controller, "execute_auto_repair", _no_improvement_repair(calls)):
        result = controller.run_offline_network_healing_loop(data)
    assert calls == ["renew_ip", "restart_network_adapter"]
    assert len(calls) == controller.OFFLINE_NETWORK_MAX_ATTEMPTS
    assert len(set(calls)) == len(calls)
    assert result["attempt_limit_reached"] is True
    assert result["stop_reason_code"] == "maximum_attempts_reached"
    assert result["network_recovered"] is False
    assert "manual intervention is required" in result["message"]


def test_offline_loop_flags_manual_review_when_attempts_are_exhausted():
    # Regression: exhausting attempts must request manual review.
    data = with_field(diagnostics("renew_ip"), "independent_connection_available", True)
    calls = []
    with patch.object(controller, "execute_auto_repair", _no_improvement_repair(calls)):
        result = controller.run_offline_network_healing_loop(data)
    assert result["attempt_limit_reached"] is True
    assert result["stop_reason_code"] == "maximum_attempts_reached"
    assert result["network_recovered"] is False
    assert result["manual_review_required"] is True


def test_online_loop_flags_manual_review_when_attempts_are_exhausted():
    # Each mocked repair "works" but leaves a new problem, so the AI loop uses
    # all its attempts. Python validation still runs on every AI proposal.
    sequence = ["flush_dns", "restore_dns_server", "renew_ip"]
    after = {
        "flush_dns": diagnostics("restore_dns_server"),
        "restore_dns_server": diagnostics("renew_ip"),
        "renew_ip": diagnostics("renew_ip"),
    }
    calls = []

    def fake_repair(action, system_data, auto_heal_enabled, approval, target_device=None):
        calls.append(action)
        return {
            "status": "no_improvement", "action": action,
            "attempted": True, "action_succeeded": True,
            "step": {"step": action, "status": "done"},
            "network_after": deepcopy(after[action]),
        }

    ai_proposals = [
        {"selected_action": action, "reason": "mocked AI proposal"}
        for action in sequence[1:]
    ]
    with patch.object(controller, "check_network", return_value=diagnostics("flush_dns")), \
         patch.object(controller, "ask_ai_for_network_repair", side_effect=ai_proposals), \
         patch.object(controller, "execute_auto_repair", fake_repair):
        result = controller.run_network_healing_loop(
            first_decision={"selected_action": sequence[0], "reason": "mocked AI proposal"},
        )
    assert calls == sequence
    assert len(calls) == controller.NETWORK_MAX_REPAIR_ATTEMPTS
    assert result["attempt_limit_reached"] is True
    assert result["stop_reason_code"] == "maximum_attempts_reached"
    assert result["network_recovered"] is False
    assert result["manual_review_required"] is True


def test_offline_loop_with_unknown_evidence_executes_nothing():
    calls = []
    with patch.object(controller, "execute_auto_repair", _no_improvement_repair(calls)):
        result = controller.run_offline_network_healing_loop({"problems": ["unknown"]})
    assert calls == []
    assert result["manual_review_required"] is True
