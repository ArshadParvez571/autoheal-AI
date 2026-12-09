"""Execution-safety tests for the network repair steps and executor.

Complements test_network_dns_repair.py and test_network_action_matrix.py.
Covers gaps from the Stage 2 audit: administrator and remote-session refusals,
step-level refusals, the remote-session detector itself, verification outcomes
after execution, and rollback failures for DNS changes.

Every Windows command, DNS change and connectivity check is mocked;
network_test_safety fails the test if anything real is reached.
"""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from healing import network_repair
from healing.repair_approval import build_approval_request
from network_test_support import (
    diagnostics,
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    pinned_config,
    with_field,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")

# Captured before the fixture replaces it with a mock.
REAL_REMOTE_SESSION_CHECK = network_repair.remote_session_detected

ADMIN_OR_REMOTE_STEPS = {
    "enable_network_adapter": lambda admin: network_repair.step_enable_adapter(
        diagnostics("enable_network_adapter"), admin),
    "reconnect_wifi": lambda admin: network_repair.step_connect_wifi(
        diagnostics("reconnect_wifi")),
    "flush_dns": lambda admin: network_repair.step_flush_dns(admin),
    "restore_dns_server": lambda admin: network_repair.step_restore_dns_server(
        diagnostics("restore_dns_server"), admin),
    "switch_dns_server": lambda admin: network_repair.step_switch_dns_server(
        diagnostics("switch_dns_server"), admin),
    "renew_ip": lambda admin: network_repair.step_renew_ip(diagnostics("renew_ip"), admin),
}


def approved(action):
    request = build_approval_request(action)
    request["approved"] = True
    return request


def healthy(data):
    return with_field(with_field(with_field(data, "problems", []),
                                 "internet_reachable", True), "dns_working", True)


# ---------------------------------------------------------------------------
# Administrator and remote-session refusals (no command may run)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", ["enable_network_adapter", "flush_dns", "switch_dns_server"])
def test_privileged_steps_refuse_without_admin(action):
    with patch.object(network_repair, "run_command") as command, \
         patch.object(network_repair, "get_dns_configuration") as dns_config:
        result = ADMIN_OR_REMOTE_STEPS[action](False)
    assert result["status"] == "skipped"
    assert "administrator" in result["detail"]
    command.assert_not_called()
    dns_config.assert_not_called()


@pytest.mark.parametrize("action", [
    "enable_network_adapter", "reconnect_wifi", "restore_dns_server",
    "switch_dns_server", "renew_ip",
])
def test_connectivity_changing_steps_refuse_in_a_remote_session(action):
    with patch.object(network_repair, "remote_session_detected", return_value=True), \
         patch.object(network_repair, "run_command") as command, \
         patch.object(network_repair, "get_dns_configuration") as dns_config:
        result = ADMIN_OR_REMOTE_STEPS[action](True)
    assert result["status"] == "skipped"
    assert "remote session" in result["detail"]
    command.assert_not_called()
    dns_config.assert_not_called()


# ---------------------------------------------------------------------------
# remote_session_detected() itself
# ---------------------------------------------------------------------------

def _local_user():
    return [SimpleNamespace(terminal="console", host="")]


@pytest.mark.parametrize("env,users,expected", [
    ({"SSH_CONNECTION": "10.0.0.5 50000 10.0.0.9 22"}, _local_user(), True),
    ({"SSH_TTY": "/dev/pts/0"}, _local_user(), True),
    ({"SESSIONNAME": "RDP-Tcp#3"}, _local_user(), True),
    ({"SESSIONNAME": "Console"}, [SimpleNamespace(terminal="RDP-Tcp#1", host="")], True),
    ({"SESSIONNAME": "Console"}, [SimpleNamespace(terminal="", host="203.0.113.7")], True),
    ({"SESSIONNAME": "Console"}, [SimpleNamespace(terminal="console", host="localhost")], False),
    ({"SESSIONNAME": "Console"}, _local_user(), False),
])
def test_remote_session_detection(env, users, expected):
    with patch.dict(network_repair.os.environ, env, clear=True), \
         patch("psutil.users", return_value=users):
        assert REAL_REMOTE_SESSION_CHECK() is expected


def test_remote_session_detection_does_not_crash_when_psutil_fails():
    with patch.dict(network_repair.os.environ, {"SESSIONNAME": "Console"}, clear=True), \
         patch("psutil.users", side_effect=OSError("access denied")):
        assert REAL_REMOTE_SESSION_CHECK() is False


# ---------------------------------------------------------------------------
# Step-level refusals and Windows refusing the change
# ---------------------------------------------------------------------------

def test_wifi_radio_refused_by_windows_is_a_failure_not_success():
    with patch.object(network_repair, "run_command", return_value=(True, "DeniedByUser")):
        result = network_repair.step_wifi_radio_on(diagnostics("enable_wifi_radio"))
    assert result["status"] == "failed"


def test_hardware_disabled_wifi_radio_is_never_touched():
    data = with_field(diagnostics("enable_wifi_radio"), "wifi_radio", "Disabled")
    with patch.object(network_repair, "run_command") as command:
        result = network_repair.step_wifi_radio_on(data)
    assert result["status"] == "skipped"
    command.assert_not_called()


@pytest.mark.parametrize("profile", [None, "Home\"; calc & rem", "x|y"])
def test_reconnect_refuses_missing_or_unsafe_profile(profile):
    with pinned_config(NETWORK_WIFI_PROFILE=profile), \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.step_connect_wifi(diagnostics("reconnect_wifi"))
    assert result["status"] == "skipped"
    command.assert_not_called()


@pytest.mark.parametrize("states", [
    [{"name": "Wi-Fi", "status": "Disabled"}, {"name": "Wi-Fi", "status": "Up"}],  # ambiguous
    [{"name": "Ethernet", "status": "Disabled"}],                                  # other adapter
    [],                                                                             # unknown
])
def test_enable_adapter_refuses_ambiguous_or_unknown_state(states):
    data = with_field(diagnostics("enable_network_adapter"), "adapter_states", states)
    with patch.object(network_repair, "run_command") as command:
        result = network_repair.step_enable_adapter(data, True)
    assert result["status"] == "skipped"
    command.assert_not_called()


def test_enable_adapter_refuses_an_unsafe_configured_name():
    data = diagnostics("enable_network_adapter")
    data["adapter_states"] = [{"name": "Wi-Fi'; Remove-Item C:\\x", "status": "Disabled"}]
    with pinned_config(NETWORK_ADAPTER_NAME="Wi-Fi'; Remove-Item C:\\x"), \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.step_enable_adapter(data, True)
    assert result["status"] == "skipped"
    command.assert_not_called()


def test_composite_heal_network_is_always_blocked():
    with patch.object(network_repair, "check_network") as check:
        result = network_repair.heal_network({"network": diagnostics("renew_ip")})
    assert result["status"] == "blocked"
    check.assert_not_called()


# ---------------------------------------------------------------------------
# Executor verification: command success is not recovery
# ---------------------------------------------------------------------------

def _execute(action, before, after, step_status):
    step = {"step": action, "status": step_status}
    step_name = {"flush_dns": "step_flush_dns", "renew_ip": "step_renew_ip"}[action]
    with patch.object(network_repair, "check_network", side_effect=[before, after]), \
         patch.object(network_repair, "wait_for_recovery", return_value=after) as wait, \
         patch.object(network_repair, step_name, return_value=step):
        result = network_repair.execute_network_repair_action(action, approval=approved(action))
    return result, wait


def test_successful_command_without_recovery_is_reported_as_no_improvement():
    before = diagnostics("renew_ip")
    result, _ = _execute("renew_ip", before, deepcopy(before), "done")
    assert result["status"] == "no_improvement"
    assert result["action_succeeded"] is True
    assert result["network_recovered"] is False
    assert result["final_network_healthy"] is False
    assert result["verification_result"] == "problems_remain"


def test_partial_recovery_is_reported_as_improved_not_recovered():
    before = diagnostics("renew_ip")
    after = with_field(before, "internet_reachable", True)
    after["problems"] = ["DNS resolution failing"]
    before["problems"] = ["No internet connectivity", "DNS resolution failing"]
    result, _ = _execute("renew_ip", before, after, "done")
    assert result["status"] == "improved"
    assert result["network_recovered"] is False


def test_skipped_step_is_not_reported_as_an_attempt():
    before = diagnostics("renew_ip")
    result, wait = _execute("renew_ip", before, deepcopy(before), "skipped")
    assert result["status"] == "skipped"
    assert result["attempted"] is False
    assert result["action_succeeded"] is False
    wait.assert_not_called()


@pytest.mark.parametrize("action,expected_wait", [("flush_dns", 4), ("renew_ip", 25)])
def test_verification_waits_for_recovery_after_a_successful_command(action, expected_wait):
    before = diagnostics(action)
    with pinned_config(NETWORK_QUICK_WAIT_SECONDS=4, NETWORK_RECOVERY_WAIT_SECONDS=25):
        result, wait = _execute(action, before, healthy(before), "done")
    wait.assert_called_once_with(expected_wait)
    assert result["status"] == "recovered"


def test_already_healthy_network_runs_no_repair():
    data = healthy(diagnostics("renew_ip"))
    with patch.object(network_repair, "check_network", return_value=data), \
         patch.object(network_repair, "step_renew_ip") as step:
        result = network_repair.execute_network_repair_action("renew_ip", approval=approved("renew_ip"))
    assert result["status"] == "skipped"
    assert result["attempted"] is False
    step.assert_not_called()


# ---------------------------------------------------------------------------
# DNS rollback failures
# ---------------------------------------------------------------------------

MANUAL_DNS = {"adapter": "Wi-Fi", "servers": ["192.0.2.53"], "dns_managed_by_dhcp": False}


def test_restore_dns_makes_no_change_if_previous_settings_cannot_be_saved():
    with patch.object(network_repair, "get_dns_configuration", return_value=None), \
         patch.object(network_repair, "run_command") as command:
        result = network_repair.step_restore_dns_server(diagnostics("restore_dns_server"), True)
    assert result["status"] == "failed"
    assert result["dns_configuration_changed"] is False
    command.assert_not_called()


def test_restore_dns_reports_unverified_rollback_honestly():
    applied = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": True,
               "configured_server_reachable": False}
    with patch.object(network_repair, "get_dns_configuration", side_effect=[MANUAL_DNS, applied]), \
         patch.object(network_repair, "run_command", return_value=(True, "")), \
         patch.object(network_repair, "set_adapter_ipv4_dns", return_value=(False, "access denied")):
        result = network_repair.step_restore_dns_server(diagnostics("restore_dns_server"), True)
    assert result["status"] == "failed"
    assert result["rollback_attempted"] is True
    assert result["rollback_verified"] is False
    assert result["dns_configuration_changed"] is None  # state unknown, never "False"
    assert "could not be verified" in result["detail"]


def test_switch_dns_reports_failed_rollback_and_restores_dhcp_source():
    previous = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": True}
    applied = {"adapter": "Wi-Fi", "servers": ["1.1.1.1", "1.0.0.1"], "dns_managed_by_dhcp": False}
    with patch.object(network_repair, "get_dns_configuration", side_effect=[previous, applied]), \
         patch.object(network_repair, "set_adapter_ipv4_dns",
                      side_effect=[(True, "applied"), (False, "access denied")]) as set_dns, \
         patch.object(network_repair, "dns_probe", return_value=False):
        result = network_repair.step_switch_dns_server(diagnostics("switch_dns_server"), True)
    assert result["status"] == "failed"
    assert result["rollback_attempted"] is True
    assert result["rollback_verified"] is False
    assert result["dns_configuration_changed"] is None
    assert "Rollback failed" in result["detail"]
    # Previous DNS came from DHCP, so rollback must restore DHCP (empty list).
    assert set_dns.call_args_list[1].args == ("Wi-Fi", [])


def test_switch_dns_makes_no_change_when_previous_dhcp_state_is_unknown():
    previous = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": None}
    with patch.object(network_repair, "get_dns_configuration", return_value=previous), \
         patch.object(network_repair, "set_adapter_ipv4_dns") as set_dns:
        result = network_repair.step_switch_dns_server(diagnostics("switch_dns_server"), True)
    assert result["status"] == "failed"
    set_dns.assert_not_called()
