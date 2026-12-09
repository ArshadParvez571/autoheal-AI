"""Isolated decision and dispatch tests for all network repair actions.

All diagnostics are synthetic. Windows commands, repair steps, and connectivity
checks are mocked so this suite cannot change the host network configuration.
"""

from copy import deepcopy
from unittest.mock import patch

import pytest

from agent import agent_controller as controller
from healing import network_repair
from healing.repair_approval import build_approval_request


ACTION_STEPS = {
    "enable_wifi_radio": "step_wifi_radio_on",
    "enable_network_adapter": "step_enable_adapter",
    "reconnect_wifi": "step_connect_wifi",
    "flush_dns": "step_flush_dns",
    "restore_dns_server": "step_restore_dns_server",
    "switch_dns_server": "step_switch_dns_server",
    "renew_ip": "step_renew_ip",
    "restart_network_adapter": "step_restart_adapter",
}


def diagnostics(action):
    """Return synthetic monitor output satisfying one action's validator."""
    data = {
        "internet_reachable": True,
        "dns_working": True,
        "packet_loss_pct": 0,
        "problems": ["synthetic test problem"],
        "wifi_radio": "On",
        "adapter_states": [{"name": "Wi-Fi", "status": "Up"}],
        "active_adapters": [{"name": "Wi-Fi", "physical": True,
                             "virtual": False}],
        "target_adapter": {"name": "Wi-Fi", "status": "Up", "unique": True,
                           "active": True, "physical": True,
                           "dhcp_enabled": True, "ipv4_addresses": ["192.0.2.10"],
                           "ipv4_apipa_addresses": [], "has_usable_ipv4": True,
                           "internet_reachable": True, "packet_loss_pct": 0,
                           "default_gateways": ["192.0.2.1"]},
        "independent_connection_available": True,
        "dns_configuration": {
            "adapter": "Wi-Fi", "servers": ["192.0.2.53"],
            "configured_server_reachable": True,
            "dns_managed_by_dhcp": False,
            "configured_dns_matches_fallback": False,
        },
    }
    if action == "enable_wifi_radio":
        data.update(wifi_radio="Off", internet_reachable=False, dns_working=False)
    elif action == "enable_network_adapter":
        data.update(internet_reachable=False, dns_working=False,
                    adapter_states=[{"name": "Wi-Fi", "status": "Disabled"}])
    elif action == "reconnect_wifi":
        data.update(internet_reachable=False, dns_working=False,
                    adapter_states=[{"name": "Wi-Fi", "status": "Disconnected"}])
    elif action == "flush_dns":
        data.update(dns_working=False)
    elif action in {"restore_dns_server", "switch_dns_server"}:
        data.update(dns_working=False)
        data["dns_configuration"]["configured_server_reachable"] = False
        if action == "switch_dns_server":
            data["dns_configuration"]["dns_managed_by_dhcp"] = True
    elif action == "renew_ip":
        data.update(internet_reachable=False, dns_working=False)
        data["target_adapter"]["has_usable_ipv4"] = False
        data["target_adapter"]["internet_reachable"] = False
    elif action == "restart_network_adapter":
        data.update(internet_reachable=False, dns_working=False)
        data["target_adapter"]["dhcp_enabled"] = False
        data["target_adapter"]["internet_reachable"] = False
        data["target_adapter"]["packet_loss_pct"] = 100
    return data


def investigation(data):
    return [{"tool": "analyze_network", "result": {
        "status": "completed", "result": data,
    }}]


def approved(action):
    # reconnect_wifi approvals are bound to the exact Wi-Fi network.
    request = build_approval_request(
        action, target_device="TestProfile" if action == "reconnect_wifi" else None
    )
    request["approved"] = True
    return request


@pytest.mark.parametrize("action", ACTION_STEPS)
def test_python_validator_accepts_each_actions_distinct_diagnostics(action):
    config_patches = [
        patch.object(controller, "NETWORK_ALLOW_DNS_RESTORE", True),
        patch.object(controller, "NETWORK_ALLOW_DNS_SWITCH", True),
        patch.object(network_repair, "NETWORK_WIFI_PROFILE", "TestProfile"),
        patch.object(controller, "is_admin", return_value=True),
    ]
    with config_patches[0], config_patches[1], config_patches[2], config_patches[3]:
        result = controller.validate_decision(
            {"selected_action": action}, {"issues": ["Network Issue"]},
            investigation(diagnostics(action)),
        )
    assert result["selected_action"] == action


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(dns_working=True),
    lambda d: d.update(internet_reachable=False),
    lambda d: d["dns_configuration"].update(servers=[]),
    lambda d: d["dns_configuration"].update(configured_server_reachable=True),
])
def test_restore_validator_rejects_each_missing_diagnostic(mutation):
    data = diagnostics("restore_dns_server")
    mutation(data)
    with patch.object(controller, "NETWORK_ALLOW_DNS_RESTORE", True):
        result = controller.validate_decision(
            {"selected_action": "restore_dns_server"},
            {"issues": ["Network Issue"]}, investigation(data),
        )
    assert result["selected_action"] == "manual_review"


def test_restore_validator_rejects_when_feature_is_disabled():
    with patch.object(controller, "NETWORK_ALLOW_DNS_RESTORE", False):
        result = controller.validate_decision(
            {"selected_action": "restore_dns_server"},
            {"issues": ["Network Issue"]},
            investigation(diagnostics("restore_dns_server")),
        )
    assert result["selected_action"] == "manual_review"


@pytest.mark.parametrize("action", ACTION_STEPS)
def test_validator_rejects_action_when_its_diagnostic_gate_is_not_met(action):
    data = diagnostics(action)
    if action == "enable_wifi_radio":
        data["wifi_radio"] = "On"
    elif action == "enable_network_adapter":
        data["adapter_states"][0]["status"] = "Up"
    elif action == "reconnect_wifi":
        data["adapter_states"][0]["status"] = "Up"
    elif action == "flush_dns":
        data["dns_configuration"]["configured_server_reachable"] = False
    elif action in {"restore_dns_server", "switch_dns_server"}:
        data["internet_reachable"] = False
    elif action == "renew_ip":
        data["internet_reachable"] = True
    elif action == "restart_network_adapter":
        data.update(internet_reachable=True, packet_loss_pct=0)
        data["target_adapter"].update(internet_reachable=True, packet_loss_pct=0)
    with patch.object(network_repair, "NETWORK_WIFI_PROFILE", "TestProfile"):
        result = controller.validate_decision(
            {"selected_action": action}, {"issues": ["Network Issue"]},
            investigation(data),
        )
    assert result["selected_action"] == "manual_review"


@pytest.mark.parametrize("action,expected", [
    ("enable_wifi_radio", "enable_wifi_radio"),
    ("enable_network_adapter", "enable_network_adapter"),
    ("reconnect_wifi", "reconnect_wifi"),
    ("flush_dns", "flush_dns"),
    ("restore_dns_server", "restore_dns_server"),
    ("switch_dns_server", "switch_dns_server"),
    ("renew_ip", "renew_ip"),
    ("restart_network_adapter", "restart_network_adapter"),
])
def test_local_fallback_selects_only_supported_unambiguous_actions(action, expected):
    data = diagnostics(action)
    with patch.object(controller, "is_admin", return_value=True), \
         patch.object(network_repair, "NETWORK_WIFI_PROFILE", "TestProfile"):
        assert controller.select_local_network_action(data) == expected


@pytest.mark.parametrize("action", ACTION_STEPS)
def test_executor_requires_exact_action_approval_before_diagnostics_or_dispatch(action):
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, ACTION_STEPS[action]) as step:
        result = network_repair.execute_network_repair_action(action)
    assert result["status"] == "awaiting_approval"
    check.assert_not_called()
    step.assert_not_called()


@pytest.mark.parametrize("action", ACTION_STEPS)
@pytest.mark.parametrize("step_status,expected", [
    ("done", "recovered"), ("failed", "failed"),
])
def test_executor_dispatches_approved_action_and_verifies_network(
    action, step_status, expected
):
    before = diagnostics(action)
    after = deepcopy(before)
    if step_status == "done":
        after.update(internet_reachable=True, dns_working=True, problems=[])
    step = {"step": action, "status": step_status}
    with patch.object(network_repair, "check_network", side_effect=[before, after]), \
         patch.object(network_repair, "is_admin", return_value=True), \
         patch.object(network_repair, "wait_for_recovery", return_value=after) as wait, \
         patch.object(network_repair, "NETWORK_WIFI_PROFILE", "TestProfile"), \
         patch.object(network_repair, ACTION_STEPS[action], return_value=step) as run_step:
        result = network_repair.execute_network_repair_action(
            action, approval=approved(action),
            target_network="TestProfile" if action == "reconnect_wifi" else None,
        )
    run_step.assert_called_once()
    assert result["status"] == expected
    assert result["verification_performed"] is True
    assert result["network_recovered"] is (step_status == "done")
    if step_status == "done":
        wait.assert_called_once()
    else:
        wait.assert_not_called()


def test_wrong_action_approval_cannot_dispatch_network_repair():
    with patch.object(network_repair, "check_network") as check, \
         patch.object(network_repair, "step_flush_dns") as step:
        result = network_repair.execute_network_repair_action(
            "flush_dns", approval=approved("restore_dns_server"),
        )
    assert result["status"] == "awaiting_approval"
    check.assert_not_called()
    step.assert_not_called()


def test_wifi_radio_operation_uses_mocked_windows_radio_api():
    data = diagnostics("enable_wifi_radio")
    with patch.object(network_repair, "run_command", return_value=(True, "Allowed")) as command:
        result = network_repair.step_wifi_radio_on(data)
    assert result["status"] == "done"
    args = command.call_args.args[0]
    assert args[0] == "powershell.exe"
    assert "SetStateAsync" in args[-1]


def test_enable_adapter_operation_is_scoped_to_configured_adapter():
    data = diagnostics("enable_network_adapter")
    with patch.object(network_repair, "configured_adapter_status", return_value="Disabled"), \
         patch.object(network_repair, "remote_session_detected", return_value=False), \
         patch.object(network_repair, "run_command", return_value=(True, "enabled")) as command:
        result = network_repair.step_enable_adapter(data, True)
    assert result["status"] == "done"
    args = command.call_args.args[0]
    assert args[0] == "powershell.exe"
    assert "Enable-NetAdapter -Name 'Wi-Fi'" in args[-1]


def test_reconnect_operation_uses_configured_saved_profile():
    data = diagnostics("reconnect_wifi")
    with patch.object(network_repair, "NETWORK_WIFI_PROFILE", "TestProfile"), \
         patch.object(network_repair, "configured_adapter_status", return_value="Disconnected"), \
         patch.object(network_repair, "remote_session_detected", return_value=False), \
         patch.object(network_repair, "run_command", return_value=(True, "connected")) as command:
        result = network_repair.step_connect_wifi(data)
    assert result["status"] == "done"
    command.assert_called_once_with(
        ["netsh", "wlan", "connect", "name=TestProfile", "interface=Wi-Fi"], 30,
    )


def test_flush_dns_operation_uses_mocked_ipconfig_command():
    with patch.object(network_repair, "run_command", return_value=(True, "flushed")) as command:
        result = network_repair.step_flush_dns(admin=True)
    assert result["status"] == "done"
    command.assert_called_once_with(["ipconfig", "/flushdns"], 20)

