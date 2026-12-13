"""Phase 1: the Repair Capability Registry matches the code that exists today.

These tests fail if any existing allowlist, approval binding or executor gate
drifts away from the registry. Nothing here executes a repair: every call is
made without approval, and subprocess is blocked.
"""

import importlib
import subprocess
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from agent.investigation_registry import INVESTIGATION_TOOLS, get_investigation_tool, tools_for_domain
from diagnosis.os_investigation_tools import OS_FINDING_INVESTIGATION_TOOLS
from healing import auto_repair, network_repair, repair_registry
from healing.repair_approval import ACTION_ISSUES, build_approval_request
from healing.repair_registry import (
    REPAIR_CAPABILITIES, capabilities_for_domain, describe_for_ai, get_capability,
    is_registered_repair,
)


ACTIONS = sorted(REPAIR_CAPABILITIES)


@pytest.fixture(autouse=True)
def no_commands():
    with patch.object(subprocess, "run", side_effect=AssertionError("no command may run")), \
         patch.object(subprocess, "Popen", side_effect=AssertionError("no command may run")):
        yield


# ---------------------------------------------------------------------------
# Registry matches every existing allowlist
# ---------------------------------------------------------------------------

def test_registry_matches_the_approval_allowlist():
    assert set(REPAIR_CAPABILITIES) == set(ACTION_ISSUES)


def test_registry_issue_labels_match_approval_identity():
    for action, capability in REPAIR_CAPABILITIES.items():
        assert capability.issue == ACTION_ISSUES[action], action


def test_network_domain_matches_the_network_allowlist():
    network = {c.action for c in capabilities_for_domain("network")}
    assert network == agent_controller.NETWORK_REPAIR_ACTIONS


def test_os_and_network_capabilities_are_known_to_the_os_validator():
    os_side = {c.action for c in capabilities_for_domain("os")}
    assert os_side <= agent_controller.OS_DECISION_ACTIONS


def test_console_action_issue_map_agrees_with_registry():
    for action, issue in agent_controller.ACTION_ISSUE.items():
        if action == "network_heal":       # disabled composite, deliberately unregistered
            continue
        assert get_capability(action).issue == issue


def test_disabled_composite_network_repair_is_not_registered():
    assert not is_registered_repair("network_heal")
    assert auto_repair.execute_auto_repair("network_heal", {}, approval=None)["status"] == "blocked"


# ---------------------------------------------------------------------------
# Execution gate: every registered repair stops without exact approval
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", ACTIONS)
def test_every_registered_repair_requires_exact_approval(action):
    result = auto_repair.execute_auto_repair(
        action, {"ram": 99, "cpu": 99}, auto_heal_enabled=True, target_pid=1234,
        target_process="target.exe", target_device="target-device", approval=None)
    assert result["status"] == "awaiting_approval"
    assert result["approval_request"]["approved"] is False


@pytest.mark.parametrize("action", ACTIONS)
def test_unregistered_lookalike_actions_are_never_executable(action):
    fake = action + "_now"
    assert not is_registered_repair(fake)
    assert build_approval_request(fake) is None


# ---------------------------------------------------------------------------
# Target binding matches repair_approval.py
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", ACTIONS)
def test_target_kind_matches_approval_binding(action):
    kind = get_capability(action).target_kind
    request = build_approval_request(action, target_pid=10, target_process="t.exe", target_device="dev")
    if kind == repair_registry.TARGET_SERVICE:
        assert request["service_name"] == "t.exe"
    elif kind == repair_registry.TARGET_DEVICE:
        assert request["target_device"] == "dev"
    elif kind == repair_registry.TARGET_WIFI_NETWORK:
        assert request["target_network"] == "dev"
    else:
        assert "service_name" not in request and "target_device" not in request
        assert "target_network" not in request


# ---------------------------------------------------------------------------
# Safety invariants of every entry
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", ACTIONS)
def test_every_capability_is_approval_gated_and_parameter_free(action):
    capability = get_capability(action)
    assert capability.requires_approval is True
    assert capability.parameters == ()
    assert capability.domain in repair_registry.DOMAINS
    assert capability.risk_level in {"low", "medium", "high"}
    assert capability.verification and capability.eligibility and capability.side_effects


@pytest.mark.parametrize("action", ACTIONS)
def test_executor_names_point_at_existing_functions(action):
    module_name, function_name = get_capability(action).executor.rsplit(".", 1)
    assert callable(getattr(importlib.import_module(module_name), function_name))


@pytest.mark.parametrize("action", ACTIONS)
def test_config_switches_exist(action):
    for switch in get_capability(action).config_switches:
        assert hasattr(config, switch), switch


def test_os_repairs_require_administrator():
    assert all(c.requires_admin for c in capabilities_for_domain("os"))


def test_admin_flag_matches_flush_dns_behaviour():
    assert get_capability("flush_dns").requires_admin is True
    assert network_repair.step_flush_dns(admin=False)["status"] == "skipped"   # no command without admin


def test_restart_network_adapter_is_marked_high_risk():
    assert get_capability("restart_network_adapter").risk_level == "high"


def test_registry_is_immutable():
    with pytest.raises(TypeError):
        REPAIR_CAPABILITIES["new_repair"] = None
    with pytest.raises(FrozenInstanceError):
        get_capability("flush_dns").requires_approval = False


@pytest.mark.parametrize("value", [None, "", "FLUSH_DNS", 5, ["flush_dns"]])
def test_lookup_fails_closed(value):
    assert get_capability(value) is None


# Registered Windows OS repairs: the 2 originals plus each implemented extended repair.
OS_ACTIONS = {"start_windows_service", "rescan_windows_device",
              "reset_windows_update_components", "repair_component_store",
              "repair_system_files", "reinstall_device_driver", "enable_windows_device",
              "repair_disk_volume", "create_restore_point", "restore_service_startup_type",
              "reset_winsock", "repair_wmi_repository"}


def test_ai_description_hides_executors_and_covers_every_repair():
    described = describe_for_ai()
    assert {item["action"] for item in described} == set(REPAIR_CAPABILITIES)
    assert all("executor" not in item and "eligibility" not in item for item in described)
    assert {item["action"] for item in describe_for_ai({"os"})} == OS_ACTIONS


def test_registry_module_cannot_execute_anything():
    source = open(repair_registry.__file__, encoding="utf-8").read()
    for forbidden in ("import subprocess", "import os", "import healing", "from healing", "exec(", "eval("):
        assert forbidden not in source


# ---------------------------------------------------------------------------
# Investigation tool registry
# ---------------------------------------------------------------------------

def test_investigation_registry_matches_the_ai_tool_schema():
    schema_names = {tool["function"]["name"] for tool in agent_controller.REPAIR_TOOLS}
    assert set(INVESTIGATION_TOOLS) == schema_names


def test_investigation_registry_covers_os_tools_and_shared_map():
    os_names = {tool.name for tool in tools_for_domain("os")}
    assert agent_controller.OS_INVESTIGATION_TOOLS <= os_names
    mapped = {name for names in OS_FINDING_INVESTIGATION_TOOLS.values() for name in names}
    assert mapped <= set(INVESTIGATION_TOOLS)


def test_investigation_tools_are_read_only_and_take_no_arguments():
    for tool in INVESTIGATION_TOOLS.values():
        assert tool.read_only is True and tool.accepts_arguments is False
    for tool in agent_controller.REPAIR_TOOLS:
        assert tool["function"]["parameters"].get("properties") == {}


def test_os_investigation_rejects_arguments():
    result = agent_controller.execute_investigation(
        "investigate_windows_services", arguments={"service": "BITS"}, health_report={})
    assert result["status"] == "rejected"


def test_unknown_investigation_tool_is_rejected():
    assert get_investigation_tool("run_powershell") is None
    assert agent_controller.execute_investigation("run_powershell")["status"] == "rejected"


# ---------------------------------------------------------------------------
# Phase 2: existing allowlists are derived from the registry (no copies)
# ---------------------------------------------------------------------------

from dashboard import approval_dispatch                          # noqa: E402
from healing import repair_approval                              # noqa: E402
from healing.repair_registry import actions_for_domains, issue_map  # noqa: E402

NETWORK = {"enable_wifi_radio", "enable_network_adapter", "reconnect_wifi", "flush_dns",
           "restore_dns_server", "switch_dns_server", "renew_ip", "restart_network_adapter"}
NON_OS = NETWORK | {"reduce_process_priority", "enable_efficiency_mode", "close_approved_brave",
                    "close_approved_app", "restart_approved_app", "temp_cleanup",
                    "disable_startup_app", "disable_background_app", "apply_browser_memory_settings"}


def test_all_network_allowlists_are_the_registry_set():
    for value in (agent_controller.NETWORK_REPAIR_ACTIONS, network_repair.NETWORK_REPAIR_ACTIONS,
                  approval_dispatch.NETWORK_ACTIONS):
        assert value == NETWORK == actions_for_domains("network")
        assert isinstance(value, frozenset)            # cannot be extended at runtime


APP_ACTIONS = {"close_not_responding_app", "end_not_responding_app"}
# Undo and startup/service management: offered only by their dashboard sections.
WORKLOAD_ACTIONS = {"disable_efficiency_mode", "enable_startup_app",
                    "restart_high_cpu_service", "restart_leaking_app", "restart_runaway_app",
                    "allow_background_app", "disable_scheduled_task",
                    "enable_scheduled_task", "clean_app_cache", "undo_browser_memory_settings"}


def test_approval_issue_map_is_the_registry_map():
    assert repair_approval.ACTION_ISSUES == issue_map()
    assert set(repair_approval.ACTION_ISSUES) == NON_OS | OS_ACTIONS | APP_ACTIONS | WORKLOAD_ACTIONS


@pytest.mark.parametrize("action", sorted(APP_ACTIONS | WORKLOAD_ACTIONS))
def test_not_responding_repairs_cannot_be_chosen_by_the_ai_validators(action):
    decision = agent_controller.validate_decision(
        {"issue": "App Not Responding", "selected_action": action, "target_pid": 1234,
         "target_process": "notepad.exe", "reason": "r"}, {"issues": []}, [])
    assert decision["selected_action"] == "manual_review"


def test_console_issue_map_is_registry_plus_disabled_composite():
    expected = {**issue_map("cpu", "ram", "network", "disk"), "network_heal": "Network Issue"}
    assert agent_controller.ACTION_ISSUE == expected
    assert set(agent_controller.ACTION_ISSUE) == NON_OS | {"network_heal"}


def test_os_repairs_are_still_excluded_from_the_cpu_ram_network_validator():
    for action in sorted(OS_ACTIONS):
        decision = agent_controller.validate_decision(
            {"issue": "X", "selected_action": action, "reason": "r"}, {"issues": []}, [])
        assert decision["selected_action"] == "manual_review"
        assert "unsupported" in decision["reason"].lower()


@pytest.mark.parametrize("action", sorted(NON_OS))
def test_cpu_ram_network_validator_still_recognises_each_registered_action(action):
    decision = agent_controller.validate_decision(
        {"issue": "X", "selected_action": action, "reason": "r"}, {"issues": []}, [])
    assert "unsupported action" not in str(decision.get("reason", "")).lower()


def test_unregistered_action_is_unsupported_everywhere():
    assert "run_powershell" not in repair_approval.ACTION_ISSUES
    assert auto_repair.execute_auto_repair("run_powershell", {}, approval=None).get("status") != "completed"
    decision = agent_controller.validate_decision(
        {"issue": "X", "selected_action": "run_powershell", "reason": "r"}, {"issues": []}, [])
    assert decision["selected_action"] == "manual_review"


def test_no_hardcoded_action_lists_remain_in_migrated_modules():
    import inspect
    for module in (repair_approval, approval_dispatch):
        assert '"renew_ip"' not in inspect.getsource(module), module.__name__
    assert 'NETWORK_REPAIR_ACTIONS = actions_for_domains("network")' in inspect.getsource(network_repair)
    # The router body lives in _execute_auto_repair_checked (execute_auto_repair adds the
    # read-only and machine-lock checks in front of it).
    gate = inspect.getsource(auto_repair._execute_auto_repair_checked)
    assert '"rescan_windows_device",\n' not in gate and "REPAIR_CAPABILITIES" in gate
