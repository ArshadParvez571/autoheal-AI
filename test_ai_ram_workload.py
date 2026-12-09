"""AI-proposable RAM workload repairs: evidence, Python validation, decision engine.

The AI is never called: decide_healing_actions is mocked. All listings are
mocked; nothing on the PC is read or changed.
"""
from unittest.mock import patch

import pytest

from agent import agent_controller, decision_engine, ram_workload
from dashboard import analysis
from healing.repair_registry import actions_for_domains, describe_for_ai, get_capability

STARTUP = {"entries": [
    {"entry_id": "HKCU:Run:Edge", "name": "Edge", "enabled": True, "protected": False,
     "running_pids": [1], "ram_mb": 314.7, "requires_admin": False},
    {"entry_id": "HKCU:Run:Small", "name": "Small", "enabled": True, "protected": False,
     "running_pids": [2], "ram_mb": 10.0},
    {"entry_id": "HKLM:Run:SecurityHealth", "name": "SecurityHealth", "enabled": True, "protected": True,
     "running_pids": [3], "ram_mb": 500.0},
    {"entry_id": "HKCU:Run:Off", "name": "Off", "enabled": False, "protected": False,
     "running_pids": [4], "ram_mb": 400.0}], "errors": []}
BACKGROUND = {"status": "completed", "apps": [
    {"family": "Microsoft.YourPhone_8wekyb3d8bbwe", "name": "Microsoft.YourPhone", "background_allowed": True,
     "protected": False, "running_pids": [5], "has_window": False, "ram_mb": 150.0, "processes": ["P.exe"]},
    {"family": "Open.App_abcdefghjkmnp", "name": "Open.App", "background_allowed": True, "protected": False,
     "running_pids": [6], "has_window": True, "ram_mb": 900.0},
    {"family": "Idle.App_abcdefghjkmnp", "name": "Idle.App", "background_allowed": True, "protected": False,
     "running_pids": [], "has_window": False, "ram_mb": 0.0}]}
BROWSERS = {"status": "completed", "browsers": [
    {"key": "edge", "label": "Microsoft Edge", "running": True, "ram_mb": 305.0, "background_only": True,
     "settings_supported": True, "settings_applied": False,
     "settings": {"BackgroundModeEnabled": {"current": None, "wanted": 0, "machine": None},
                  "StartupBoostEnabled": {"current": 1, "wanted": 0, "machine": None}}},
    {"key": "chrome", "label": "Google Chrome", "running": False, "ram_mb": 0.0, "background_only": False,
     "settings_supported": True, "settings_applied": False,
     "settings": {"BackgroundModeEnabled": {"current": None, "wanted": 0, "machine": None}}},
    {"key": "firefox", "label": "Mozilla Firefox", "running": True, "ram_mb": 800.0,
     "background_only": False, "settings_supported": False, "settings_applied": False, "settings": {}}]}


@pytest.fixture
def listings():
    with patch("healing.startup_apps.list_startup_entries", return_value=STARTUP), \
         patch("healing.background_apps.list_background_apps", return_value=BACKGROUND), \
         patch("healing.browser_memory.list_browser_memory", return_value=BROWSERS):
        yield


def evidence():
    return [{"tool": "analyze_ram_workload",
             "result": {"status": "completed", "tool": "analyze_ram_workload",
                        "result": ram_workload.analyze_ram_workload()}}]


def proposal(action, target, **extra):
    return {"issue": "High RAM Usage", "selected_action": action, "target_device": target,
            "root_cause": "Startup app holds RAM", "reason": "AI reason", **extra}


# ---- investigation (read-only) ---------------------------------------------------------

def test_investigation_lists_only_real_candidates(listings):
    result = ram_workload.analyze_ram_workload()
    assert [item["entry_id"] for item in result["startup_apps"]] == ["HKCU:Run:Edge"]
    assert [item["family"] for item in result["background_apps"]] == ["Microsoft.YourPhone_8wekyb3d8bbwe"]
    assert result["browsers"] == [{"key": "edge", "label": "Microsoft Edge", "ram_mb": 305.0,
                                   "background_only": True, "missing_settings": ["BackgroundModeEnabled"]}]
    assert result["errors"] == []


def test_investigation_survives_listing_failures():
    with patch("healing.startup_apps.list_startup_entries", side_effect=OSError("denied")), \
         patch("healing.background_apps.list_background_apps", side_effect=OSError("denied")), \
         patch("healing.browser_memory.list_browser_memory", side_effect=OSError("denied")):
        result = ram_workload.analyze_ram_workload()
    assert result["startup_apps"] == [] and len(result["errors"]) == 3


def test_tool_is_registered_and_dispatched(listings):
    assert any(tool["function"]["name"] == "analyze_ram_workload" for tool in agent_controller.REPAIR_TOOLS)
    result = agent_controller.execute_investigation("analyze_ram_workload")
    assert result["status"] == "completed" and result["result"]["startup_apps"]


def test_dashboard_ram_analysis_collects_the_workload_evidence(listings):
    with patch("agent.agent_controller.analyze_high_ram", return_value=[]):
        tools = [item["tool"] for item in analysis.investigate({"issues": []}, "RAM")]
    assert tools == ["analyze_high_ram", "analyze_ram_workload"]


# ---- Python validation -------------------------------------------------------------------

@pytest.mark.parametrize("action, target", [
    ("disable_startup_app", "HKCU:Run:Edge"),
    ("disable_background_app", "Microsoft.YourPhone_8wekyb3d8bbwe"),
    ("apply_browser_memory_settings", "edge")])
def test_validator_accepts_investigated_targets(listings, action, target):
    decision = agent_controller.validate_decision(
        proposal(action, target, target_pid=999, target_process="evil.exe"), {"ram": 90}, evidence())
    assert decision["selected_action"] == action and decision["target_device"] == target
    assert decision["target_pid"] is None and decision["target_process"] is None   # AI extras dropped
    assert decision["issue"] == "High RAM Usage" and decision["requires_approval"] is True
    assert decision["evidence"]


@pytest.mark.parametrize("action, target", [
    ("disable_startup_app", "HKCU:Run:Small"),                   # under the RAM minimum
    ("disable_startup_app", "HKLM:Run:SecurityHealth"),          # protected
    ("disable_startup_app", "HKCU:Run:Off"),                     # already off
    ("disable_background_app", "Open.App_abcdefghjkmnp"),        # has a window (in use)
    ("disable_background_app", "Idle.App_abcdefghjkmnp"),        # not running
    ("apply_browser_memory_settings", "chrome"),                 # not running
    ("apply_browser_memory_settings", "firefox"),                # no documented settings
    ("disable_startup_app", None)])
def test_validator_rejects_targets_the_investigation_did_not_offer(listings, action, target):
    decision = agent_controller.validate_decision(proposal(action, target), {"ram": 90}, evidence())
    assert decision["selected_action"] == "manual_review"


def test_validator_requires_the_investigation(listings):
    decision = agent_controller.validate_decision(
        proposal("disable_startup_app", "HKCU:Run:Edge"), {"ram": 90}, [])
    assert decision["selected_action"] == "manual_review" and "analyze_ram_workload" in decision["reason"]


def test_failed_investigation_is_not_evidence(listings):
    failed = [{"tool": "analyze_ram_workload", "result": {"status": "failed", "result": None}}]
    decision = agent_controller.validate_decision(
        proposal("disable_startup_app", "HKCU:Run:Edge"), {"ram": 90}, failed)
    assert decision["selected_action"] == "manual_review"


def test_validator_requires_high_ram(listings):
    decision = agent_controller.validate_decision(
        proposal("disable_startup_app", "HKCU:Run:Edge"), {"ram": 40}, evidence())
    assert decision["selected_action"] == "manual_review"


@pytest.mark.parametrize("undo", ["enable_startup_app", "allow_background_app", "undo_browser_memory_settings"])
def test_undo_actions_are_never_accepted_from_the_ai(listings, undo):
    decision = agent_controller.validate_decision(proposal(undo, "HKCU:Run:Edge"), {"ram": 90}, evidence())
    assert decision["selected_action"] == "manual_review"


def test_only_the_three_forward_actions_are_offered_to_the_ai():
    offered = {item["action"] for item in describe_for_ai({"cpu", "ram", "network", "disk"})}
    assert ram_workload.AI_ACTIONS <= offered
    assert not {"enable_startup_app", "allow_background_app", "undo_browser_memory_settings",
                "clean_app_cache", "disable_scheduled_task"} & offered
    for action in ram_workload.AI_ACTIONS:
        assert get_capability(action).domain == "ram" and action in actions_for_domains("ram")


def test_prompt_tells_the_ai_how_to_use_the_evidence():
    import inspect
    source = inspect.getsource(agent_controller.decide_healing_actions)
    assert "analyze_ram_workload" in source and "target_device" in source


# ---- decision engine: AI proposal -> validation -> gate -> exact approval request -------------

def test_engine_stages_an_exact_approval_for_a_valid_ai_proposal(listings):
    with patch("agent.agent_controller.decide_healing_actions",
               return_value=[proposal("disable_startup_app", "HKCU:Run:Edge")]):
        result = decision_engine.decide("console", {"issues": ["High RAM Usage"], "ram": 90}, evidence())
    entry = result["decisions"][0]
    assert entry["status"] == "awaiting_approval" and entry["decision_source"] == "ai"
    assert entry["executed"] is False
    request = entry["approval_request"]
    assert request["target_startup_entry"] == "HKCU:Run:Edge" and request.get("approved") is not True


def test_engine_blocks_an_ai_proposal_with_an_invented_target(listings):
    with patch("agent.agent_controller.decide_healing_actions",
               return_value=[proposal("disable_startup_app", "HKCU:Run:Invented")]):
        result = decision_engine.decide("console", {"issues": ["High RAM Usage"], "ram": 90}, evidence())
    entry = result["decisions"][0]
    assert entry["decision"]["selected_action"] == "manual_review" and entry["approval_request"] is None
