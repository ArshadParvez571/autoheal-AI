"""The dashboard and the AI validator share one OS finding -> tool mapping.

The dashboard collects evidence with these tools; the validator accepts only
citations from these tools. All investigations are mocked; nothing real runs.
"""

from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard import os_repairs
from diagnosis import os_investigation_tools
from diagnosis.os_investigation_tools import OS_FINDING_INVESTIGATION_TOOLS, os_investigation_tools_for


READ_ONLY_TOOLS = agent_controller.OS_INVESTIGATION_TOOLS | {"preview_temp_cleanup", "analyze_network"}
CATEGORIES = sorted(OS_FINDING_INVESTIGATION_TOOLS)


def finding(category, target="X", **extra):
    return {"category": category, "target": target, "status": "s", "issue": f"{category} issue", **extra}


def dashboard_tools(item, proposal=None):
    """Tools the dashboard actually runs for one finding (execution mocked)."""
    def fake(tool_name, arguments=None, health_report=None):
        return {"status": "completed", "tool": tool_name, "result": {}}

    with patch.object(agent_controller, "execute_investigation", side_effect=fake):
        entries = os_repairs.collect_os_finding_investigations({"report": {}}, item, proposal)
    return [entry["tool"] for entry in entries]


def manual_review_citing(item, tool):
    """A manual_review decision citing one tool, run through the real validator."""
    decision = {
        "issue_id": agent_controller._os_finding_id(item), "diagnosis": "d",
        "supporting_evidence": [{"tool": tool, "path": "/value"}],
        "possible_causes": [], "unknowns": [], "repair_required": False,
        "selected_action": "manual_review", "target": {}, "parameters": {},
        "reason": "r", "confidence": "medium",
        "manual_review": {"required": True, "recommendation": "check"},
    }
    investigations = [{"tool": tool, "result": {"status": "completed", "tool": tool,
                                                "result": {"value": 1}}}]
    return agent_controller.validate_os_decision(decision, {"os_findings": [item]}, investigations)


def citation_accepted(item, tool):
    return manual_review_citing(item, tool)["supporting_evidence"] != []


# ---------------------------------------------------------------------------
# One source of truth
# ---------------------------------------------------------------------------

def test_dashboard_and_validator_use_the_same_mapping_object():
    assert os_repairs.OS_FINDING_INVESTIGATION_TOOLS is OS_FINDING_INVESTIGATION_TOOLS
    assert agent_controller._OS_EVIDENCE_TOOLS is OS_FINDING_INVESTIGATION_TOOLS
    assert os_repairs.os_investigation_tools_for is os_investigation_tools_for
    assert agent_controller.os_investigation_tools_for is os_investigation_tools_for


def test_mapping_lists_only_existing_read_only_tools():
    mapped = {tool for tools in OS_FINDING_INVESTIGATION_TOOLS.values() for tool in tools}
    assert mapped <= READ_ONLY_TOOLS


def test_every_dashboard_os_category_is_mapped():
    scan_categories = {"Windows service", "Windows Update", "Disk & Restore Health", "Disk cleanup",
                       "Device", "Event log", "TPM & BitLocker", "Restart", "Restart & Crash",
                       "Windows activation"}
    assert scan_categories <= set(OS_FINDING_INVESTIGATION_TOOLS)


@pytest.mark.parametrize("category,expected", [
    ("TPM & BitLocker", ("investigate_os_event_logs",)),
    ("Restart", ("investigate_os_event_logs",)),
    ("Restart & Crash", ("investigate_os_event_logs",)),
    ("Windows activation", ()),
    ("Event log", ("investigate_os_event_logs", "investigate_windows_services")),
])
def test_expected_mappings(category, expected):
    assert os_investigation_tools_for(finding(category)) == expected


def test_windows_update_service_gets_update_evidence_only_for_wuauserv():
    assert os_investigation_tools_for(finding("Windows service", "wuauserv")) == (
        "investigate_windows_services", "investigate_windows_updates")
    assert os_investigation_tools_for(finding("Windows service", "BITS")) == (
        "investigate_windows_services",)


@pytest.mark.parametrize("value", [None, {}, {"category": "Unknown thing"}, "Device"])
def test_unknown_or_invalid_findings_get_no_tools(value):
    assert os_investigation_tools_for(value) == ()


def test_shared_mapping_cannot_be_mutated_per_category():
    assert all(isinstance(tools, tuple) for tools in OS_FINDING_INVESTIGATION_TOOLS.values())


# ---------------------------------------------------------------------------
# Both components behave consistently
# ---------------------------------------------------------------------------

def _findings_for_each_category():
    items = [finding(category) for category in CATEGORIES]
    items.append(finding("Windows service", "wuauserv"))
    return items


@pytest.mark.parametrize("item", _findings_for_each_category(),
                         ids=lambda item: f"{item['category']}:{item['target']}")
def test_dashboard_collects_exactly_what_the_validator_accepts(item):
    collected = dashboard_tools(item, proposal={"evidence": {"file_count": 1}})
    accepted = [tool for tool in sorted(READ_ONLY_TOOLS) if citation_accepted(item, tool)]
    assert sorted(collected) == accepted
    assert tuple(collected) == os_investigation_tools_for(item)


@pytest.mark.parametrize("category", ["TPM & BitLocker", "Restart", "Restart & Crash"])
def test_event_log_evidence_is_now_citable_for_security_and_restart(category):
    assert citation_accepted(finding(category), "investigate_os_event_logs")
    assert not citation_accepted(finding(category), "investigate_windows_services")


def test_activation_accepts_no_tool_citation_and_collects_nothing():
    item = finding("Windows activation", "Windows licensing")
    assert dashboard_tools(item) == []
    for tool in READ_ONLY_TOOLS:
        result = manual_review_citing(item, tool)
        assert result["selected_action"] == "manual_review"
        assert result["supporting_evidence"] == []
        assert "issue-incompatible" in result["reason"]


def test_event_log_finding_collects_service_evidence_for_the_validator():
    assert dashboard_tools(finding("Event log")) == [
        "investigate_os_event_logs", "investigate_windows_services"]


# ---------------------------------------------------------------------------
# Existing safety checks are unchanged
# ---------------------------------------------------------------------------

def test_cited_tool_must_still_have_been_collected():
    item = finding("Device")
    decision = manual_review_citing(item, "investigate_hardware_devices")
    assert decision["supporting_evidence"]
    missing = {
        "issue_id": agent_controller._os_finding_id(item), "diagnosis": "d",
        "supporting_evidence": [{"tool": "investigate_hardware_devices", "path": "/value"}],
        "possible_causes": [], "unknowns": [], "repair_required": False,
        "selected_action": "manual_review", "target": {}, "parameters": {},
        "reason": "r", "confidence": "medium",
        "manual_review": {"required": True, "recommendation": "check"},
    }
    result = agent_controller.validate_os_decision(missing, {"os_findings": [item]}, [])
    assert result["supporting_evidence"] == []
    assert "issue-incompatible" in result["reason"]


def test_mapped_category_without_repair_policy_still_cannot_repair():
    item = finding("TPM & BitLocker")
    decision = {
        "issue_id": agent_controller._os_finding_id(item), "diagnosis": "d",
        "supporting_evidence": [{"tool": "investigate_os_event_logs", "path": "/value"}],
        "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "target": {"service_name": "X"},
        "parameters": {}, "reason": "r", "confidence": "high",
        "manual_review": {"required": False, "recommendation": ""},
    }
    investigations = [{"tool": "investigate_os_event_logs", "result": {
        "status": "completed", "tool": "investigate_os_event_logs", "result": {"value": 1}}}]
    result = agent_controller.validate_os_decision(decision, {"os_findings": [item]}, investigations)
    assert result["selected_action"] == "manual_review"


def test_temp_cleanup_preview_reuse_is_unchanged():
    preview = {"file_count": 3}
    with patch.object(agent_controller, "execute_investigation") as run:
        [entry] = os_repairs.collect_os_finding_investigations(
            {"report": {}}, finding("Disk cleanup"), {"evidence": preview})
    run.assert_not_called()
    assert entry == {"tool": "preview_temp_cleanup",
                     "result": {"status": "completed", "tool": "preview_temp_cleanup", "result": preview}}


def test_module_has_no_execution_imports():
    source = open(os_investigation_tools.__file__, encoding="utf-8").read()
    assert "import " not in source        # pure data + lookup; cannot run anything
