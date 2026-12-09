"""Regression tests for the live DNS fallback failure.

Live symptom: invalid DNS, direct IP connectivity working, OpenRouter
unreachable (APIConnectionError) -> dashboard reported that no safe local
fallback was available.

Root cause: the DNS-source query filtered Win32_NetworkAdapterConfiguration on
"Index = ifIndex". WMI "Index" is not the interface index, so no adapter
matched and dns_managed_by_dhcp was always None. With the DNS source unknown,
the fail-closed policy correctly refused both DNS repairs.

All PowerShell, DNS probes and AI calls are mocked; nothing real runs.
"""

import json
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import openai
import pytest

from agent import agent_controller as controller
from dashboard.analysis import analyze_subsystem
from monitoring import network_monitor
from network_test_support import (
    diagnostics,
    network_test_safety,  # noqa: F401  (pytest fixture, used via usefixtures)
    with_field,
)


pytestmark = pytest.mark.usefixtures("network_test_safety")


# ---------------------------------------------------------------------------
# Root cause: DNS source detection
# ---------------------------------------------------------------------------

def test_dns_source_query_matches_adapter_by_interface_index():
    query = network_monitor._dns_management_query_powershell()
    assert '-Filter "InterfaceIndex = $($adapter.ifIndex)"' in query
    assert '-Filter "Index = ' not in query


@pytest.mark.parametrize("managed_by_dhcp", [False, True])
def test_dns_configuration_reports_a_known_source_for_invalid_dns(managed_by_dhcp):
    powershell_output = json.dumps({
        "adapter": "Wi-Fi",
        "servers": ["192.0.2.250", "192.0.2.251"],   # invalid, unreachable resolvers
        "manual_servers": "" if managed_by_dhcp else "192.0.2.250,192.0.2.251",
        "dhcp_servers": "192.0.2.250 192.0.2.251" if managed_by_dhcp else "",
        "dns_managed_by_dhcp": managed_by_dhcp,
    })
    completed = SimpleNamespace(returncode=0, stdout=powershell_output, stderr="")
    with patch.object(network_monitor.subprocess, "run", return_value=completed), \
         patch.object(network_monitor, "dns_server_resolves", return_value=False):
        config = network_monitor.get_dns_configuration("Wi-Fi", test_reachability=True)
    assert config["dns_managed_by_dhcp"] is managed_by_dhcp
    assert config["configured_server_reachable"] is False


# ---------------------------------------------------------------------------
# Dashboard path: AI unavailable during an isolated DNS failure
# ---------------------------------------------------------------------------

def _api_connection_error():
    return openai.APIConnectionError(
        request=httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    )


def _analyze_with_ai_down(network):
    snapshot = {"issues": ["Network Issue"], "network": network}
    investigation = {"tool": "analyze_network", "status": "completed", "result": network}
    with patch.object(controller, "execute_investigation", return_value=investigation), \
         patch.object(controller, "decide_healing_actions",
                      side_effect=_api_connection_error()) as ai:
        result = analyze_subsystem(snapshot, "Network")
    ai.assert_called_once()
    return result["decisions"][0]


def test_ai_outage_with_manual_invalid_dns_falls_back_to_restore():
    decision = _analyze_with_ai_down(diagnostics("restore_dns_server"))
    assert decision["selected_action"] == "restore_dns_server"
    assert decision["fallback_source"] == "offline_policy"
    assert "APIConnectionError" in decision["reason"]


def test_ai_outage_with_dhcp_invalid_dns_falls_back_to_switch():
    decision = _analyze_with_ai_down(diagnostics("switch_dns_server"))
    assert decision["selected_action"] == "switch_dns_server"
    assert decision["fallback_source"] == "offline_policy"


def test_ai_outage_with_unknown_dns_source_still_requires_manual_review():
    # The pre-fix live evidence: safety must still refuse when source is unknown.
    network = with_field(diagnostics("restore_dns_server"),
                         "dns_configuration.dns_managed_by_dhcp", None)
    decision = _analyze_with_ai_down(network)
    assert decision["selected_action"] == "manual_review"
    assert decision["fallback_source"] is None


def test_fallback_proposal_still_needs_fresh_validation_and_exact_approval():
    # The staged proposal is only a recommendation: execution remains gated.
    network = diagnostics("restore_dns_server")
    validated = controller.validate_network_repair_decision(
        {"selected_action": "restore_dns_server"}, network, [],
    )
    assert validated["selected_action"] == "restore_dns_server"
    from healing import network_repair
    with patch.object(network_repair, "check_network") as check:
        result = network_repair.execute_network_repair_action("restore_dns_server")
    assert result["status"] == "awaiting_approval"
    check.assert_not_called()
