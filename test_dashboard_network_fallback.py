"""Mocked dashboard network fallback tests; no monitor or repair runs live."""
import unittest
from unittest.mock import patch

from dashboard.analysis import analyze_subsystem
from dashboard.healing_flow import has_valid_heal_confirmation


class DashboardNetworkFallbackTests(unittest.TestCase):
    def setUp(self):
        self.network = {
            "wifi_radio": "Off",
            "internet_reachable": False,
            "dns_working": False,
            "packet_loss_pct": 100,
            "problems": ["Wi-Fi radio is switched off", "No internet connectivity"],
            "active_adapters": [],
            "adapter_states": [{"name": "Wi-Fi", "status": "Disconnected"}],
        }
        self.snapshot = {"network": self.network,
                         "issues": ["Network Issue"]}

    def test_api_failure_fallback_requires_confirmation_and_dispatches_validated_action(self):
        from agent import agent_controller as controller

        investigation = {"status": "completed", "tool": "analyze_network",
                         "result": self.network}
        with patch("agent.agent_controller.execute_investigation", return_value=investigation), \
             patch("agent.agent_controller.decide_healing_actions",
                   side_effect=RuntimeError("APIConnectionError")):
            result = analyze_subsystem(self.snapshot, "Network")

        decision = result["decisions"][0]
        self.assertEqual(decision["selected_action"], "enable_wifi_radio")
        self.assertEqual(decision["fallback_source"], "offline_policy")
        self.assertIn("confirmation", decision["reason"])

        # Confirm the actual dashboard gate: an unchecked or missing
        # confirmation cannot proceed to fresh validation or dispatch.
        pending = {"confirmation_id": "mock-id", "confirmation_key": "confirm_mock"}
        self.assertFalse(has_valid_heal_confirmation(pending, {}))
        self.assertTrue(has_valid_heal_confirmation(pending, {"confirm_mock": True}))
        fresh = controller.validate_network_repair_decision(
            decision, self.network, []
        )
        self.assertEqual(fresh["selected_action"], "enable_wifi_radio")

        healthy = {**self.network, "wifi_radio": "On", "internet_reachable": True,
                   "dns_working": True, "packet_loss_pct": 0, "problems": [],
                   "adapter_states": [{"name": "Wi-Fi", "status": "Up"}]}
        with patch.object(controller, "check_network", return_value=self.network), \
             patch.object(controller, "execute_auto_repair", return_value={
                 "status": "recovered", "attempted": True,
                 "action_succeeded": True, "step": {"status": "done"},
                 "network_before": self.network, "network_after": healthy,
             }) as repair:
            outcome = controller.run_network_healing_loop(first_decision=fresh)

        repair.assert_called_once()
        self.assertEqual(repair.call_args.kwargs["action"], "enable_wifi_radio")
        self.assertTrue(outcome["network_recovered"])
        self.assertEqual(outcome["network_after"], healthy)

    def test_unambiguous_disabled_adapter_is_required_and_invalid_name_is_rejected(self):
        from healing import network_repair
        from agent import agent_controller as controller

        disabled = {**self.network, "wifi_radio": "On", "adapter_states": [
            {"name": "Wi-Fi", "status": "Disabled"}
        ]}
        with patch.object(controller, "NETWORK_ENABLE_DISABLED_ADAPTER", True), \
             patch.object(controller, "is_admin", return_value=True):
            self.assertEqual(controller.select_local_network_action(disabled),
                             "enable_network_adapter")

        ambiguous = {**disabled, "adapter_states": disabled["adapter_states"] * 2}
        self.assertIsNone(network_repair.configured_adapter_status(ambiguous))
        with patch.object(network_repair, "NETWORK_ADAPTER_NAME", "Wi-Fi;Restart-NetAdapter"):
            self.assertIsNone(network_repair.configured_adapter_status(disabled))


def controller_action(network):
    from agent.agent_controller import select_local_network_action
    return select_local_network_action(network)


if __name__ == "__main__":
    unittest.main()
