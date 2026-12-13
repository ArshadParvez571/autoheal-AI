"""Mocked regression test for the existing AI decision request."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent import agent_controller


class DecisionRequestTests(unittest.TestCase):
    def test_decision_request_uses_mocked_client_and_validates_no_action(self):
        decision = {
            "issue": "No issue",
            "root_cause": "No threshold breach was reported.",
            "selected_action": "no_action",
            "target_pid": None,
            "target_process": None,
            "reason": "No action is needed.",
            "risk_level": "low",
            "requires_approval": False,
        }
        response = SimpleNamespace(choices=[SimpleNamespace(
            message=SimpleNamespace(content=json.dumps(decision))
        )])
        fake_client = MagicMock()
        fake_client.chat.completions.create.return_value = response

        with patch.object(agent_controller, "client", fake_client):
            [result] = agent_controller.decide_healing_actions(
                {"issues": []}, []
            )

        fake_client.chat.completions.create.assert_called_once()
        self.assertEqual(result["selected_action"], "no_action")
        self.assertFalse(result["requires_approval"])


if __name__ == "__main__":
    unittest.main()
