"""Dashboard approval adapter tests; repair operations remain mocked."""

import unittest
import threading
from unittest.mock import patch

from dashboard.approval_dispatch import dispatch_approved_repair, consume_execution_token
from healing.repair_approval import build_approval_request


class DashboardApprovalDispatchTests(unittest.TestCase):
    def test_execution_token_is_consumed_once_before_dispatch(self):
        used = set()
        self.assertTrue(consume_execution_token("proposal-1", used))
        self.assertFalse(consume_execution_token("proposal-1", used))
        self.assertFalse(consume_execution_token(None, used))

    def test_duplicate_confirmation_is_rejected_while_first_execution_is_ongoing(self):
        used = set()
        started = threading.Event()
        finish = threading.Event()

        def ongoing_repair_request():
            self.assertTrue(consume_execution_token("ongoing-proposal", used))
            started.set()
            finish.wait(timeout=1)

        worker = threading.Thread(target=ongoing_repair_request)
        worker.start()
        self.assertTrue(started.wait(timeout=1))
        self.assertFalse(consume_execution_token("ongoing-proposal", used))
        finish.set()
        worker.join(timeout=1)
        self.assertFalse(worker.is_alive())

    def test_approved_cpu_proposal_uses_existing_repair_dispatcher(self):
        decision = {"selected_action": "reduce_process_priority", "target_pid": 42,
                    "target_process": "worker.exe"}
        approval = {**build_approval_request("reduce_process_priority", 42, "worker.exe"),
                    "approved": True}
        expected = {"status": "completed", "verification": {"status": "verified"}}
        with patch("healing.auto_repair.execute_auto_repair", return_value=expected) as execute:
            result = dispatch_approved_repair(decision, {"cpu": 95}, approval, "CPU")
        self.assertEqual(result, expected)
        self.assertEqual(execute.call_args.kwargs["approval"], approval)
        self.assertEqual(execute.call_args.kwargs["target_pid"], 42)

    def test_stale_or_unapproved_request_cannot_reach_repair_dispatcher(self):
        decision = {"selected_action": "reduce_process_priority", "target_pid": 42,
                    "target_process": "worker.exe"}
        approval = {**build_approval_request("reduce_process_priority", 43, "worker.exe"),
                    "approved": True}
        with patch("healing.auto_repair.execute_auto_repair") as execute:
            result = dispatch_approved_repair(decision, {"cpu": 95}, approval, "CPU")
        self.assertEqual(result["status"], "awaiting_approval")
        execute.assert_not_called()

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_os_network_approval_dispatches_only_the_exact_action_without_followup_ai_loop(self):
        decision = {"selected_action": "flush_dns", "target_pid": None,
                    "target_process": None, "target_device": None}
        approval = {**build_approval_request("flush_dns"), "approved": True}
        expected = {"status": "completed", "verification_outcome": "verified"}
        with patch("healing.auto_repair.execute_auto_repair", return_value=expected) as execute, \
             patch("agent.agent_controller.run_network_healing_loop") as loop:
            result = dispatch_approved_repair(decision, {"network": {"problems": ["dns"]}},
                                             approval, "OS")
        self.assertEqual(result, expected)
        self.assertEqual(execute.call_args.kwargs["action"], "flush_dns")
        self.assertEqual(execute.call_args.kwargs["approval"], approval)
        loop.assert_not_called()

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_existing_network_approval_still_uses_network_healing_loop(self):
        decision = {"selected_action": "flush_dns", "target_pid": None,
                    "target_process": None, "target_device": None}
        approval = {**build_approval_request("flush_dns"), "approved": True}
        expected = {"status": "recovered"}
        with patch("agent.agent_controller.run_network_healing_loop", return_value=expected) as loop:
            result = dispatch_approved_repair(decision, {"network": {"problems": ["dns"]}},
                                             approval, "Network")
        self.assertEqual(result, expected)
        loop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
