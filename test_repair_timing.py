"""Focused tests for repair-stage timing; operations are local mocks only."""
import logging
import subprocess
import unittest
from unittest.mock import Mock

from dashboard.repair_timing import run_timed_stage


class RepairTimingTests(unittest.TestCase):
    def test_slow_repair_execution_records_measured_duration_and_running_progress(self):
        ticks = iter([1.0, 8.25])
        logger = Mock(spec=logging.Logger)
        progress = Mock()
        result = run_timed_stage("repair_execution", lambda: "done", logger=logger,
                                 progress=progress, clock=lambda: next(ticks))
        self.assertEqual(result, "done")
        self.assertEqual(progress.call_args_list[0].args, ("repair_execution", "running"))
        fields = logger.info.call_args_list[-1].kwargs["extra"]["repair_stage"]
        self.assertEqual(fields["duration_seconds"], 7.25)
        self.assertEqual(fields["state"], "completed")

    def test_slow_verification_remains_a_separate_measured_stage(self):
        ticks = iter([0.0, 12.0])
        logger = Mock(spec=logging.Logger)
        outcome = {"status": "completed", "verification": {"status": "verified"}}
        result = run_timed_stage("verification", lambda: outcome, logger=logger,
                                 clock=lambda: next(ticks))
        self.assertEqual(result["verification"]["status"], "verified")
        self.assertEqual(logger.info.call_args.kwargs["extra"]["repair_stage"]["duration_seconds"], 12.0)

    def test_command_timeout_is_logged_and_propagated(self):
        logger = Mock(spec=logging.Logger)
        error = subprocess.TimeoutExpired(["mock-command"], 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            run_timed_stage("repair_execution", Mock(side_effect=error), logger=logger)
        details = logger.exception.call_args.kwargs["extra"]["repair_stage"]
        self.assertTrue(details["timed_out"])
        self.assertEqual(details["state"], "failed")

    def test_execution_failure_is_logged_and_propagated(self):
        logger = Mock(spec=logging.Logger)
        with self.assertRaisesRegex(OSError, "mock failure"):
            run_timed_stage("repair_execution", Mock(side_effect=OSError("mock failure")), logger=logger)
        self.assertEqual(logger.exception.call_args.kwargs["extra"]["repair_stage"]["error_type"], "OSError")

    def test_history_is_saved_only_after_repair_and_verification_return(self):
        order = []

        def repair_and_verify():
            order.append("repair_and_verification")
            return {"status": "completed", "verification": {"status": "verified"}}

        result = run_timed_stage("repair_and_verification", repair_and_verify, logger=Mock())
        run_timed_stage("history_logging", lambda: order.append("history"), logger=Mock())
        self.assertEqual(result["verification"]["status"], "verified")
        self.assertEqual(order, ["repair_and_verification", "history"])


if __name__ == "__main__":
    unittest.main()
