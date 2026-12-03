"""Mocked CPU priority repair outcomes; no live priority is changed."""

import unittest
from unittest.mock import Mock, patch

from healing import auto_repair
from dashboard.healing_results import render_cpu_result


class FakeStreamlit:
    def __init__(self):
        self.values = []

    def subheader(self, value):
        self.values.append(str(value))

    def write(self, value):
        self.values.append(str(value))

    def metric(self, label, value, *args, **kwargs):
        self.values.extend([str(label), str(value)])

    def columns(self, count):
        return [self] * count


class CpuPriorityRepairTests(unittest.TestCase):
    PID = 12345
    TARGET = 16384

    def _run_repair(
        self,
        initial,
        *,
        setter_error=None,
        verify_error=None,
        actual_name="Telegram.exe",
        expected_name="Telegram.exe",
        name_error=None,
        process_error=None,
        measurements=((20.0, 40.0), (20.0, 40.0)),
        pid=None,
        idle_priority=64,
    ):
        process = Mock()
        process.name.return_value = actual_name
        if name_error is not None:
            process.name.side_effect = name_error
        priority = {"value": initial}

        def nice(*args):
            if args:
                if setter_error is not None:
                    raise setter_error
                priority["value"] = args[0]
                return priority["value"]
            if verify_error is not None and priority["value"] == self.TARGET:
                raise verify_error
            return priority["value"]

        process.nice.side_effect = nice
        get_process = patch.object(
            auto_repair.psutil, "Process", return_value=process
        )
        if process_error is not None:
            get_process = patch.object(
                auto_repair.psutil, "Process", side_effect=process_error
            )
        with get_process as process_lookup, \
             patch.object(auto_repair.psutil, "BELOW_NORMAL_PRIORITY_CLASS", self.TARGET, create=True), \
             patch.object(auto_repair.psutil, "IDLE_PRIORITY_CLASS", idle_priority, create=True), \
             patch.object(auto_repair.os, "getpid", return_value=99999), \
             patch.object(auto_repair, "measure_cpu", side_effect=measurements), \
             patch.object(auto_repair.psutil, "cpu_count", return_value=8):
            result = auto_repair.reduce_process_priority(
                self.PID if pid is None else pid, expected_name
            )
        return result, process, process_lookup

    def _render(self, outcome):
        ui = FakeStreamlit()
        render_cpu_result(ui, {"action": "reduce_process_priority", "outcome": outcome})
        return "\n".join(ui.values)

    def test_priority_successfully_changed_and_read_back(self):
        result, process, _ = self._run_repair(
            32, measurements=((20.0, 40.0), (12.0, 30.0))
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["old_priority"], "32")
        self.assertEqual(result["new_priority"], "16384")
        self.assertTrue(result["priority_changed"])
        self.assertTrue(result["priority_change_verified"])
        self.assertEqual(result["cpu_verification"]["status"], "both_improved")
        self.assertEqual(process.nice.call_count, 3)
        self.assertIn("Success", self._render(result))

    def test_already_at_target_does_not_call_setter(self):
        result, process, _ = self._run_repair(self.TARGET)
        self.assertEqual(result["status"], "already_at_target")
        self.assertFalse(result["priority_changed"])
        self.assertEqual(process.nice.call_count, 1)
        self.assertIn("Already at target priority", self._render(result))
        self.assertNotIn("Action performed: reduce_process_priority", self._render(result))

    def test_already_at_lower_idle_priority_is_never_raised(self):
        result, process, _ = self._run_repair(64)
        self.assertEqual(result["status"], "already_at_target")
        self.assertFalse(result["priority_changed"])
        self.assertEqual(process.nice.call_count, 1)
        self.assertIn("lower IDLE priority", result["message"])

    def test_invalid_pid_is_rejected_before_process_lookup(self):
        with patch.object(auto_repair.psutil, "Process") as process_lookup:
            result = auto_repair.reduce_process_priority(-1, "Telegram.exe")
        self.assertEqual(result["status"], "blocked")
        process_lookup.assert_not_called()

    def test_pid_name_mismatch_is_rejected_without_priority_change(self):
        result, process, _ = self._run_repair(32, actual_name="Other.exe")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("does not match", result["reason"])
        process.nice.assert_not_called()

    def test_protected_windows_process_is_rejected(self):
        result, process, _ = self._run_repair(
            32, actual_name="wininit.exe", expected_name="wininit.exe"
        )
        self.assertEqual(result["status"], "blocked")
        self.assertIn("Protected", result["reason"])
        process.nice.assert_not_called()

    def test_autoheal_process_is_rejected(self):
        with patch.object(auto_repair.os, "getpid", return_value=self.PID), \
             patch.object(auto_repair.psutil, "Process") as process_lookup:
            result = auto_repair.reduce_process_priority(self.PID, "Telegram.exe")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("own process", result["reason"])
        process_lookup.assert_not_called()

    def test_process_that_exits_before_lookup_is_reported_as_stale(self):
        result, _, _ = self._run_repair(
            32, process_error=auto_repair.psutil.NoSuchProcess(pid=self.PID)
        )
        self.assertEqual(result["status"], "stale_target")
        self.assertIn("exited", result["reason"])

    def test_permission_denied_while_reading_name_is_handled(self):
        result, _, _ = self._run_repair(
            32, name_error=auto_repair.psutil.AccessDenied(pid=self.PID)
        )
        self.assertEqual(result["status"], "unverified")
        self.assertIn("Permission was denied", result["reason"])

    def test_priority_change_failure_is_reported(self):
        result, _, _ = self._run_repair(
            32, setter_error=auto_repair.psutil.AccessDenied(pid=self.PID)
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["priority_change_verified"])
        self.assertIn("Priority change failed", result["reason"])
        self.assertIn("Failed", self._render(result))

    def test_priority_readback_failure_is_unverified(self):
        result, _, _ = self._run_repair(
            32, verify_error=auto_repair.psutil.NoSuchProcess(pid=self.PID)
        )
        self.assertEqual(result["status"], "unverified")
        self.assertIsNone(result["priority_change_verified"])
        self.assertIn("could not be verified", result["reason"])
        self.assertIn("Unverified", self._render(result))

    def test_cpu_measurement_unavailable_does_not_claim_cpu_improvement(self):
        result, _, _ = self._run_repair(
            32, measurements=((None, None), (None, None))
        )
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["priority_change_verified"])
        self.assertEqual(result["cpu_verification"]["status"], "not_measured")
        self.assertIsNone(result["process_cpu_before"])

    def test_priority_change_can_succeed_without_cpu_improvement(self):
        result, _, _ = self._run_repair(
            32, measurements=((25.0, 60.0), (25.0, 60.0))
        )
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["priority_change_verified"])
        self.assertEqual(result["cpu_verification"]["status"], "no_significant_change")
        self.assertEqual(result["cpu_verification"]["process_cpu_change"], 0)


if __name__ == "__main__":
    unittest.main()
