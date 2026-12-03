"""Dashboard scan scheduling and fresh-snapshot reuse tests."""

import ast
from pathlib import Path
import unittest


class DashboardOSScanPerformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (Path(__file__).parent / "dashboard" / "app.py").read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_startup_initializes_empty_scan_without_collecting_full_os_report(self):
        startup = next(node for node in self.tree.body if isinstance(node, ast.If)
                       and "os_repair_scan" in ast.get_source_segment(self.source, node.test)
                       and "not in" in ast.get_source_segment(self.source, node.test))
        calls = [node for node in ast.walk(startup)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                 and node.func.id == "collect_os_repair_scan"]
        self.assertEqual(calls, [])

    def test_explicit_scan_button_collects_with_progress_and_recent_snapshot_inputs(self):
        scan_button_if = next(node for node in ast.walk(self.tree)
                              if isinstance(node, ast.If)
                              and any(isinstance(call, ast.Call)
                                      and isinstance(call.func, ast.Attribute)
                                      and call.func.attr == "button"
                                      and call.args and isinstance(call.args[0], ast.Constant)
                                      and call.args[0].value == "Scan OS health"
                                      for call in ast.walk(node.test)))
        body = ast.get_source_segment(self.source, scan_button_if)
        self.assertIn("recent_os_scan_inputs", body)
        self.assertIn("progress=update_os_scan_progress", body)
        self.assertIn("collect_os_repair_scan(", body)

    def test_recent_snapshot_reuse_is_time_bounded(self):
        helper = next(node for node in self.tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "recent_os_scan_inputs")
        body = ast.get_source_segment(self.source, helper)
        self.assertIn("max_age_seconds=15", body)
        self.assertIn("time.monotonic()", body)


if __name__ == "__main__":
    unittest.main()
