"""Static route and control checks for the Streamlit console navigation."""

import ast
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).parent / "dashboard" / "app.py"
APP_SOURCE = APP_PATH.read_text(encoding="utf-8")
APP_TREE = ast.parse(APP_SOURCE, filename=str(APP_PATH))


class DashboardNavigationTests(unittest.TestCase):
    def test_eight_pages_are_registered_and_have_render_routes(self):
        pages_assignment = next(
            node for node in APP_TREE.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "DASHBOARD_PAGES"
                    for target in node.targets)
        )
        pages = ast.literal_eval(pages_assignment.value)
        names = [item[0] for item in pages]
        self.assertEqual(names, [
            "Overview", "System Monitoring", "Process Manager", "Network Center",
            "CPU Management", "RAM Management", "Disk Management",
            "AI Operations", "OS Repairs", "History & Logs", "Settings",
        ])
        for page in names:
            with self.subTest(page=page):
                self.assertIn(page, APP_SOURCE)
        self.assertIn("on_click=set_active_dashboard_page", APP_SOURCE)

    def test_scan_and_quick_navigation_controls_are_explicit(self):
        self.assertIn('"Run System Scan"', APP_SOURCE)
        self.assertIn("collect_os_repair_scan(", APP_SOURCE)
        self.assertIn("Refresh Dashboard", APP_SOURCE)
        self.assertIn('("System Monitoring", "Process Manager", "Network Center", "OS Repairs")', APP_SOURCE)
        self.assertIn("args=(page,)", APP_SOURCE)

    def test_process_and_settings_pages_are_read_only(self):
        process_branch = next(
            node for node in ast.walk(APP_TREE) if isinstance(node, ast.If)
            and isinstance(node.test, ast.Compare)
            and isinstance(node.test.left, ast.Name)
            and node.test.left.id == "active_page"
            and any(isinstance(item, ast.Constant) and item.value == "Process Manager"
                    for item in node.test.comparators)
        )
        process_calls = [node.func.attr for node in ast.walk(process_branch)
                         if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)]
        self.assertNotIn("terminate", process_calls)
        self.assertNotIn("kill", process_calls)
        self.assertTrue(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                            and node.func.id == "analyze_processes"
                            for node in ast.walk(process_branch)))
        self.assertIn("Protection", APP_SOURCE)
        self.assertIn('"Mode": "Read-only"', APP_SOURCE)

    def test_history_has_filters_and_both_export_formats(self):
        self.assertIn('"Search history"', APP_SOURCE)
        self.assertIn('"Category"', APP_SOURCE)
        self.assertIn('"Execution status"', APP_SOURCE)
        self.assertIn('"Date range"', APP_SOURCE)
        self.assertIn('"Export filtered CSV"', APP_SOURCE)
        self.assertIn('"Export filtered JSON"', APP_SOURCE)

    def test_all_eight_pages_render_without_ai_or_repair_calls(self):
        from agent import agent_controller
        from dashboard import approval_dispatch

        network = {
            "problems": [], "internet_reachable": True, "dns_working": True,
            "latency_ms": 12, "packet_loss_pct": 0, "active_adapters": [],
            "adapter_states": [], "dns_configuration": {"servers": [], "adapter": "Mock"},
            "local_connectivity": True, "default_gateway": None,
            "gateway_reachable": None, "adapter_errors": [],
        }
        memory = SimpleNamespace(percent=35, available=4 * 1024**3, total=8 * 1024**3)
        disk = SimpleNamespace(percent=40, total=500 * 1024**3,
                               used=200 * 1024**3, free=300 * 1024**3)
        services = {"services": [], "summary": {"running": 0, "stopped": 0,
                                                    "unhealthy": 0}, "errors": []}
        pages = {
            "navigate_overview": "Live system status",
            "navigate_system_monitoring": "Resource trends",
            "navigate_process_manager": "Process Manager",
            "navigate_network_center": "Connectivity",
            "navigate_cpu_management": "CPU Management",
            "navigate_ram_management": "RAM Management",
            "navigate_disk_management": "Disk Management",
            "navigate_ai_operations": "AI operations and investigations",
            "navigate_os_repairs": "OS Repairs",
            "navigate_history_logs": "History & Logs",
            "navigate_settings": "Settings & configuration",
        }
        with patch("psutil.cpu_percent", return_value=18), \
             patch("psutil.virtual_memory", return_value=memory), \
             patch("psutil.disk_usage", return_value=disk), \
             patch("monitoring.network_monitor.check_network", return_value=network), \
             patch("monitoring.os_monitoring.get_os_info", return_value={"os_name": "Mock OS"}), \
             patch("monitoring.os_services.get_windows_services_status", return_value=services), \
             patch("monitoring.process_analyzer.analyze_processes", return_value=[
                 {"pid": os.getpid(), "name": "test-process", "cpu": 1.5, "ram": 2.0},
             ]), \
             patch.object(agent_controller, "decide_os_healing_actions") as decide_os, \
             patch.object(approval_dispatch, "dispatch_approved_repair") as dispatch:
            app = AppTest.from_file(str(APP_PATH)).run(timeout=20)
            self.assertFalse(app.exception)
            for button_key, expected_heading in pages.items():
                with self.subTest(page=button_key), self.assertNoLogs(level="ERROR"):
                    app.sidebar.button(key=button_key).click().run(timeout=20)
                    self.assertFalse(app.exception)
                    visible_headings = [item.value for item in app.subheader]
                    self.assertIn(expected_heading, visible_headings)
            decide_os.assert_not_called()
            dispatch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
