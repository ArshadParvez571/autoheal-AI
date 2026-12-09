"""Mocked tests for the central read-only system health report."""

import unittest
from contextlib import ExitStack
from unittest.mock import patch

from monitoring import system_health_report as report_module


class SystemHealthReportTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.monitor_mocks = {
            "_collect_resources": {"cpu": 5, "ram": 30, "disk": 40},
            "check_network": {"internet_reachable": True, "dns_working": True, "problems": []},
            "get_os_info": {"os_name": "Windows", "errors": []},
            "get_windows_services_status": {"services": [], "summary": {"unhealthy": 0}, "errors": []},
            "get_service_recovery_configuration": {"services": {}, "errors": []},
            "get_windows_service_inventory": {"read_only": True, "services": [], "summary": {}, "errors": []},
            "get_windows_event_logs": {"events": [], "summary": {}, "errors": []},
            "get_restart_status": {"restart_required": False, "reasons": [], "errors": []},
            "get_windows_update_status": {"pending_updates": None, "recent_activity": [], "errors": []},
            "get_windows_activation_status": {"status": "activated", "license_status": 1, "errors": []},
            "get_disk_health": {"volumes": [], "physical_disks": [], "errors": []},
            "get_restore_health": {"shadow_storage": [], "shadow_copies": [], "restore_points": [], "errors": []},
            "get_hardware_info": {"cpu_name": "Test CPU", "errors": []},
            "get_device_health": {"devices": [], "summary": {"error_count": 0}, "errors": []},
            "get_device_inventory": {"read_only": True, "devices": [], "summary": {"device_count": 0}, "errors": []},
            "get_tpm_bitlocker_health": {"tpm": None, "volumes": [], "errors": []},
            "get_component_store_health": {"status": "unavailable", "checked": False, "errors": []},
        }
        self.patches = {}
        for name, result in self.monitor_mocks.items():
            mocked = self.stack.enter_context(
                patch.object(report_module, name, return_value=result)
            )
            self.patches[name] = mocked
        self.stack.enter_context(patch.object(report_module.platform, "node", return_value="test-host"))
        self.stack.enter_context(patch.object(report_module.platform, "system", return_value="Windows"))

    def test_aggregates_all_monitor_sections_and_calls_only_patched_functions(self):
        result = report_module.get_system_health_report()
        expected_sections = {
            "system", "resources", "network", "os", "services", "event_logs",
            "restart", "windows_update", "disk_health", "hardware", "device_health",
            "security_health", "activation",
            "service_recovery",
            "service_inventory",
            "restore_health",
        }
        self.assertTrue(expected_sections.issubset(result))
        self.assertEqual(result["overall_status"], "HEALTHY")
        for mocked in self.patches.values():
            mocked.assert_called_once_with()

    def test_warning_and_critical_findings_set_status(self):
        self.monitor_mocks["_collect_resources"]["cpu"] = 99
        self.monitor_mocks["get_disk_health"]["volumes"] = [
            {"drive_letter": "C:", "free_percent": 2, "critical_low_space": True}
        ]
        # Update mocks configured in setUp to use the amended test fixture.
        self.patches["_collect_resources"].return_value = self.monitor_mocks["_collect_resources"]
        self.patches["get_disk_health"].return_value = self.monitor_mocks["get_disk_health"]
        result = report_module.get_system_health_report()
        self.assertEqual(result["overall_status"], "CRITICAL")
        self.assertTrue(any(issue["source"] == "resources" for issue in result["issues"]))
        self.assertTrue(any(issue["source"] == "disk_health" for issue in result["issues"]))

    def test_historical_event_errors_only_raise_warning(self):
        events = {"events": [{"severity": "Error"}], "errors": []}
        self.patches["get_windows_event_logs"].return_value = events
        result = report_module.get_system_health_report()
        self.assertEqual(result["overall_status"], "WARNING")
        self.assertTrue(any(issue["source"] == "event_logs" for issue in result["issues"]))

    def test_not_activated_status_creates_warning_finding(self):
        self.patches["get_windows_activation_status"].return_value = {
            "status": "not_activated", "license_status": 5,
            "error_code": "0xC004F074", "errors": [],
        }
        result = report_module.get_system_health_report()
        issue = next(item for item in result["issues"] if item["source"] == "activation")
        self.assertIn("0xC004F074", issue["message"])
        self.assertEqual(result["overall_status"], "WARNING")

    def test_one_monitor_failure_is_captured_and_collection_continues(self):
        self.patches["check_network"].side_effect = RuntimeError("network query failed")
        result = report_module.get_system_health_report()
        self.assertEqual(result["network"], {})
        self.assertTrue(any("network: RuntimeError" in error for error in result["errors"]))
        self.patches["get_os_info"].assert_called_once_with()
        self.assertEqual(result["overall_status"], "WARNING")

    def test_recent_precollected_sections_are_reused_and_timing_groups_are_reported(self):
        cached = {
            "resources": {"cpu": 7, "ram": 40, "disk": 50},
            "network": {"internet_reachable": True, "dns_working": True, "problems": []},
            "os": {"os_name": "Windows"},
            "services": {"services": [], "summary": {"unhealthy": 0}, "errors": []},
        }
        completed = []
        result = report_module.get_system_health_report(
            precollected=cached,
            progress=lambda section, state, elapsed: completed.append((section, state, elapsed)),
        )
        for section in ("_collect_resources", "check_network", "get_os_info",
                        "get_windows_services_status"):
            self.patches[section].assert_not_called()
        for section, mocked in self.patches.items():
            if section not in {"_collect_resources", "check_network", "get_os_info",
                               "get_windows_services_status"}:
                mocked.assert_called_once_with()
        self.assertEqual(result["resources"], cached["resources"])
        self.assertIn("wall_seconds", result["timings"])
        self.assertIn("windows_update", result["timings"]["groups"])
        self.assertIn("security", result["timings"]["groups"])
        self.assertEqual(len(completed), 13)  # includes the service and device inventories and DISM /CheckHealth
        self.assertTrue(all(state == "completed" for _, state, _ in completed))


if __name__ == "__main__":
    unittest.main()
