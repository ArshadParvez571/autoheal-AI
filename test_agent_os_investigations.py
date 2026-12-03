"""Read-only OS evidence tools exposed by the agent investigation pipeline."""

import unittest
from unittest.mock import patch

from agent import agent_controller


def _report():
    return {
        "services": {
            "services": [{
                "name": "wuauserv", "display_name": "Windows Update",
                "status": "Stopped", "start_type": "Manual",
                "healthy": None, "state_expectation": "may_be_stopped_when_idle",
            }],
            "summary": {"stopped": 1, "unhealthy": 0}, "errors": [],
        },
        "service_recovery": {
            "services": {"wuauserv": {
                "status": "available", "has_actions": True,
                "actions": [{"type": "restart", "delay_ms": 1000}],
            }},
            "errors": [],
        },
        "windows_update": {
            "pending_updates": 1, "pending_updates_status": "available",
            "pending_update_records": [{"update_id": "update-1", "title": "Example update"}],
            "recent_activity": [{"update_id": "update-1", "result_code": 4,
                                 "timestamp": "2026-01-01T00:00:00Z", "error_code": "0x80070005"}],
            "errors": [],
        },
        "disk_health": {
            "volumes": [{"drive_letter": "C:", "free_percent": 20,
                         "critical_low_space": False, "status": "OK"}],
            "physical_disks": [], "summary": {"volume_count": 1}, "errors": [],
        },
        "restore_health": {
            "shadow_storage": [], "shadow_copies": [],
            "restore_points": [{"created": "2026-01-01T00:00:00Z", "description": "Before update"}],
            "errors": [],
        },
        "hardware": {"manufacturer": "Example", "system_model": "Model 1",
                      "bios": {"manufacturer": "Example BIOS", "serial_number": "SECRET"},
                      "errors": []},
        "device_health": {
            "devices": [{
                "name": "USB Audio Device", "device_class": "Audio",
                "status": "Error", "config_manager_error_code": 10,
                "instance_id": "USB\\MOCK\\1", "hardware_ids": [],
                "installed_driver": None, "matching_drivers": [], "has_error": True,
            }],
            "summary": {"device_count": 1, "error_count": 1}, "errors": [],
        },
        "event_logs": {
            "summary": {"Error": 1},
            "events": [{
                "timestamp": "2026-01-01T00:00:00Z", "source": "Service Control Manager",
                "event_id": 7031, "severity": "Error", "log_name": "System",
                "message": "The wuauserv service terminated unexpectedly.",
            }],
            "errors": [],
        },
    }


class OSInvestigationToolTests(unittest.TestCase):
    def test_all_os_tools_are_registered_with_closed_empty_input_schemas(self):
        definitions = {
            item["function"]["name"]: item["function"]["parameters"]
            for item in agent_controller.REPAIR_TOOLS
        }
        for name in agent_controller.OS_INVESTIGATION_TOOLS:
            self.assertEqual(definitions[name]["type"], "object")
            self.assertEqual(definitions[name]["properties"], {})
            self.assertEqual(definitions[name]["required"], [])
            self.assertIs(definitions[name]["additionalProperties"], False)

    def test_service_tool_returns_state_start_type_recovery_and_matching_events(self):
        result = agent_controller.execute_investigation(
            "investigate_windows_services", health_report=_report()
        )
        self.assertEqual(result["status"], "completed")
        finding = result["result"]["services"][0]
        self.assertEqual(finding["service"]["name"], "wuauserv")
        self.assertEqual(finding["diagnosis"]["current_status"], "Stopped")
        self.assertEqual(finding["diagnosis"]["startup_type"], "Manual")
        self.assertEqual(finding["diagnosis"]["recovery_configuration"]["status"], "available")
        self.assertEqual(finding["relevant_events"][0]["event_id"], 7031)

    def test_update_tool_returns_monitor_evidence_and_diagnosis(self):
        result = agent_controller.execute_investigation(
            "investigate_windows_updates", health_report=_report()
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"]["evidence"]["pending_updates"], 1)
        self.assertTrue(result["result"]["diagnosis"]["findings"])

    def test_update_tool_distinguishes_empty_unavailable_and_failed_evidence(self):
        available_empty = {
            "pending_updates": 0, "pending_updates_status": "available",
            "pending_update_records": [], "recent_activity": [], "errors": [],
        }
        with patch("monitoring.os_update_monitor.get_windows_update_status",
                   return_value=available_empty):
            result = agent_controller.execute_investigation("investigate_windows_updates")
        evidence = result["result"]["evidence"]
        self.assertEqual(evidence["pending_updates_availability"], "empty")
        self.assertEqual(evidence["history_availability"], "empty")

        unavailable = {**available_empty, "pending_updates": None,
                       "pending_updates_status": "unavailable",
                       "errors": ["Windows service is unavailable."]}
        with patch("monitoring.os_update_monitor.get_windows_update_status",
                   return_value=unavailable):
            result = agent_controller.execute_investigation("investigate_windows_updates")
        self.assertEqual(result["result"]["evidence"]["pending_updates_availability"], "unavailable")
        self.assertEqual(result["result"]["evidence"]["history_availability"], "unavailable")

        missing = agent_controller.execute_investigation(
            "investigate_windows_updates", health_report={"windows_update": {}}
        )
        self.assertEqual(missing["result"]["evidence"]["pending_updates_availability"], "unavailable")
        self.assertEqual(missing["result"]["evidence"]["history_availability"], "unavailable")

        failed = {**unavailable, "errors": ["Pending search: query timed out.",
                                               "History: access denied."]}
        with patch("monitoring.os_update_monitor.get_windows_update_status", return_value=failed):
            result = agent_controller.execute_investigation("investigate_windows_updates")
        self.assertEqual(result["result"]["evidence"]["pending_updates_availability"], "failed")
        self.assertEqual(result["result"]["evidence"]["history_availability"], "failed")

        with patch("monitoring.os_update_monitor.get_windows_update_status",
                   side_effect=RuntimeError("collector unavailable")):
            result = agent_controller.execute_investigation("investigate_windows_updates")
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("result", result)

    def test_disk_restore_tool_returns_health_and_findings(self):
        result = agent_controller.execute_investigation(
            "investigate_disk_restore_health", health_report=_report()
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"]["disk_health"]["volumes"][0]["drive_letter"], "C:")
        self.assertEqual(result["result"]["restore_health"]["restore_points"][0]["description"], "Before update")
        self.assertIsInstance(result["result"]["findings"], list)

    def test_hardware_device_tool_returns_classification_and_diagnosis(self):
        result = agent_controller.execute_investigation(
            "investigate_hardware_devices", health_report=_report()
        )
        self.assertEqual(result["status"], "completed")
        device = result["result"]["devices"][0]
        self.assertEqual(device["device"]["instance_id"], "USB\\MOCK\\1")
        self.assertIn("state", device["recovery_classification"])
        self.assertIn("problem_explanation", device["diagnosis"])
        self.assertNotIn("serial_number", result["result"]["hardware"].get("bios", {}))

    def test_event_tool_returns_bounded_records_and_fixed_classification(self):
        result = agent_controller.execute_investigation(
            "investigate_os_event_logs", health_report=_report()
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"]["events"][0]["event_id"], 7031)
        self.assertEqual(result["result"]["groups"][0]["proposed_action"], "start_windows_service")

    def test_os_tools_reject_malformed_non_object_and_unknown_arguments(self):
        for tool in agent_controller.OS_INVESTIGATION_TOOLS:
            for arguments in ('not-json', '[]', '{"service_name":"wuauserv"}'):
                with self.subTest(tool=tool, arguments=arguments):
                    result = agent_controller.execute_investigation(tool, arguments, _report())
                    self.assertEqual(result["status"], "rejected")

    def test_os_investigations_never_dispatch_repairs(self):
        with patch.object(agent_controller, "execute_auto_repair") as auto_repair, \
             patch("healing.os_service_healing.start_approved_service") as start_service, \
             patch("healing.os_device_healing.rescan_approved_device") as rescan_device, \
             patch("healing.network_repair.execute_network_repair_action") as network_repair:
            for tool in agent_controller.OS_INVESTIGATION_TOOLS:
                result = agent_controller.execute_investigation(tool, health_report=_report())
                self.assertEqual(result["status"], "completed")
            auto_repair.assert_not_called()
            start_service.assert_not_called()
            rescan_device.assert_not_called()
            network_repair.assert_not_called()

    def test_supplied_health_report_is_reused_without_recollecting_os_monitors(self):
        with patch("monitoring.os_services.get_windows_services_status", side_effect=AssertionError), \
             patch("monitoring.os_service_recovery.get_service_recovery_configuration", side_effect=AssertionError), \
             patch("monitoring.os_update_monitor.get_windows_update_status", side_effect=AssertionError), \
             patch("monitoring.os_disk_health.get_disk_health", side_effect=AssertionError), \
             patch("monitoring.os_restore_health.get_restore_health", side_effect=AssertionError), \
             patch("monitoring.os_hardware_info.get_hardware_info", side_effect=AssertionError), \
             patch("monitoring.os_device_health.get_device_health", side_effect=AssertionError), \
             patch("monitoring.os_event_logs.get_windows_event_logs", side_effect=AssertionError):
            for tool in agent_controller.OS_INVESTIGATION_TOOLS:
                with self.subTest(tool=tool):
                    result = agent_controller.execute_investigation(tool, health_report=_report())
                    self.assertEqual(result["status"], "completed")


if __name__ == "__main__":
    unittest.main()
