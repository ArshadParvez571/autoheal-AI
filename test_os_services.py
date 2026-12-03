"""Mocked, read-only tests for selected Windows service status reporting."""

import unittest
from unittest.mock import patch

import psutil
from monitoring import os_services


class FakeService:
    def __init__(self, name, display_name, status, start_type="automatic"):
        self.data = {"name": name, "display_name": display_name,
                     "status": status, "start_type": start_type}

    def as_dict(self):
        return self.data


class WindowsServicesTests(unittest.TestCase):
    def setUp(self):
        self.service_data = {
            name: {"name": name, "display_name": display, "status": "running",
                   "start_type": "automatic"}
            for name, display, _ in os_services.WINDOWS_SERVICES
        }

    def _collect(self, custom=None):
        data = {**self.service_data, **(custom or {})}

        def query(name):
            item = data[name]
            if isinstance(item, BaseException):
                raise item
            return FakeService(**item)

        with patch.object(os_services.platform, "system", return_value="Windows"), \
             patch.object(os_services.psutil, "win_service_get", side_effect=query, create=True):
            return os_services.get_windows_services_status()

    def test_running_service_has_display_name_and_is_healthy(self):
        result = self._collect()
        service = next(s for s in result["services"] if s["name"] == "Dhcp")
        self.assertEqual(service["display_name"], "DHCP Client")
        self.assertEqual(service["status"], "Running")
        self.assertTrue(service["healthy"])
        self.assertTrue(service["recognized"])
        self.assertEqual(result["errors"], [])

    def test_stopped_optional_service_is_not_unhealthy(self):
        result = self._collect({"wuauserv": {
            "name": "wuauserv", "display_name": "Windows Update",
            "status": "stopped", "start_type": "manual",
        }})
        service = next(s for s in result["services"] if s["name"] == "wuauserv")
        self.assertEqual(service["status"], "Stopped")
        self.assertTrue(service["healthy"])
        self.assertEqual(result["summary"]["unhealthy"], 0)
        self.assertEqual(service["state_expectation"], "may_be_stopped_when_idle")

    def test_stopped_automatic_optional_service_is_unhealthy(self):
        result = self._collect({"BITS": {
            "name": "BITS", "display_name": "Background Intelligent Transfer Service",
            "status": "stopped", "start_type": "automatic",
        }})
        service = next(s for s in result["services"] if s["name"] == "BITS")
        self.assertFalse(service["healthy"])
        self.assertEqual(service["state_expectation"], "should_run")

    def test_stopped_required_service_is_unhealthy_unless_disabled(self):
        stopped = {"name": "EventLog", "display_name": "Windows Event Log",
                   "status": "stopped", "start_type": "automatic"}
        result = self._collect({"EventLog": stopped})
        event_log = next(s for s in result["services"] if s["name"] == "EventLog")
        self.assertFalse(event_log["healthy"])
        self.assertEqual(result["summary"]["unhealthy"], 1)

        stopped["start_type"] = "disabled"
        disabled_result = self._collect({"EventLog": stopped})
        disabled = next(s for s in disabled_result["services"] if s["name"] == "EventLog")
        self.assertTrue(disabled["healthy"])

    def test_missing_service_is_reported_without_failing_other_checks(self):
        result = self._collect({"WinDefend": psutil.NoSuchProcess(pid=0)})
        defender = next(s for s in result["services"] if s["name"] == "WinDefend")
        self.assertEqual(defender["status"], "Missing")
        self.assertIsNone(defender["healthy"])
        self.assertEqual(result["summary"]["missing"], 1)
        self.assertGreater(result["summary"]["running"], 0)

    def test_permission_error_is_recorded_and_other_services_are_checked(self):
        result = self._collect({"MpsSvc": psutil.AccessDenied()})
        firewall = next(s for s in result["services"] if s["name"] == "MpsSvc")
        self.assertEqual(firewall["status"], "Unavailable")
        self.assertFalse(firewall["recognized"])
        self.assertTrue(any("MpsSvc" in message for message in result["errors"]))
        self.assertGreater(result["summary"]["running"], 0)
        self.assertGreaterEqual(result["summary"]["unrecognized"], 1)

    def test_summary_counts_running_stopped_unhealthy_and_unrecognized(self):
        data = {
            "EventLog": {"name": "EventLog", "display_name": "Windows Event Log",
                         "status": "stopped", "start_type": "automatic"},
            "wuauserv": {"name": "wuauserv", "display_name": "Windows Update",
                         "status": "stopped", "start_type": "manual"},
            "WinDefend": psutil.NoSuchProcess(pid=0),
            "MpsSvc": psutil.AccessDenied(),
        }
        result = self._collect(data)
        self.assertEqual(result["summary"], {
            "running": len(os_services.WINDOWS_SERVICES) - 4,
            "stopped": 2,
            "unhealthy": 1,
            "unrecognized": 2,
            "missing": 1,
        })

    def test_unsupported_environment_is_graceful_and_read_only(self):
        with patch.object(os_services.platform, "system", return_value="Linux"), \
             patch.object(os_services.psutil, "win_service_get", side_effect=AssertionError("must not query"), create=True):
            result = os_services.get_windows_services_status()
        self.assertEqual(result["services"], [])
        self.assertEqual(result["summary"]["running"], 0)
        self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
