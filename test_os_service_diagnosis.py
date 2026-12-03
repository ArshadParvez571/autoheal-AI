"""Service failure, startup history, and recovery configuration diagnosis tests."""

import unittest

from diagnosis.os_service_diagnosis import analyze_service_history


class OsServiceDiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.service = {"name": "BITS", "display_name": "Background Intelligent Transfer Service",
                        "status": "Stopped", "start_type": "Manual",
                        "state_expectation": "may_be_stopped_when_idle"}

    def test_demand_start_stopped_without_failures_is_normal(self):
        result = analyze_service_history(self.service, [])
        self.assertEqual(result["failure_count"], 0)
        self.assertFalse(result["repeated_failure"])
        self.assertIn("can be normal", result["diagnosis"])

    def test_repeated_service_failures_are_deduplicated_and_counted(self):
        first = {"source": "Service Control Manager", "event_id": 7031,
                 "timestamp": "2026-12-01T10:00:00Z",
                 "message": "The Background Intelligent Transfer Service service terminated unexpectedly."}
        second = {"source": "Service Control Manager", "event_id": 7023,
                  "timestamp": "2026-12-01T10:05:00Z",
                  "message": "The BITS service terminated with an error."}
        result = analyze_service_history(self.service, [first, dict(first), second])
        self.assertEqual(result["failure_count"], 2)
        self.assertTrue(result["repeated_failure"])
        self.assertEqual(len(result["failure_events"]), 2)

    def test_startup_type_changes_are_reported_without_naming_actor(self):
        events = [
            {"source": "Service Control Manager", "event_id": 7040,
             "timestamp": "2026-12-01T09:00:00Z",
             "message": "The start type of the Background Intelligent Transfer Service service was changed from demand start to auto start."},
            {"source": "Service Control Manager", "event_id": 7040,
             "timestamp": "2026-12-01T10:00:00Z",
             "message": "The start type of the Background Intelligent Transfer Service service was changed from auto start to demand start."},
        ]
        result = analyze_service_history(self.service, events)
        self.assertTrue(result["repeated_startup_type_change"])
        self.assertEqual(result["startup_type_changes"][0]["from"], "demand start")
        self.assertTrue(all(change["actor_identified"] is False for change in result["startup_type_changes"]))

    def test_no_recovery_actions_flag_only_when_config_is_readable_and_failures_exist(self):
        failure = {"source": "Service Control Manager", "event_id": 7000,
                   "message": "The BITS service failed to start."}
        missing = analyze_service_history(self.service, [failure],
                                          {"status": "available", "has_actions": False, "actions": []})
        unavailable = analyze_service_history(self.service, [failure],
                                              {"status": "unavailable", "has_actions": None})
        self.assertTrue(missing["missing_recovery_actions"])
        self.assertFalse(unavailable["missing_recovery_actions"])


if __name__ == "__main__":
    unittest.main()
