"""Mocked tests for the dashboard's read-only subsystem analysis dispatch."""
import unittest
from unittest.mock import patch

from dashboard.analysis import EXTRA_TOOLS_FOR_SUBSYSTEM, analyze_general, analyze_subsystem


class DashboardAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = {
            "cpu": 88.0,
            "ram": 88.0,
            "ram_available_gb": 1.2,
            "disk": 94.0,
            "disk_path": "C:\\",
            "disk_total_gb": 500.0,
            "disk_used_gb": 470.0,
            "disk_free_gb": 30.0,
            "network": {"internet_reachable": True, "dns_working": False,
                        "latency_ms": 44.0, "packet_loss_pct": 0.0,
                        "problems": ["DNS failure"], "active_adapters": [{"name": "Wi-Fi"}]},
            "issues": ["High CPU Usage", "High RAM Usage", "Low Disk Space", "Network Issue"],
        }
        self.evidence = {
            "analyze_high_cpu": [
                {"pid": 4310, "name": "worker.exe", "cpu": 76.0, "ram": 2.0},
                {"pid": 4311, "name": "editor.exe", "cpu": 30.0, "ram": 4.0},
            ],
            "analyze_high_ram": [
                {"name": "chrome.exe", "total_ram": 25.0, "process_count": 2,
                 "processes": [{"pid": 5010, "ram": 15.0}, {"pid": 5011, "ram": 10.0}]},
                {"name": "unlisted.exe", "total_ram": 12.0, "process_count": 1,
                 "processes": [{"pid": 5020, "ram": 12.0}]},
            ],
            "preview_temp_cleanup": {"file_count": 4, "potential_space_mb": 31.5},
            "analyze_network": self.snapshot["network"],
            "analyze_ram_workload": {"startup_apps": [], "background_apps": [], "browsers": [], "errors": []},
        }

    def _exercise_subsystem(self, subsystem, tool, expected_issue, action, evidence_key):
        executed = []

        def fake_investigation(requested_tool):
            executed.append(requested_tool)
            return {"status": "completed", "tool": requested_tool,
                    "result": self.evidence[requested_tool]}

        decision = {"issue": expected_issue, "selected_action": action,
                    "root_cause": f"{subsystem} cause", "reason": "Mocked safe recommendation",
                    "target_pid": 4310 if subsystem == "CPU" else 5010 if subsystem == "RAM" else None,
                    "target_process": "worker.exe" if subsystem == "CPU" else "chrome.exe" if subsystem == "RAM" else None}
        with patch("agent.agent_controller.execute_investigation", side_effect=fake_investigation), \
             patch("agent.agent_controller.decide_healing_actions", return_value=[decision]) as decide, \
             patch("agent.agent_controller.validate_decision",  # mocked decider = pre-validated
                   side_effect=lambda d, *a, **k: d), \
             patch("healing.safety_gate._is_admin", new=lambda: True):  # plumbing test, not the gate
            result = analyze_subsystem(self.snapshot, subsystem)

        # RAM also collects the read-only workload evidence its AI-proposable repairs need.
        self.assertEqual(executed, [tool, *EXTRA_TOOLS_FOR_SUBSYSTEM.get(subsystem, ())])
        self.assertEqual(result["evidence"][evidence_key], self.evidence[tool])
        self.assertEqual(result["decisions"][0]["selected_action"], action)
        self.assertEqual(result["decisions"][0]["issue"], expected_issue)
        scoped_input = decide.call_args.args[0]
        metric_key = {"CPU": "cpu", "RAM": "ram", "Disk": "disk", "Network": "network"}[subsystem]
        # Python history summary is added, but scoped to this subsystem's issue only.
        self.assertEqual(set(scoped_input), {"issues", metric_key, "history_context"})
        self.assertEqual(list(scoped_input["history_context"]["issues"]), [expected_issue])
        self.assertEqual(scoped_input["issues"], [expected_issue])
        self.assertEqual(decide.call_args.args[1], [
            {"tool": name, "result": {"status": "completed", "tool": name,
                                       "result": self.evidence[name]}}
            for name in (tool, *EXTRA_TOOLS_FOR_SUBSYSTEM.get(subsystem, ()))
        ])
        self.assertIn(f"{subsystem} cause", result["diagnosis"])
        return result

    def test_cpu_analyze_uses_cpu_investigation_and_process_evidence(self):
        result = self._exercise_subsystem("CPU", "analyze_high_cpu", "High CPU Usage",
                                          "reduce_process_priority", "top_cpu_processes")
        self.assertEqual(result["evidence"]["eligible_priority_target"]["pid"], 4310)

    def test_ram_analyze_uses_ram_investigation_and_approved_candidates(self):
        result = self._exercise_subsystem("RAM", "analyze_high_ram", "High RAM Usage",
                                          "restart_approved_app", "top_memory_applications")
        self.assertEqual([x["name"] for x in result["evidence"]["approved_app_candidates"]], ["chrome.exe"])
        self.assertTrue(result["evidence"]["approved_app_candidates"][0]["can_restart"])

    def test_disk_analyze_uses_preview_without_claiming_execution(self):
        result = self._exercise_subsystem("Disk", "preview_temp_cleanup", "Low Disk Space",
                                          "temp_cleanup", "investigation")
        self.assertEqual(result["evidence"]["cleanup_mode"], "approval_required")
        self.assertEqual(result["evidence"]["metrics"]["free_gb"], 30.0)

    def test_network_analyze_uses_network_monitor_evidence(self):
        result = self._exercise_subsystem("Network", "analyze_network", "Network Issue",
                                          "flush_dns", "network")
        self.assertEqual(result["evidence"]["network"]["problems"], ["DNS failure"])

    def test_general_analysis_is_separate_and_uses_general_diagnosis(self):
        requested = []

        def fake_investigation(tool):
            requested.append(tool)
            return {"status": "completed", "tool": tool, "result": self.evidence[tool]}

        with patch("agent.agent_controller.execute_investigation", side_effect=fake_investigation), \
             patch("diagnosis.ai_diagnosis.diagnose_system", return_value="Overall mocked diagnosis") as diagnose:
            result = analyze_general(self.snapshot)

        self.assertEqual(set(requested), set(self.evidence))
        self.assertEqual(result["subsystem"], "General")
        self.assertEqual(result["diagnosis"], "Overall mocked diagnosis")
        diagnose.assert_called_once()
        self.assertEqual(diagnose.call_args.args[3], self.snapshot["issues"])


if __name__ == "__main__":
    unittest.main()
