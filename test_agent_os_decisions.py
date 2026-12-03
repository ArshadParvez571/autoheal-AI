"""Mocked OS recommendation and strict Python validation tests."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent import agent_controller


def _service_context(name="BITS", state="Stopped", startup="Automatic",
                     expectation="should_run", healthy=False):
    finding = {
        "category": "Windows service", "target": name, "status": state,
        "issue": f"{name} is {state}", "rule_based_explanation": "Current service monitor finding.",
    }
    service_row = {
        "service": {"name": name, "status": state, "start_type": startup,
                    "state_expectation": expectation, "healthy": healthy},
        "diagnosis": {"service_name": name, "current_status": state,
                      "startup_type": startup, "state_expectation": expectation},
        "relevant_events": [],
    }
    investigations = [{
        "tool": "investigate_windows_services",
        "result": {"status": "completed", "tool": "investigate_windows_services",
                   "result": {"services": [service_row], "summary": {},
                              "service_errors": [], "recovery_errors": []}},
    }]
    proposals = [{"issue": "Windows Service Issue", "selected_action": "start_windows_service",
                  "target_process": name, "target_device": None}]
    system_data = {"os_findings": [finding], "os_proposals": proposals}
    issue_id = agent_controller._os_finding_id(finding)
    decision = {
        "issue_id": issue_id,
        "diagnosis": f"{name} is stopped while policy expects it to run.",
        "supporting_evidence": [{"tool": "investigate_windows_services",
                                 "path": "/services/0/service/name"}],
        "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "target": {"service_name": name},
        "parameters": {}, "reason": "Current policy expects this service to run.",
        "confidence": "high",
        "manual_review": {"required": False, "recommendation": ""},
    }
    return system_data, investigations, decision


def _response(decision):
    return SimpleNamespace(choices=[SimpleNamespace(
        message=SimpleNamespace(content=json.dumps({"decisions": [decision]}))
    )])


class OSDecisionValidationTests(unittest.TestCase):
    def test_valid_supported_service_recommendation_is_structured_and_not_executed(self):
        system_data, investigations, decision = _service_context()
        fake_client = MagicMock()
        fake_client.chat.completions.create.return_value = _response(decision)
        with patch.object(agent_controller, "client", fake_client), \
             patch("healing.os_service_healing._is_administrator", return_value=True), \
             patch.object(agent_controller, "execute_auto_repair") as execute, \
             patch("healing.os_service_healing.start_approved_service") as start_service, \
             patch("healing.os_device_healing.rescan_approved_device") as rescan_device, \
             patch("healing.event_log_healing.dispatch_event_repair") as dispatch_event, \
             patch("healing.network_repair.execute_network_repair_action") as network_repair:
            results = agent_controller.decide_os_healing_actions(system_data, investigations)
        fake_client.chat.completions.create.assert_called_once()
        self.assertEqual(results[0]["selected_action"], "start_windows_service")
        self.assertEqual(results[0]["target_process"], "BITS")
        self.assertEqual(results[0]["issue_id"], decision["issue_id"])
        execute.assert_not_called()
        start_service.assert_not_called()
        rescan_device.assert_not_called()
        dispatch_event.assert_not_called()
        network_repair.assert_not_called()

    def test_valid_existing_device_rescan_recommendation(self):
        finding = {"category": "Device", "target": "USB Audio", "instance_id": "USB\\MOCK\\1",
                   "status": "Error", "issue": "Device code 10."}
        device = {"name": "USB Audio", "device_class": "Audio", "status": "Error",
                  "config_manager_error_code": 10, "instance_id": "USB\\MOCK\\1",
                  "hardware_ids": []}
        report = agent_controller._investigate_hardware_devices({
            "hardware": {}, "device_health": {"devices": [device], "summary": {}, "errors": []}
        })
        investigations = [{"tool": "investigate_hardware_devices",
                           "result": {"status": "completed", "tool": "investigate_hardware_devices",
                                      "result": report}}]
        system_data = {"os_findings": [finding], "os_proposals": [
            {"selected_action": "rescan_windows_device", "target_device": "USB\\MOCK\\1"}
        ]}
        decision = {
            "issue_id": agent_controller._os_finding_id(finding),
            "diagnosis": "The exact audio device reports a recoverable code.",
            "supporting_evidence": [{"tool": "investigate_hardware_devices",
                                     "path": "/devices/0/device/instance_id"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "rescan_windows_device",
            "target": {"device_instance_id": "USB\\MOCK\\1"}, "parameters": {},
            "reason": "The current allowlisted classification and proposal support a rescan.",
            "confidence": "high", "manual_review": {"required": False, "recommendation": ""},
        }
        with patch("healing.os_device_healing._is_administrator", return_value=True), \
             patch("healing.os_recovery_cooldown.active", return_value=False):
            result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "rescan_windows_device")
        self.assertEqual(result["target_device"], "USB\\MOCK\\1")

    def test_valid_existing_temp_cleanup_recommendation(self):
        finding = {"category": "Disk cleanup", "target": "Eligible temporary files",
                   "status": "2 files", "issue": "Eligible temporary files were previewed."}
        investigation = {"tool": "preview_temp_cleanup",
                         "result": {"status": "completed", "tool": "preview_temp_cleanup",
                                    "result": {"file_count": 2, "errors": []}}}
        system_data = {"os_findings": [finding], "os_proposals": [
            {"selected_action": "temp_cleanup"}
        ]}
        decision = {
            "issue_id": agent_controller._os_finding_id(finding),
            "diagnosis": "A read-only preview found eligible temporary files.",
            "supporting_evidence": [{"tool": "preview_temp_cleanup", "path": "/file_count"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "temp_cleanup", "target": {}, "parameters": {},
            "reason": "An existing cleanup proposal and positive preview are present.",
            "confidence": "high", "manual_review": {"required": False, "recommendation": ""},
        }
        result = agent_controller.validate_os_decision(decision, system_data, [investigation])
        self.assertEqual(result["selected_action"], "temp_cleanup")

    def test_unsupported_action_falls_back_to_manual_review(self):
        system_data, investigations, decision = _service_context()
        decision["selected_action"] = "run_shell_command"
        with patch("healing.os_service_healing._is_administrator", return_value=True):
            result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")
        self.assertFalse(result["repair_required"])

    def test_unknown_issue_id_falls_back_to_manual_review(self):
        system_data, investigations, decision = _service_context()
        decision["issue_id"] = "not-a-current-finding"
        result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")

    def test_invalid_evidence_reference_falls_back_to_manual_review(self):
        system_data, investigations, decision = _service_context()
        decision["supporting_evidence"] = [{"tool": "investigate_windows_services",
                                             "path": "/services/99/service/name"}]
        with patch("healing.os_service_healing._is_administrator", return_value=True):
            result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")

    def test_wuauserv_update_evidence_reference_is_valid_and_traceable(self):
        system_data, service_investigations, decision = _service_context(
            name="wuauserv", startup="Manual",
            expectation="may_be_stopped_when_idle", healthy=True,
        )
        update_tool = {
            "tool": "investigate_windows_updates",
            "result": {"status": "completed", "tool": "investigate_windows_updates",
                       "result": {"evidence": {
                           "pending_updates_availability": "empty",
                           "history_availability": "available",
                           "pending_update_records": [],
                           "recent_activity": [{"result_code": 2}],
                       }, "diagnosis": {"findings": []}}},
        }
        decision.update({
            "repair_required": False, "selected_action": "no_action",
            "target": {}, "reason": "Update evidence shows no pending updates.",
            "confidence": "medium",
            "supporting_evidence": [{"tool": "investigate_windows_services",
                                     "path": "/services/0/service/name"},
                                    {"tool": "investigate_windows_updates",
                                     "path": "/evidence/pending_updates_availability"}],
        })
        result = agent_controller.validate_os_decision(
            decision, system_data, service_investigations + [update_tool]
        )
        self.assertEqual(result["selected_action"], "no_action")
        self.assertEqual(result["supporting_evidence"][1]["tool"], "investigate_windows_updates")

    def test_update_evidence_reference_is_rejected_for_bits_or_invalid_path(self):
        for name, path in (("BITS", "/evidence/pending_updates_availability"),
                            ("wuauserv", "/evidence/not_a_real_field")):
            with self.subTest(name=name, path=path):
                system_data, investigations, decision = _service_context(name=name)
                investigations.append({
                    "tool": "investigate_windows_updates",
                    "result": {"status": "completed", "tool": "investigate_windows_updates",
                               "result": {"evidence": {"pending_updates_availability": "empty"}}},
                })
                decision.update({"repair_required": False, "selected_action": "no_action",
                                 "target": {}, "confidence": "medium",
                                 "supporting_evidence": [{"tool": "investigate_windows_updates",
                                                          "path": path}]})
                result = agent_controller.validate_os_decision(decision, system_data, investigations)
                self.assertEqual(result["selected_action"], "manual_review")

    def test_target_mismatch_falls_back_to_manual_review(self):
        system_data, investigations, decision = _service_context()
        decision["target"]["service_name"] = "wuauserv"
        with patch("healing.os_service_healing._is_administrator", return_value=True):
            result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")

    def test_missing_required_target_or_parameters_falls_back_to_manual_review(self):
        system_data, investigations, decision = _service_context()
        del decision["target"]
        with patch("healing.os_service_healing._is_administrator", return_value=True):
            missing_target = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(missing_target["selected_action"], "manual_review")

        _, _, decision = _service_context()
        decision["parameters"] = {"command": "sc.exe start BITS"}
        with patch("healing.os_service_healing._is_administrator", return_value=True):
            injected_parameters = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(injected_parameters["selected_action"], "manual_review")

    def test_normal_stopped_wuauserv_does_not_recommend_a_repair(self):
        system_data, investigations, decision = _service_context(
            name="wuauserv", startup="Manual",
            expectation="may_be_stopped_when_idle", healthy=True,
        )
        with patch("healing.os_service_healing._is_administrator", return_value=True):
            result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")
        self.assertFalse(result["repair_required"])
        self.assertTrue(result["manual_review"]["required"])

    def test_unsupported_update_category_is_manual_review_only(self):
        finding = {"category": "Windows Update", "target": "KB123", "status": "pending",
                   "issue": "Update is pending."}
        system_data = {"os_findings": [finding], "os_proposals": []}
        issue_id = agent_controller._os_finding_id(finding)
        decision = {
            "issue_id": issue_id, "diagnosis": "An update is pending.",
            "supporting_evidence": [], "possible_causes": [], "unknowns": [],
            "repair_required": True, "selected_action": "temp_cleanup", "target": {},
            "parameters": {}, "reason": "Attempt cleanup.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""},
        }
        result = agent_controller.validate_os_decision(decision, system_data, [])
        self.assertEqual(result["selected_action"], "manual_review")

    def test_missing_schema_fields_fall_back_to_manual_review(self):
        system_data, investigations, decision = _service_context()
        del decision["confidence"]
        result = agent_controller.validate_os_decision(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")


class ExistingDecisionRegressionTests(unittest.TestCase):
    def test_cpu_target_validation_remains_unchanged(self):
        process = {"pid": 1234, "name": "worker.exe", "cpu": 80}
        decision = {"issue": "High CPU Usage", "selected_action": "reduce_process_priority",
                    "target_pid": 1234, "target_process": "worker.exe", "reason": "CPU evidence"}
        result = agent_controller.validate_decision(
            decision, {"cpu": 80, "issues": ["High CPU Usage"]},
            [{"tool": "analyze_high_cpu", "result": {"status": "completed", "result": [process]}}],
        )
        self.assertEqual(result["selected_action"], "reduce_process_priority")
        self.assertEqual(result["target_pid"], 1234)

    def test_ram_allowlist_validation_remains_unchanged(self):
        decision = {"issue": "High RAM Usage", "selected_action": "close_approved_app",
                    "target_pid": 4321, "target_process": "chrome.exe", "reason": "RAM evidence"}
        apps = [{"name": "chrome.exe", "processes": [{"pid": 4321, "ram": 20}]}]
        result = agent_controller.validate_decision(
            decision, {"ram": 80, "issues": ["High RAM Usage"]},
            [{"tool": "analyze_high_ram", "result": {"status": "completed", "result": apps}}],
        )
        self.assertEqual(result["selected_action"], "close_approved_app")
        self.assertEqual(result["target_process"], "chrome.exe")


if __name__ == "__main__":
    unittest.main()
