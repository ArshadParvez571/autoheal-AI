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
                  "target_process": name, "target_device": None,
                  "proposal_id": f"candidate-start-{name}"}]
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
        "candidate_id": f"candidate-start-{name}",  # the Python-built candidate the AI chose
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
            {"selected_action": "rescan_windows_device", "target_device": "USB\\MOCK\\1",
             "proposal_id": "candidate-rescan"}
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
            "candidate_id": "candidate-rescan",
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
            {"selected_action": "temp_cleanup", "proposal_id": "candidate-cleanup"}
        ]}
        decision = {
            "issue_id": agent_controller._os_finding_id(finding),
            "diagnosis": "A read-only preview found eligible temporary files.",
            "supporting_evidence": [{"tool": "preview_temp_cleanup", "path": "/file_count"}],
            "possible_causes": [], "unknowns": [], "repair_required": True,
            "selected_action": "temp_cleanup", "target": {}, "parameters": {},
            "reason": "An existing cleanup proposal and positive preview are present.",
            "confidence": "high", "manual_review": {"required": False, "recommendation": ""},
            "candidate_id": "candidate-cleanup",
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



def _audiosrv_context():
    """Monitored services in monitoring/os_services.py order; Audiosrv is index 5."""
    names = ["wuauserv", "WinDefend", "MpsSvc", "Dhcp", "Dnscache", "Audiosrv"]
    rows = [{"service": {"name": name, "status": "Running", "start_type": "Automatic",
                         "state_expectation": "should_run", "healthy": True},
             "diagnosis": {"service_name": name, "confirmed_evidence": []},
             "relevant_events": []} for name in names]
    rows[5]["service"].update(status="Stopped", healthy=False)
    system_data, _, decision = _service_context(name="Audiosrv")
    investigations = [{
        "tool": "investigate_windows_services",
        "result": {"status": "completed", "tool": "investigate_windows_services",
                   "result": {"services": rows, "summary": {}}},
    }]
    decision = {**decision, "supporting_evidence": [
        {"tool": "investigate_windows_services", "path": "/services/5/service/name"}]}
    return system_data, investigations, decision


class OSDecisionPromptEvidenceRootTests(unittest.TestCase):
    """The OS AI prompt shares one evidence-pointer root with validate_os_decision."""

    def _decide(self, system_data, investigations, decision=None, *, admin=True, content=None):
        fake_client = MagicMock()
        if content is None:
            fake_client.chat.completions.create.return_value = _response(decision)
        else:
            fake_client.chat.completions.create.return_value = SimpleNamespace(choices=[
                SimpleNamespace(message=SimpleNamespace(content=content))])
        with patch.object(agent_controller, "client", fake_client), \
             patch("healing.os_service_healing._is_administrator", return_value=admin), \
             patch.object(agent_controller.os_recovery_cooldown, "active", return_value=False), \
             patch.object(agent_controller, "execute_auto_repair") as execute, \
             patch("healing.os_service_healing.start_approved_service") as start_service:
            results = agent_controller.decide_os_healing_actions(system_data, investigations)
        execute.assert_not_called()
        start_service.assert_not_called()
        return results, fake_client

    @staticmethod
    def _prompt_input(fake_client):
        messages = fake_client.chat.completions.create.call_args.kwargs["messages"]
        prompt = messages[-1]["content"]
        return prompt, json.loads(prompt.split("INPUT DATA:\n", 1)[1])

    def test_prompt_sends_unwrapped_results_validator_uses(self):
        system_data, investigations, decision = _audiosrv_context()
        _, fake_client = self._decide(system_data, investigations, decision)
        prompt, data = self._prompt_input(fake_client)
        self.assertNotIn("investigations", data)
        self.assertEqual(data["investigation_results"],
                         json.loads(json.dumps(agent_controller._os_investigation_payloads(investigations))))
        self.assertEqual(data["investigation_results"]["investigate_windows_services"]
                         ["services"][5]["service"]["name"], "Audiosrv")
        self.assertEqual(data["investigation_status"],
                         [{"tool": "investigate_windows_services", "status": "completed"}])
        self.assertIn("starts at investigation_results[tool]", prompt)
        self.assertIn('"path":"/services/5/service/name"', prompt)

    def test_unwrapped_pointer_citation_passes_evidence_validation(self):
        system_data, investigations, decision = _audiosrv_context()
        results, _ = self._decide(system_data, investigations, decision)
        self.assertEqual(results[0]["selected_action"], "start_windows_service")
        self.assertEqual(results[0]["target_process"], "Audiosrv")
        self.assertEqual(results[0]["supporting_evidence"], decision["supporting_evidence"])

    def test_old_wrapped_pointer_is_still_rejected(self):
        system_data, investigations, decision = _audiosrv_context()
        decision["supporting_evidence"] = [
            {"tool": "investigate_windows_services", "path": "/result/services/5/service/name"}]
        results, _ = self._decide(system_data, investigations, decision)
        self.assertEqual(results[0]["selected_action"], "manual_review")
        self.assertIn("missing value", results[0]["reason"])

    def test_empty_evidence_is_still_rejected(self):
        system_data, investigations, decision = _audiosrv_context()
        decision["supporting_evidence"] = []
        results, _ = self._decide(system_data, investigations, decision)
        self.assertEqual(results[0]["selected_action"], "manual_review")
        self.assertEqual(results[0]["reason"],
                         "A repair recommendation must cite at least one validated investigation result.")

    def test_tool_not_run_or_wrong_service_pointer_is_rejected(self):
        system_data, investigations, decision = _audiosrv_context()
        for evidence in ([{"tool": "investigate_hardware_devices", "path": "/devices/0"}],
                         [{"tool": "investigate_windows_services", "path": "/services/0/service/name"}]):
            with self.subTest(evidence=evidence):
                results, _ = self._decide(system_data, investigations,
                                          {**decision, "supporting_evidence": evidence})
                self.assertEqual(results[0]["selected_action"], "manual_review")

    def test_admin_is_still_required_with_valid_evidence(self):
        system_data, investigations, decision = _audiosrv_context()
        results, _ = self._decide(system_data, investigations, decision, admin=False)
        self.assertEqual(results[0]["selected_action"], "manual_review")
        self.assertIn("Administrator", results[0]["reason"])

    def test_failed_tool_is_listed_in_status_but_not_citable(self):
        system_data, investigations, decision = _audiosrv_context()
        failed = [{"tool": "investigate_windows_services",
                   "result": {"status": "failed", "tool": "investigate_windows_services",
                              "error": "provider unavailable"}}]
        results, fake_client = self._decide(system_data, failed, decision)
        _, data = self._prompt_input(fake_client)
        self.assertEqual(data["investigation_results"], {})
        self.assertEqual(data["investigation_status"],
                         [{"tool": "investigate_windows_services", "status": "failed"}])
        self.assertEqual(results[0]["selected_action"], "manual_review")

    def test_low_confidence_unavailable_and_invalid_json_stay_manual(self):
        system_data, investigations, decision = _audiosrv_context()
        results, _ = self._decide(system_data, investigations, {**decision, "confidence": "low"})
        self.assertEqual(results[0]["reason"], "Low-confidence OS decisions require manual review.")
        results, _ = self._decide(system_data, investigations, content="not json")
        self.assertEqual(results[0]["selected_action"], "manual_review")
        self.assertTrue(results[0]["ai_unavailable"])
        with patch.object(agent_controller, "client", None):
            results = agent_controller.decide_os_healing_actions(system_data, investigations)
        self.assertEqual(results[0]["selected_action"], "manual_review")
        self.assertTrue(results[0]["ai_unavailable"])


class ServiceStartCitationTests(unittest.TestCase):
    """Audiosrv live case: a start must cite the exact service's name pointer."""

    STATE_REFS = [{"tool": "investigate_windows_services", "path": f"/services/5/service/{field}"}
                  for field in ("status", "start_type", "state_expectation", "healthy")]

    def _validate(self, decision, system_data, investigations, *, cooldown=False):
        with patch("healing.os_service_healing._is_administrator", return_value=True), \
             patch.object(agent_controller.os_recovery_cooldown, "active", return_value=cooldown):
            return agent_controller.validate_os_decision(decision, system_data, investigations)

    def test_prompt_states_the_required_target_citations(self):
        system_data, investigations, decision = _audiosrv_context()
        fake_client = MagicMock()
        fake_client.chat.completions.create.return_value = _response(decision)
        with patch.object(agent_controller, "client", fake_client), \
             patch("healing.os_service_healing._is_administrator", return_value=True), \
             patch.object(agent_controller.os_recovery_cooldown, "active", return_value=False):
            agent_controller.decide_os_healing_actions(system_data, investigations)
        prompt = fake_client.chat.completions.create.call_args.kwargs["messages"][-1]["content"]
        self.assertIn("Required target citations", prompt)
        self.assertIn("investigate_windows_services /services/<i>/service/name", prompt)
        self.assertIn("/devices/<i>/device/instance_id", prompt)
        self.assertIn("preview_temp_cleanup /file_count", prompt)

    def test_state_citations_plus_name_citation_pass(self):
        system_data, investigations, decision = _audiosrv_context()
        decision["supporting_evidence"] = [*self.STATE_REFS, *decision["supporting_evidence"]]
        result = self._validate(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "start_windows_service")
        self.assertEqual(result["target_process"], "Audiosrv")

    def test_state_citations_without_name_are_still_rejected_with_a_clear_reason(self):
        system_data, investigations, decision = _audiosrv_context()
        decision["supporting_evidence"] = list(self.STATE_REFS)
        result = self._validate(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")
        self.assertIn("/service/name", result["reason"])
        self.assertEqual(result["ai_proposed_action"], "start_windows_service")

    def test_name_of_another_service_is_rejected(self):
        system_data, investigations, decision = _audiosrv_context()
        decision["supporting_evidence"] = [
            {"tool": "investigate_windows_services", "path": "/services/0/service/name"}]
        result = self._validate(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")
        self.assertIn("/service/name", result["reason"])

    def test_cooldown_and_eligibility_rejections_name_their_cause(self):
        system_data, investigations, decision = _audiosrv_context()
        cooled = self._validate(decision, system_data, investigations, cooldown=True)
        self.assertEqual(cooled["selected_action"], "manual_review")
        self.assertIn("cooldown", cooled["reason"])
        rows = investigations[0]["result"]["result"]["services"]
        rows[5]["service"]["healthy"] = True        # no longer eligible to start
        ineligible = self._validate(decision, system_data, investigations)
        self.assertEqual(ineligible["selected_action"], "manual_review")
        self.assertIn("eligibility policy", ineligible["reason"])

    def test_missing_service_row_is_rejected(self):
        system_data, investigations, decision = _audiosrv_context()
        del investigations[0]["result"]["result"]["services"][5]
        decision["supporting_evidence"] = [
            {"tool": "investigate_windows_services", "path": "/services/0/service/name"}]
        result = self._validate(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")
        self.assertIn("no row for this exact service", result["reason"])


RESTORE = "restore_service_startup_type"


def _two_candidate_context():
    """BITS with two Python-built candidates, plus a candidate for another service."""
    system_data, investigations, decision = _service_context()
    system_data["os_proposals"] = [
        *system_data["os_proposals"],
        {"selected_action": RESTORE, "target_process": "BITS", "target_device": None,
         "finding_category": "Windows service", "finding_target": "BITS",
         "proposal_id": "candidate-restore-BITS", "reason": "Startup type was changed."},
        {"issue": "Windows Service Issue", "selected_action": "start_windows_service",
         "target_process": "W32Time", "target_device": None, "proposal_id": "candidate-start-W32Time"},
    ]
    return system_data, investigations, decision


class OSRepairCandidateChoiceTests(unittest.TestCase):
    """The AI chooses among Python-built candidates; Python still validates everything."""

    def _validate(self, decision, system_data, investigations, *, admin=True, restore_enabled=True):
        with patch("healing.os_service_healing._is_administrator", return_value=admin), \
             patch("healing.os_command.is_administrator", return_value=admin), \
             patch.object(agent_controller.os_recovery_cooldown, "active", return_value=False), \
             patch.object(agent_controller._os_extended, "finding_justifies", return_value=True), \
             patch("config.OS_ALLOW_SERVICE_STARTUP_RESTORE", restore_enabled, create=True):
            return agent_controller.validate_os_decision(decision, system_data, investigations)

    def test_candidates_are_only_this_findings_proposals(self):
        system_data, _, _ = _two_candidate_context()
        finding = system_data["os_findings"][0]
        ids = [item["proposal_id"] for item in agent_controller.os_repair_candidates(
            finding, system_data["os_proposals"])]
        self.assertEqual(ids, ["candidate-start-BITS", "candidate-restore-BITS"])

    def test_prompt_lists_candidates_with_exact_targets_and_registry_facts(self):
        system_data, investigations, decision = _two_candidate_context()
        fake_client = MagicMock()
        fake_client.chat.completions.create.return_value = _response(decision)
        with patch.object(agent_controller, "client", fake_client), \
             patch("healing.os_service_healing._is_administrator", return_value=True), \
             patch.object(agent_controller.os_recovery_cooldown, "active", return_value=False), \
             patch.object(agent_controller, "execute_auto_repair") as execute:
            agent_controller.decide_os_healing_actions(system_data, investigations)
        execute.assert_not_called()
        prompt = fake_client.chat.completions.create.call_args.kwargs["messages"][-1]["content"]
        data = json.loads(prompt.split("INPUT DATA:\n", 1)[1])
        self.assertIn("Choose repairs only from repair_candidates", prompt)
        candidates = data["repair_candidates"][decision["issue_id"]]
        self.assertEqual([item["candidate_id"] for item in candidates],
                         ["candidate-start-BITS", "candidate-restore-BITS"])
        self.assertEqual(candidates[0]["target"], {"service_name": "BITS"})
        self.assertEqual(candidates[1]["target"], {"service_name": "BITS"})
        for item in candidates:
            self.assertTrue(item["requires_admin"])
            self.assertIn("risk_level", item)
            self.assertIn("reversible", item)

    def test_ai_can_choose_either_eligible_candidate(self):
        system_data, investigations, decision = _two_candidate_context()
        start = self._validate(decision, system_data, investigations)
        self.assertEqual(start["selected_action"], "start_windows_service")
        self.assertEqual(start["candidate_id"], "candidate-start-BITS")
        restore = self._validate({**decision, "selected_action": RESTORE,
                                  "candidate_id": "candidate-restore-BITS"},
                                 system_data, investigations)
        self.assertEqual(restore["selected_action"], RESTORE)
        self.assertEqual(restore["candidate_id"], "candidate-restore-BITS")
        self.assertEqual(restore["target_process"], "BITS")
        self.assertTrue(restore["requires_approval"])

    def test_missing_unknown_foreign_or_mismatched_candidate_is_rejected(self):
        system_data, investigations, decision = _two_candidate_context()
        for candidate_id, action in ((None, "start_windows_service"),
                                     ("invented-id", "start_windows_service"),
                                     ("candidate-start-W32Time", "start_windows_service"),
                                     ("candidate-restore-BITS", "start_windows_service"),
                                     ("candidate-start-BITS", RESTORE)):
            with self.subTest(candidate_id=candidate_id, action=action):
                chosen = {**decision, "selected_action": action}
                chosen.pop("candidate_id")
                if candidate_id is not None:
                    chosen["candidate_id"] = candidate_id
                result = self._validate(chosen, system_data, investigations)
                self.assertEqual(result["selected_action"], "manual_review")
                self.assertIn("candidate_id", result["reason"])

    def test_wrong_target_for_a_valid_candidate_is_rejected(self):
        system_data, investigations, decision = _two_candidate_context()
        result = self._validate({**decision, "selected_action": RESTORE,
                                 "candidate_id": "candidate-restore-BITS",
                                 "target": {"service_name": "W32Time"}},
                                system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")

    def test_valid_candidate_still_needs_admin_evidence_and_enabled_switch(self):
        system_data, investigations, decision = _two_candidate_context()
        restore = {**decision, "selected_action": RESTORE, "candidate_id": "candidate-restore-BITS"}
        no_admin = self._validate(restore, system_data, investigations, admin=False)
        self.assertIn("Administrator", no_admin["reason"])
        disabled = self._validate(restore, system_data, investigations, restore_enabled=False)
        self.assertIn("disabled", disabled["reason"])
        no_evidence = self._validate({**restore, "supporting_evidence": []}, system_data, investigations)
        self.assertIn("must cite", no_evidence["reason"])
        low = self._validate({**restore, "confidence": "low"}, system_data, investigations)
        self.assertIn("Low-confidence", low["reason"])

    def test_finding_without_candidates_only_gets_manual_review(self):
        system_data, investigations, decision = _service_context()
        system_data["os_proposals"] = []
        result = self._validate(decision, system_data, investigations)
        self.assertEqual(result["selected_action"], "manual_review")
        manual = self._validate({**decision, "selected_action": "manual_review", "repair_required": False,
                                 "candidate_id": None,
                                 "manual_review": {"required": True, "recommendation": "Check it."}},
                                system_data, investigations)
        self.assertEqual(manual["selected_action"], "manual_review")
        self.assertEqual(manual["reason"], "Check it.")


if __name__ == "__main__":
    unittest.main()
