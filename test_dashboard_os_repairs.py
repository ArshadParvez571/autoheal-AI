"""Dashboard OS proposal collection and approval dispatch tests."""

import ast
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from dashboard.os_repairs import (
    assign_os_proposals,
    build_unified_issue_register,
    collect_os_repair_scan,
    os_finding_identity,
    os_finding_render_identity,
    os_repair_action_label,
    os_repair_button_keys,
    summarize_unified_issues,
)
from dashboard.approval_dispatch import dispatch_approved_repair
from healing import os_recovery_cooldown
from healing.repair_approval import build_approval_request


class DashboardOSRepairsTests(unittest.TestCase):
    def setUp(self):
        os_recovery_cooldown.clear()

    def test_dashboard_app_parses(self):
        app_path = Path(__file__).parent / "dashboard" / "app.py"
        ast.parse(app_path.read_text(encoding="utf-8"), filename=str(app_path))

    def test_dashboard_summary_export_preserves_all_classification_totals(self):
        issues = [
            {"finding_bucket": "repairable_active"},
            {"finding_bucket": "manual_recovery"},
            {"finding_bucket": "active"},
            {"finding_bucket": "historical"},
            {"finding_bucket": "informational"},
            {"finding_bucket": "monitoring_limitation"},
        ]
        totals = summarize_unified_issues(issues)
        self.assertEqual(totals["active_issues"], 3)
        self.assertEqual(totals["repairable_active"], 1)
        self.assertEqual(totals["manual_recovery"], 1)
        self.assertEqual(totals["historical"], 1)
        self.assertEqual(totals["informational"], 1)
        self.assertEqual(totals["monitoring_limitation"], 1)
        self.assertEqual(totals["total"], len(issues))

    def test_repeated_finding_renders_get_unique_stable_widget_keys(self):
        finding = {
            "category": "Event log", "target": "Provider", "status": "2 historical occurrence(s)",
            "event_ids": [1001], "source": "System",
        }
        duplicate_source = {**finding, "source": "Application"}
        proposal = {"proposal_id": "proposal-1"}
        self.assertEqual(os_finding_identity(finding), os_finding_identity(duplicate_source))

        raw_key = os_finding_render_identity(finding, "raw-3")
        section_key = os_finding_render_identity(duplicate_source, "event-history-1")
        self.assertEqual(raw_key, os_finding_render_identity(finding, "raw-3"))
        self.assertNotEqual(raw_key, section_key)
        self.assertNotEqual(
            os_repair_button_keys(finding, proposal, render_id="raw-3"),
            os_repair_button_keys(duplicate_source, proposal, render_id="event-history-1"),
        )
        widget_keys = lambda key: {
            f"ask_os_{key}", f"os_issue_chat_{key}",
            f"os_issue_ai_form_{key}", f"os_issue_question_{key}",
        }
        self.assertFalse(widget_keys(raw_key) & widget_keys(section_key))
        self.assertEqual(os_finding_identity(finding), os_finding_identity(duplicate_source))

    def test_unified_register_includes_activation_unknown_without_claiming_healthy(self):
        scan = {"report": {"activation": {"status": "permission_denied",
                                          "errors": ["Permission denied"]},
                           "issues": [], "errors": ["activation: permission denied"]},
                "issues": [], "proposals": []}
        issues = build_unified_issue_register(scan)
        activation = next(item for item in issues if item["category"] == "Windows activation")
        self.assertEqual(activation["classification"], "unknown")
        self.assertEqual(activation["confidence"], "low")
        self.assertNotEqual(activation["current_status"], "activated")

    def test_restart_crash_cards_keep_timeline_and_do_not_invent_actions(self):
        scan = collect_os_repair_scan({
            "services": {"services": []}, "device_health": {"devices": []},
            "event_logs": {"events": [
                {"source": "Microsoft-Windows-Kernel-Power", "event_id": 41,
                 "timestamp": "2026-12-01T10:00:00Z", "severity": "Critical",
                 "message": "Unexpected shutdown."},
                {"source": "Microsoft-Windows-TPM-WMI", "event_id": 17,
                 "timestamp": "2026-12-01T10:01:00Z", "severity": "Information",
                 "message": "TPM command issue."},
            ]}, "restart": {"restart_required": False}, "errors": [],
        })
        incident_cards = [item for item in scan["issues"] if item["category"] == "Restart & Crash"]
        self.assertEqual(len(incident_cards), 1)
        incident = incident_cards[0]["restart_incident"]
        self.assertEqual(len(incident["supporting_events"]), 2)
        self.assertEqual(incident["related_recovery_proposals"], [])
        self.assertEqual(scan["proposals"], [])

    def test_tpm_bitlocker_findings_are_separate_manual_cards_without_duplicate_event_cards(self):
        scan = collect_os_repair_scan({
            "services": {"services": []}, "device_health": {"devices": []},
            "event_logs": {"events": [
                {"source": "Microsoft-Windows-Kernel-Power", "event_id": 41,
                 "timestamp": "2026-12-01T10:00:00Z", "severity": "Critical",
                 "message": "Unexpected shutdown."},
                {"source": "Microsoft-Windows-TPM-WMI", "event_id": 17,
                 "timestamp": "2026-12-01T10:01:00Z", "severity": "Information",
                 "message": "TPM command failed."},
                {"source": "Microsoft-Windows-BitLocker-Driver", "event_id": 24641,
                 "timestamp": "2026-12-01T10:01:00Z", "severity": "Error",
                 "message": "BitLocker reported an error."},
            ]},
            "restart": {"restart_required": False},
            "security_health": {
                "tpm": {"present": True, "ready": False, "enabled": True,
                        "activated": True, "status": "Not ready"},
                "volumes": [{"mount_point": "C:", "status": "Protection off",
                             "volume_status": "FullyEncrypted", "protection_status": "Off"}],
                "tpm_errors": [], "bitlocker_errors": [], "errors": [],
            }, "errors": [],
        })
        security_cards = [item for item in scan["issues"] if item["category"] == "TPM & BitLocker"]
        self.assertEqual(len(security_cards), 2)
        self.assertEqual(scan["proposals"], [])
        self.assertFalse(any(item["category"] == "Event log" and
                             item["target"] in {"Microsoft-Windows-TPM-WMI", "Microsoft-Windows-BitLocker-Driver"}
                             for item in scan["issues"]))
        self.assertTrue(all(item["security_diagnosis"]["nearby_restart_incidents"]
                            for item in security_cards))

    def test_service_findings_merge_failure_and_startup_history_without_idle_bits_start(self):
        failure = {"source": "Service Control Manager", "event_id": 7031,
                   "timestamp": "2026-12-01T10:00:00Z", "severity": "Error",
                   "message": "The Background Intelligent Transfer Service service terminated unexpectedly."}
        scan = collect_os_repair_scan({
            "services": {"services": [{"name": "BITS", "display_name": "Background Intelligent Transfer Service",
                                         "status": "Stopped", "healthy": True, "start_type": "Manual",
                                         "state_expectation": "may_be_stopped_when_idle"}]},
            "service_recovery": {"services": {"BITS": {"status": "available", "has_actions": False,
                                                            "actions": [], "reset_period_seconds": 86400}}},
            "device_health": {"devices": []},
            "event_logs": {"events": [failure, dict(failure),
                {"source": "Service Control Manager", "event_id": 7040,
                 "timestamp": "2026-12-01T10:02:00Z", "severity": "Information",
                 "message": "The start type of the Background Intelligent Transfer Service service was changed from demand start to auto start."},
                {"source": "Service Control Manager", "event_id": 7040,
                 "timestamp": "2026-12-01T10:03:00Z", "severity": "Information",
                 "message": "The start type of the Background Intelligent Transfer Service service was changed from auto start to demand start."},
            ]},
            "restart": {"restart_required": False}, "errors": [],
        })
        services = [item for item in scan["issues"] if item["category"] == "Windows service"]
        self.assertEqual(len(services), 1)
        intelligence = services[0]["service_intelligence"]
        self.assertEqual(intelligence["failure_count"], 1)
        self.assertEqual(len(intelligence["startup_type_changes"]), 2)
        self.assertTrue(intelligence["missing_recovery_actions"])
        # Idle Manual BITS: history is still shown, but no start is proposed.
        self.assertEqual(scan["proposals"], [])
        self.assertEqual(assign_os_proposals(scan["issues"], scan["proposals"]), {})
        self.assertFalse(any(item["category"] == "Event log" for item in scan["issues"]))

    def test_low_space_proposes_only_existing_approved_temp_cleanup_after_preview(self):
        report = {
            "services": {"services": []}, "device_health": {"devices": []},
            "disk_health": {"volumes": [{"drive_letter": "C:", "free_percent": 4,
                                           "critical_low_space": True, "filesystem": "NTFS",
                                           "total_bytes": 1000, "free_bytes": 40, "status": "OK"}],
                            "physical_disks": [], "summary": {"physical_health_available": False}},
            "restore_health": {"shadow_storage": [], "shadow_copies": [],
                               "restore_points": [], "errors": []},
            "event_logs": {"events": []}, "restart": {"restart_required": False}, "errors": [],
        }
        preview = {"file_count": 3, "potential_space_mb": 12.5, "errors": []}
        with patch("dashboard.os_repairs._temporary_volume", return_value="C:"), \
             patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value=preview) as run_preview:
            scan = collect_os_repair_scan(report)
        run_preview.assert_called_once_with()
        cleanup = [item for item in scan["issues"] if item["category"] == "Disk cleanup"]
        self.assertEqual(len(cleanup), 1)
        self.assertEqual(cleanup[0]["cleanup_preview"]["file_count"], 3)
        self.assertEqual(len(scan["proposals"]), 1)
        self.assertEqual(scan["proposals"][0]["selected_action"], "temp_cleanup")
        self.assertFalse(scan["proposals"][0]["approval_request"]["approved"])
        assignments = assign_os_proposals(scan["issues"], scan["proposals"])
        self.assertEqual(len(assignments), 1)
        self.assertEqual(next(iter(assignments.values())), scan["proposals"][0])

    def test_low_space_without_eligible_files_has_manual_finding_no_dummy_repair(self):
        report = {
            "services": {"services": []}, "device_health": {"devices": []},
            "disk_health": {"volumes": [{"drive_letter": "C:", "free_percent": 12,
                                           "critical_low_space": False, "filesystem": "NTFS"}],
                            "physical_disks": [], "summary": {"physical_health_available": False}},
            "restore_health": {"shadow_storage": [], "shadow_copies": [], "restore_points": [], "errors": []},
            "event_logs": {"events": []}, "restart": {"restart_required": False}, "errors": [],
        }
        with patch("dashboard.os_repairs._temporary_volume", return_value="C:"), \
             patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup",
                   return_value={"file_count": 0, "potential_space_mb": 0, "errors": []}):
            scan = collect_os_repair_scan(report)
        self.assertEqual(scan["proposals"], [])
        self.assertTrue(any(item["category"] == "Disk & Restore Health" for item in scan["issues"]))

    def test_vss_event_is_presented_once_with_manual_guidance(self):
        scan = collect_os_repair_scan({
            "services": {"services": []}, "device_health": {"devices": []},
            "disk_health": {"volumes": [], "physical_disks": []},
            "restore_health": {"shadow_storage": [{"source_volume": "C:", "used_bytes": 95,
                                                     "max_bytes": 100, "near_limit": True}],
                               "shadow_copies": [], "restore_points": [], "errors": []},
            "event_logs": {"events": [{"source": "Volsnap", "event_id": 33,
                                        "timestamp": "2026-12-01T10:00:00Z", "severity": "Error",
                                        "message": "Shadow copy storage reached its limit."}]},
            "restart": {"restart_required": False}, "errors": [],
        })
        findings = [item for item in scan["issues"] if item["category"] == "Disk & Restore Health"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["disk_restore_finding"]["evidence"]["events"][0]["event_id"], 33)
        self.assertEqual(scan["proposals"], [])
        self.assertFalse(any(item["category"] == "Event log" for item in scan["issues"]))

    def test_missing_and_reinstall_drivers_are_manual_recovery_findings_once_each(self):
        devices = [
            {"name": "Multimedia Controller", "device_class": "Unknown", "status": "Problem",
             "config_manager_error_code": 28, "instance_id": r"PCI\VEN_1022&DEV_15E2\MOCK",
             "hardware_ids": [r"PCI\VEN_1022&DEV_15E2"], "has_error": True},
            {"name": "PCI Device", "device_class": "MTD", "status": "Problem",
             "config_manager_error_code": 18, "instance_id": r"PCI\VEN_10EC&DEV_522A\MOCK",
             "hardware_ids": [r"PCI\VEN_10EC&DEV_522A"],
             "manufacturer": "Realtek Semiconduct Corp.", "has_error": True},
            {"name": "Healthy Keyboard", "device_class": "Keyboard", "status": "OK",
             "config_manager_error_code": 0, "instance_id": "HID\\HEALTHY", "has_error": True},
        ]
        scan = collect_os_repair_scan({
            "services": {"services": []},
            "device_health": {"devices": devices},
            "event_logs": {"events": []},
            "restart": {"restart_required": False,
                        "history": {"status": "no_restart_history"}},
            "hardware": {"manufacturer": "Lenovo", "system_model": "Example 14"},
            "errors": [],
        })

        device_issues = [item for item in scan["issues"] if item["category"] == "Device"]
        self.assertEqual(len(device_issues), 2)
        self.assertEqual(scan["proposals"], [])
        by_code = {item["error_code"]: item for item in device_issues}
        self.assertIn("no compatible driver", by_code[28]["issue"])
        self.assertIn("AMD Audio CoProcessor", by_code[28]["device_diagnosis"]["device_model"])
        self.assertEqual(by_code[28]["repairability"], "Manual driver recovery")
        self.assertIn("Lenovo's official support page", by_code[18]["next_step"])
        self.assertIn("incomplete", by_code[18]["device_diagnosis"]["driver_summary"])

    def test_unknown_code_is_manual_and_only_approved_rescan_candidates_get_proposals(self):
        devices = [
            {"name": "Unidentified PCI Device", "device_class": "Unknown", "status": "Problem",
             "config_manager_error_code": 99, "instance_id": r"PCI\VEN_FFFF&DEV_EEEE\MOCK",
             "hardware_ids": [r"PCI\VEN_FFFF&DEV_EEEE"], "has_error": True},
            {"name": "USB Input Device", "device_class": "HIDClass", "status": "Error",
             "config_manager_error_code": 43, "instance_id": r"HID\MOCK\RECOVERABLE", "has_error": True},
        ]
        scan = collect_os_repair_scan({
            "services": {"services": []}, "device_health": {"devices": devices},
            "event_logs": {"events": []}, "restart": {"restart_required": False,
                "history": {"status": "no_restart_history"}}, "errors": [],
        })
        self.assertEqual(len([item for item in scan["issues"] if item["category"] == "Device"]), 2)
        self.assertEqual([item["selected_action"] for item in scan["proposals"]],
                         ["rescan_windows_device"])
        unknown = next(item for item in scan["issues"] if item["error_code"] == 99)
        self.assertEqual(unknown["device_diagnosis"]["device_model"],
                         "Not identified from the available device metadata")
        self.assertEqual(unknown["repairability"], "Manual investigation")

    def test_scan_uses_allowlisted_service_device_and_event_policies(self):
        report = {
            "services": {"services": [{
                "name": "wuauserv", "display_name": "Windows Update",
                "status": "Stopped", "healthy": False, "start_type": "automatic",
                "state_expectation": "should_run",
            }]},
            "device_health": {"devices": [{
                "name": "USB Input Device", "device_class": "HIDClass",
                "status": "Error", "config_manager_error_code": 43,
                "instance_id": r"HID\VID_1234&PID_5678\MOCK", "has_error": True,
            }]},
            "event_logs": {"events": [
                {"source": "Microsoft-Windows-DNS-Client", "event_id": 1014,
                 "severity": "Error", "message": "Name resolution timed out."},
                {"source": "Unknown Provider", "event_id": 99123,
                 "severity": "Critical", "message": "Unknown pattern."},
            ]},
            "restart": {"restart_required": True, "reasons": ["Windows Update"],
                        "history": {"status": "unexpected_restart", "cause": "Unexpected shutdown"}},
            "errors": [],
        }

        scan = collect_os_repair_scan(report)
        actions = {item["selected_action"] for item in scan["proposals"]}
        self.assertEqual(actions, {"start_windows_service", "rescan_windows_device", "flush_dns"})
        self.assertTrue(all(item["approval_request"]["approved"] is False for item in scan["proposals"]))
        self.assertTrue(any(item["category"] == "Restart" for item in scan["issues"]))
        for item in scan["issues"]:
            if item["category"] in {"Windows service", "Device", "Restart"}:
                self.assertIsNone(item["severity"])
            self.assertIsNone(item["ai_diagnosis"])
        device_issue = next(item for item in scan["issues"] if item["category"] == "Device")
        self.assertFalse(device_issue["diagnosis_only"])
        unknown = next(item for item in scan["issues"] if item["target"] == "Unknown Provider")
        self.assertTrue(unknown["diagnosis_only"])

    def test_stopped_idle_manual_service_is_shown_but_never_offered_a_start(self):
        from monitoring import os_services

        class MockService:
            def as_dict(self):
                return {"display_name": "Background Intelligent Transfer Service",
                        "status": "stopped", "start_type": "manual"}

        with patch.object(os_services.platform, "system", return_value="Windows"), \
             patch.object(os_services, "WINDOWS_SERVICES", (("BITS", "BITS", False),)), \
             patch.object(os_services.psutil, "win_service_get", return_value=MockService(), create=True):
            service_report = os_services.get_windows_services_status()

        self.assertEqual(service_report["services"][0]["status"], "Stopped")
        self.assertTrue(service_report["services"][0]["healthy"])
        scan = collect_os_repair_scan({
            "services": service_report,
            "device_health": {"devices": []},
            "event_logs": {"events": []},
            "restart": {"restart_required": False,
                        "history": {"status": "no_restart_history"}},
            "errors": [],
        })
        self.assertEqual(scan["proposals"], [])
        issue = scan["issues"][0]
        self.assertTrue(issue["diagnosis_only"])
        self.assertIsNone(issue["severity"])
        self.assertIn("may be normal when idle", issue["status"])
        self.assertIn("no start is proposed", issue["rule_based_explanation"])

    def test_service_candidate_respects_allowlist_start_type_and_cooldown(self):
        from healing import os_service_healing

        services = [
            {"name": "BITS", "status": "Stopped", "healthy": True, "start_type": "Manual"},
            {"name": "W32Time", "status": "Stopped", "healthy": True, "start_type": "Disabled"},
            {"name": "UnlistedSvc", "status": "Stopped", "healthy": True, "start_type": "Manual"},
            {"name": "EventLog", "status": "Stopped", "healthy": False, "start_type": "Automatic"},
        ]
        os_recovery_cooldown.record(os_service_healing.ACTION, "BITS")
        scan = collect_os_repair_scan({
            "services": {"services": services},
            "device_health": {"devices": []},
            "event_logs": {"events": []},
            "restart": {"restart_required": False,
                        "history": {"status": "no_restart_history"}},
            "errors": [],
        })
        # Never a start for a disabled, idle, unlisted or cooled-down service.
        self.assertFalse([item for item in scan["proposals"]
                          if item["selected_action"] == os_service_healing.ACTION])
        # The disabled allowlisted service only gets the separate, approval-gated
        # startup-type restore (it is not started).
        self.assertEqual([(item["selected_action"], item["target_process"]) for item in scan["proposals"]],
                         [("restore_service_startup_type", "W32Time")])
        self.assertEqual([item["target"] for item in scan["issues"]
                          if item.get("category") == "Windows service"], ["BITS", "W32Time", "EventLog"])
        self.assertTrue(next(item for item in scan["issues"] if item["target"] == "BITS")["diagnosis_only"])

    def test_unapproved_or_wrong_target_os_action_never_reaches_healer(self):
        decision = {"selected_action": "start_windows_service", "target_process": "wuauserv"}
        with patch("healing.auto_repair.execute_auto_repair") as execute:
            result = dispatch_approved_repair(decision, {}, None, "OS")
        self.assertEqual(result["status"], "awaiting_approval")
        execute.assert_not_called()

        wrong_target = {**build_approval_request("start_windows_service", target_process="BITS"),
                        "approved": True}
        with patch("healing.auto_repair.execute_auto_repair") as execute:
            result = dispatch_approved_repair(decision, {}, wrong_target, "OS")
        self.assertEqual(result["status"], "awaiting_approval")
        execute.assert_not_called()

    def test_service_proposal_is_rendered_once_when_event_finding_shares_target(self):
        service_finding = {"category": "Windows service", "target": "wuauserv",
                           "status": "Stopped"}
        event_finding = {"category": "Event log", "target": "wuauserv",
                         "status": "2 historical occurrence(s)", "event_ids": [7000]}
        proposal = {"proposal_id": "2d6820510c93867e4c11",
                    "issue": "Windows Service Issue", "target_process": "wuauserv"}

        assignments = assign_os_proposals(
            [service_finding, event_finding], [proposal]
        )
        self.assertEqual(assignments, {0: proposal})

        # Even if the same proposal is accidentally attached to two findings,
        # finding-scoped keys remain unique and stable across Streamlit reruns.
        first_keys = os_repair_button_keys(service_finding, proposal)
        second_keys = os_repair_button_keys(event_finding, proposal)
        self.assertEqual(len(set(first_keys + second_keys)), 4)
        self.assertEqual(first_keys, os_repair_button_keys(service_finding, proposal))

    def test_event_proposal_uses_existing_event_dispatcher(self):
        group = {"group_id": "event-group", "proposed_action": "flush_dns",
                 "target_pid": None, "target_process": None}
        decision = {"selected_action": "flush_dns", "event_log_group": group}
        approval = {**build_approval_request("flush_dns"), "approved": True}
        expected = {"status": "completed", "verification_outcome": "verified"}
        with patch("healing.event_log_healing.dispatch_event_repair",
                   return_value=("approved", expected)) as dispatch:
            result = dispatch_approved_repair(decision, {}, approval, "OS")
        self.assertEqual(result, expected)
        dispatch.assert_called_once_with(group, {}, approved_actions=[approval])

    def test_ai_explanation_uses_configured_client_and_issue_context(self):
        from dashboard.os_repairs import explain_os_issue

        issue = {
            "target": "wuauserv", "category": "Windows service", "severity": None,
            "issue": "Windows Update is stopped.", "status": "Stopped",
            "rule_based_explanation": "The service monitor reports a stopped state.",
            "manual_reason": None, "next_step": "Review service health.",
        }
        proposal = {"selected_action": "start_windows_service", "risk_level": "medium",
                    "reason": "Approval required."}
        response = Mock()
        response.choices = [Mock(message=Mock(content="The service is stopped. A cause is not established."))]
        with patch("agent.agent_controller.client") as client:
            client.chat.completions.create.return_value = response
            answer = explain_os_issue(issue, proposal, question="Is it serious?")

        self.assertIn("cause is not established", answer)
        call = client.chat.completions.create.call_args
        self.assertEqual(call.kwargs["model"], "openai/gpt-4o-mini")
        self.assertNotIn("tools", call.kwargs)
        prompt = "\n".join(message["content"] for message in call.kwargs["messages"])
        for detail in ("wuauserv", "Windows service", "start_windows_service", "Is it serious?"):
            self.assertIn(detail, prompt)
        self.assertIn("historical events are active problems", call.kwargs["messages"][0]["content"])

    def test_ai_follow_up_keeps_the_issue_conversation_context(self):
        from dashboard.os_repairs import explain_os_issue

        issue = {"target": "Unknown device", "category": "Device", "issue": "Code 28",
                 "status": "Error", "manual_reason": "Driver installation is not supported."}
        conversation = [
            {"role": "assistant", "content": "The device has no driver listed."},
            {"role": "user", "content": "Can I fix it manually?"},
        ]
        response = Mock()
        response.choices = [Mock(message=Mock(content="Check the vendor's trusted driver guidance."))]
        with patch("agent.agent_controller.client") as client:
            client.chat.completions.create.return_value = response
            answer = explain_os_issue(
                issue, question="Why can't AutoHeal repair this?", conversation=conversation
            )
        self.assertIn("trusted driver guidance", answer)
        sent = client.chat.completions.create.call_args.kwargs["messages"]
        self.assertEqual(sent[-3]["content"], conversation[0]["content"])
        self.assertEqual(sent[-2]["content"], conversation[1]["content"])
        self.assertEqual(sent[-1]["content"], "Why can't AutoHeal repair this?")

    def test_ai_explanation_without_configured_client_does_not_call_provider(self):
        from dashboard.os_repairs import explain_os_issue

        with patch("agent.agent_controller.client", None):
            answer = explain_os_issue({"issue": "monitor finding"})
        self.assertIn("unavailable", answer.lower())


if __name__ == "__main__":
    unittest.main()
