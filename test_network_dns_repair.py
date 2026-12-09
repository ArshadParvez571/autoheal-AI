"""Mock-only tests for DNS diagnosis and configuration repair."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import agent_controller as controller
from healing import auto_repair
from healing import network_repair
from monitoring import network_monitor
from healing.repair_approval import build_approval_request


def network(*, dns=False, internet=True, resolver_ok=False, problems=None):
    return {
        "internet_reachable": internet,
        "dns_working": dns,
        "problems": problems if problems is not None else ([] if dns else ["DNS resolution failing"]),
        "packet_loss_pct": 0,
        "active_adapters": [{"name": "Wi-Fi", "virtual": False,
                              "physical": True}],
        "adapter_states": [{"name": "Wi-Fi", "status": "Up",
                             "physical": True, "dhcp_enabled": True,
                             "ipv4_addresses": ["192.168.1.10"],
                             "ipv4_gateways": ["192.168.1.1"]}],
        "target_adapter": {"name": "Wi-Fi", "status": "Up", "unique": True,
                           "active": True, "physical": True, "dhcp_enabled": True,
                           "ipv4_addresses": ["192.168.1.10"],
                           "ipv4_apipa_addresses": [], "has_usable_ipv4": internet,
                           "internet_reachable": internet,
                           "packet_loss_pct": 0 if internet else 100,
                           "default_gateways": ["192.168.1.1"]},
        "independent_connection_available": True,
        "wifi_radio": "On",
        "dns_configuration": {
            "adapter": "Wi-Fi", "servers": ["192.0.2.1"],
            "dhcp": False, "configured_server_reachable": resolver_ok,
            "dns_managed_by_dhcp": False,
            "configured_dns_matches_fallback": False,
        },
    }


def approved_network_action(action):
    approval = build_approval_request(action)
    approval["approved"] = True
    return approval


def switch_network():
    sample = network()
    sample["dns_configuration"]["dns_managed_by_dhcp"] = True
    return sample


class DnsRepairTests(unittest.TestCase):
    def test_renew_ip_scopes_command_to_selected_adapter(self):
        sample = network(internet=False)
        sample["target_adapter"]["has_usable_ipv4"] = False
        with patch.object(network_repair, "choose_adapter", return_value=("Wi-Fi", None)), \
             patch.object(network_repair, "run_command", return_value=(True, "renewed")) as command:
            result = network_repair.step_renew_ip(sample, True)
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["adapter"], "Wi-Fi")
        command.assert_called_once_with(["ipconfig", "/renew", "Wi-Fi"], 60)

    def test_renew_ip_selection_failure_never_runs_command(self):
        sample = network(internet=False)
        with patch.object(network_repair, "choose_adapter", return_value=(None, "no active physical adapter was found")), \
             patch.object(network_repair, "run_command") as command:
            result = network_repair.step_renew_ip(sample, True)
        self.assertEqual(result["status"], "skipped")
        self.assertIn("no active physical adapter was found", result["detail"])
        command.assert_not_called()

    def test_renew_ip_rejects_invalid_selected_adapter(self):
        for adapter_name in ("", "Wi-Fi; ipconfig /renew", "Wi-Fi'Other"):
            with self.subTest(adapter_name=adapter_name), \
                 patch.object(network_repair, "choose_adapter", return_value=(adapter_name, None)), \
                 patch.object(network_repair, "run_command") as command:
                result = network_repair.step_renew_ip(network(), True)
            self.assertEqual(result["status"], "skipped")
            command.assert_not_called()

    def test_renew_ip_without_admin_never_runs_command(self):
        with patch.object(network_repair, "run_command") as command:
            result = network_repair.step_renew_ip(network(), False)
        self.assertEqual(result["status"], "skipped")
        command.assert_not_called()

    def test_renew_ip_disabled_never_runs_command(self):
        with patch.object(network_repair, "NETWORK_ALLOW_RENEW_IP", False), \
             patch.object(network_repair, "run_command") as command:
            result = network_repair.step_renew_ip(network(), True)
        self.assertEqual(result["status"], "skipped")
        command.assert_not_called()

    def test_renew_ip_command_failure_does_not_claim_success(self):
        sample = network(internet=False)
        with patch.object(network_repair, "choose_adapter", return_value=("Wi-Fi", None)), \
             patch.object(network_repair, "run_command", return_value=(False, "the command timed out")):
            result = network_repair.step_renew_ip(sample, True)
        self.assertEqual(result["status"], "failed")
        self.assertIn("timed out", result["detail"])
        self.assertNotIn("completed", result["detail"])

    def test_windows_configured_server_is_populated_when_unreachable(self):
        powershell = SimpleNamespace(
            returncode=0,
            stdout='{"adapter":"Wi-Fi","servers":"192.0.2.1"}',
        )
        with patch.object(network_monitor.subprocess, "run", return_value=powershell), \
             patch.object(network_monitor, "dns_server_resolves", return_value=False):
            config = network_monitor.get_dns_configuration("Wi-Fi")
        self.assertEqual(config["adapter"], "Wi-Fi")
        self.assertEqual(config["servers"], ["192.0.2.1"])
        self.assertFalse(config["configured_server_reachable"])

    def test_real_world_diagnostics_flow_to_offline_restore_policy(self):
        dns_config = {
            "adapter": "Wi-Fi", "servers": ["192.0.2.1"],
            "checks": [{"server": "192.0.2.1", "resolves": False}],
            "configured_server_reachable": False,
            "dns_managed_by_dhcp": False,
            "configured_dns_matches_fallback": False,
        }
        with patch.object(network_monitor, "tcp_probe", return_value=(True, 25)), \
             patch.object(network_monitor, "dns_probe", return_value=False), \
             patch.object(network_monitor, "get_active_adapters", return_value=[
                 {"name": "Wi-Fi", "ipv4": "192.168.1.10", "virtual": False}
             ]), \
             patch.object(network_monitor, "get_network_adapter_details", return_value={
                 "adapters": [{"name": "Wi-Fi", "status": "Up", "physical": True,
                               "dhcp_enabled": True,
                               "ipv4_addresses": ["192.168.1.10"],
                               "ipv4_gateways": ["192.168.1.1"]}],
                 "errors": [],
             }), \
             patch.object(network_monitor, "get_dns_configuration", return_value=dns_config) as read_config:
            diagnostics = network_monitor.check_network()
        read_config.assert_called_once_with("Wi-Fi", test_reachability=True)
        self.assertTrue(diagnostics["internet_reachable"])
        self.assertFalse(diagnostics["dns_working"])
        self.assertEqual(diagnostics["dns_configuration"]["servers"], ["192.0.2.1"])
        self.assertEqual(controller.select_local_network_action(diagnostics), "restore_dns_server")

    def test_healthy_network_still_reports_configured_dns_without_probe(self):
        powershell = SimpleNamespace(
            returncode=0,
            stdout='{"adapter":"Wi-Fi","servers":["192.168.1.1"]}',
        )
        with patch.object(network_monitor, "tcp_probe", return_value=(True, 25)), \
             patch.object(network_monitor, "dns_probe", return_value=True), \
             patch.object(network_monitor, "get_active_adapters", return_value=[
                 {"name": "Wi-Fi", "ipv4": "192.168.1.10", "virtual": False}
             ]), \
             patch.object(network_monitor.subprocess, "run", return_value=powershell), \
             patch.object(network_monitor, "dns_server_resolves") as direct_probe:
            diagnostics = network_monitor.check_network()
        self.assertTrue(diagnostics["dns_working"])
        self.assertEqual(diagnostics["dns_configuration"]["adapter"], "Wi-Fi")
        self.assertEqual(diagnostics["dns_configuration"]["servers"], ["192.168.1.1"])
        self.assertIsNone(diagnostics["dns_configuration"]["configured_server_reachable"])
        direct_probe.assert_not_called()

    def test_invalid_configured_resolver_selects_restore_not_flush(self):
        with patch.object(controller, "is_admin", return_value=True):
            self.assertEqual(controller.select_local_network_action(network(), []), "restore_dns_server")

    def test_offline_policy_records_dns_configuration_repair(self):
        broken = network()
        with patch.object(controller, "execute_auto_repair", return_value={
            "status": "no_improvement", "action": "restore_dns_server",
            "attempted": True, "action_succeeded": True,
            "step": {"status": "done", "detail": "mocked"},
            "network_after": broken,
        }):
            result = controller.run_offline_network_healing_loop(initial_network=broken)
        self.assertEqual(result["attempted_actions"], ["restore_dns_server"])
        self.assertEqual(result["attempts"][0]["action"], "restore_dns_server")

    def test_cache_case_selects_flush(self):
        self.assertEqual(controller.select_local_network_action(network(resolver_ok=True), []), "flush_dns")

    def test_unclear_configuration_requests_review(self):
        sample = network()
        sample["dns_configuration"] = None
        self.assertEqual(controller.select_local_network_action(sample), "manual_review")

    def test_healthy_network_does_not_trigger_repair(self):
        sample = network(dns=True)
        self.assertEqual(controller.select_local_network_action(sample), "manual_review")
        with patch.object(network_repair, "check_network", return_value=sample):
            result = network_repair.execute_network_repair_action(
                "restore_dns_server", approval=approved_network_action("restore_dns_server")
            )
        self.assertEqual(result["status"], "skipped")
        self.assertFalse(result["attempted"])

    def test_restoration_success_and_fresh_dns_verification(self):
        broken, healthy = network(), network(dns=True)
        with patch.object(network_repair, "check_network", side_effect=[broken, healthy]), \
             patch.object(network_repair, "is_admin", return_value=True), \
             patch.object(network_repair, "get_dns_configuration", side_effect=[
                 {"adapter": "Wi-Fi", "servers": ["192.0.2.1"],
                  "dns_managed_by_dhcp": False},
                 {"adapter": "Wi-Fi", "servers": ["192.168.1.1"],
                  "dns_managed_by_dhcp": True,
                  "configured_server_reachable": True},
             ]), \
             patch.object(network_repair, "run_command", return_value=(True, "ok")), \
             patch.object(network_repair, "wait_for_recovery", return_value=healthy):
            result = network_repair.execute_network_repair_action(
                "restore_dns_server", approval=approved_network_action("restore_dns_server")
            )
        self.assertTrue(result["action_succeeded"])
        self.assertTrue(result["dns_configuration_changed"])
        self.assertTrue(result["network_recovered"])
        self.assertTrue(result["network_after"]["dns_working"])

    def test_restoration_command_failure(self):
        broken = network()
        with patch.object(network_repair, "check_network", return_value=broken), \
             patch.object(network_repair, "is_admin", return_value=True), \
             patch.object(network_repair, "get_dns_configuration", return_value={
                 "adapter": "Wi-Fi", "servers": ["192.0.2.1"],
                 "dns_managed_by_dhcp": False
             }), \
             patch.object(network_repair, "run_command", return_value=(False, "denied")):
            result = network_repair.execute_network_repair_action(
                "restore_dns_server", approval=approved_network_action("restore_dns_server")
            )
        self.assertEqual(result["step"]["status"], "failed")
        self.assertFalse(result["dns_configuration_changed"])
        self.assertFalse(result["network_recovered"])

    def test_dns_still_broken_after_restoration_is_not_recovery(self):
        broken = network()
        with patch.object(network_repair, "check_network", side_effect=[broken, broken]), \
             patch.object(network_repair, "is_admin", return_value=True), \
             patch.object(network_repair, "get_dns_configuration", side_effect=[
                 {"adapter": "Wi-Fi", "servers": ["192.0.2.1"],
                  "dns_managed_by_dhcp": False},
                 {"adapter": "Wi-Fi", "servers": ["192.168.1.1"],
                  "dns_managed_by_dhcp": True,
                  "configured_server_reachable": False},
                 {"adapter": "Wi-Fi", "servers": ["192.0.2.1"],
                  "dns_managed_by_dhcp": False},
             ]), \
             patch.object(network_repair, "set_adapter_ipv4_dns", return_value=(True, "restored")), \
             patch.object(network_repair, "run_command", return_value=(True, "ok")), \
             patch.object(network_repair, "wait_for_recovery", return_value=broken):
            result = network_repair.execute_network_repair_action(
                "restore_dns_server", approval=approved_network_action("restore_dns_server")
            )
        self.assertFalse(result["action_succeeded"])
        self.assertFalse(result["dns_configuration_changed"])
        self.assertFalse(result["network_recovered"])
        self.assertFalse(result["network_after"]["dns_working"])

    def test_admin_safety_guard_blocks_configuration_change(self):
        with patch.object(network_repair, "check_network", return_value=network()), \
             patch.object(network_repair, "is_admin", return_value=False), \
             patch.object(network_repair, "run_command") as command:
            result = network_repair.execute_network_repair_action(
                "restore_dns_server", approval=approved_network_action("restore_dns_server")
            )
        self.assertEqual(result["step"]["status"], "skipped")
        self.assertFalse(result["attempted"])
        command.assert_not_called()

    @staticmethod
    def restart_network():
        value = network()
        value.update({
            "internet_reachable": False,
            "dns_working": False,
            "packet_loss_pct": 100,
            "problems": ["No internet connectivity"],
        })
        value["target_adapter"].update(
            internet_reachable=False, packet_loss_pct=100
        )
        return value

    def _run_restart_dispatch(self, *, subprocess_result=None, subprocess_error=None,
                              admin=True, adapter_selection=("Wi-Fi", None),
                              before=None, after=None):
        before = before or self.restart_network()
        after = after or self.restart_network()
        run = patch.object(network_repair.subprocess, "run")
        if subprocess_error is not None:
            run = patch.object(
                network_repair.subprocess, "run", side_effect=subprocess_error
            )
        else:
            run = patch.object(
                network_repair.subprocess, "run", return_value=subprocess_result
            )
        with patch.object(network_repair, "AUTO_HEAL_NETWORK_ENABLED", True), \
             patch.object(network_repair, "NETWORK_ALLOW_ADAPTER_RESTART", True), \
             patch.object(network_repair, "check_network", side_effect=[before, after]) as check, \
             patch.object(network_repair, "is_admin", return_value=admin) as admin_check, \
             patch.object(network_repair, "choose_adapter", return_value=adapter_selection) as choose, \
             patch.object(network_repair, "wait_for_recovery", return_value=after) as wait, \
             run as subprocess_run:
            result = network_repair.execute_network_repair_action(
                "restart_network_adapter",
                approval=approved_network_action("restart_network_adapter"),
            )
        return result, subprocess_run, check, admin_check, choose, wait

    def test_restart_adapter_builds_and_runs_the_expected_powershell_command(self):
        before, healthy = self.restart_network(), network(dns=True)
        completed = SimpleNamespace(returncode=0, stdout="Restarted", stderr="")
        result, command, check, admin, choose, wait = self._run_restart_dispatch(
            subprocess_result=completed, before=before, after=healthy
        )

        command.assert_called_once_with(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "Restart-NetAdapter -Name 'Wi-Fi' -Confirm:$false",
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            creationflags=network_repair.CREATE_NO_WINDOW,
        )
        self.assertEqual(result["step"]["status"], "done")
        self.assertEqual(result["status"], "recovered")
        self.assertTrue(result["action_succeeded"])
        check.assert_called_once_with()
        admin.assert_called_once_with()
        choose.assert_called_once_with(before)
        wait.assert_called_once()

    def test_restart_adapter_reports_command_failure_without_claiming_recovery(self):
        before = self.restart_network()
        failed = SimpleNamespace(returncode=1, stdout="", stderr="Access is denied")
        result, command, check, _, _, wait = self._run_restart_dispatch(
            subprocess_result=failed, before=before, after=before
        )

        self.assertEqual(result["step"]["status"], "failed")
        self.assertIn("Access is denied", result["step"]["detail"])
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["action_succeeded"])
        self.assertFalse(result["network_recovered"])
        command.assert_called_once()
        self.assertEqual(check.call_count, 2)
        wait.assert_not_called()

    def test_restart_adapter_timeout_is_reported_as_failure(self):
        before = self.restart_network()
        timeout = network_repair.subprocess.TimeoutExpired("Restart-NetAdapter", 60)
        result, command, check, _, _, wait = self._run_restart_dispatch(
            subprocess_error=timeout, before=before, after=before
        )

        self.assertEqual(result["step"]["status"], "failed")
        self.assertIn("timed out", result["step"]["detail"])
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["action_succeeded"])
        command.assert_called_once()
        self.assertEqual(check.call_count, 2)
        wait.assert_not_called()

    def test_restart_adapter_requires_admin_and_a_safe_adapter_selection(self):
        before = self.restart_network()
        denied, command, _, admin, choose, _ = self._run_restart_dispatch(
            admin=False, before=before, after=before
        )
        self.assertEqual(denied["step"]["status"], "skipped")
        self.assertIn("administrator", denied["step"]["detail"].lower())
        admin.assert_called_once_with()
        choose.assert_not_called()
        command.assert_not_called()

        missing, command, _, _, choose, _ = self._run_restart_dispatch(
            admin=True,
            adapter_selection=(None, "several adapters are active"),
            before=before,
            after=before,
        )
        self.assertEqual(missing["step"]["status"], "skipped")
        self.assertIn("several adapters", missing["step"]["detail"])
        choose.assert_called_once_with(before)
        command.assert_not_called()

    def test_restart_adapter_rejects_an_invalid_configured_adapter_name(self):
        before = self.restart_network()
        with patch.object(network_repair, "NETWORK_ADAPTER_NAME", "Wi-Fi;Restart-NetAdapter"), \
             patch.object(network_repair, "check_network", return_value=before), \
             patch.object(network_repair, "is_admin", return_value=True), \
             patch.object(network_repair.subprocess, "run") as command:
            result = network_repair.execute_network_repair_action(
                "restart_network_adapter",
                approval=approved_network_action("restart_network_adapter"),
            )
        self.assertEqual(result["step"]["status"], "skipped")
        self.assertIn("configured adapter", result["step"]["detail"])
        command.assert_not_called()

    def test_action_is_allowlisted_and_validation_requires_invalid_server(self):
        self.assertIn("restore_dns_server", network_repair.NETWORK_REPAIR_ACTIONS)
        self.assertIn("restore_dns_server", controller.NETWORK_REPAIR_ACTIONS)
        good = network()
        investigations = [{"tool": "analyze_network", "result": {"status": "completed", "result": good}}]
        with patch.object(controller, "NETWORK_ALLOW_DNS_RESTORE", True):
            decision = controller.validate_decision({"selected_action": "restore_dns_server"}, {"issues": ["Network Issue"]}, investigations)
        self.assertEqual(decision["selected_action"], "restore_dns_server")

    def test_flush_validation_rejects_known_unreachable_resolver(self):
        good = network()
        investigations = [{"tool": "analyze_network", "result": {"status": "completed", "result": good}}]
        with patch.object(controller, "NETWORK_ALLOW_DNS_RESTORE", True):
            decision = controller.validate_decision({"selected_action": "flush_dns"}, {"issues": ["Network Issue"]}, investigations)
        self.assertEqual(decision["selected_action"], "manual_review")

    def test_switch_dns_success_saves_sets_verifies_and_tests_resolution(self):
        broken = switch_network()
        previous = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": False}
        applied = {"adapter": "Wi-Fi", "servers": ["1.1.1.1", "1.0.0.1"], "dns_managed_by_dhcp": False}
        with patch.object(network_repair, "is_admin", return_value=True), \
             patch.object(network_repair, "get_dns_configuration", side_effect=[previous, applied]) as read_dns, \
             patch.object(network_repair, "set_adapter_ipv4_dns", return_value=(True, "ok")) as set_dns, \
             patch.object(network_repair, "dns_probe", return_value=True) as resolve:
            result = network_repair.step_switch_dns_server(broken, True)
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["dns_servers_before"], ["192.0.2.1"])
        self.assertEqual(result["dns_servers_after"], ["1.1.1.1", "1.0.0.1"])
        self.assertTrue(result["dns_resolution_verified"])
        set_dns.assert_called_once_with("Wi-Fi", ("1.1.1.1", "1.0.0.1"))
        resolve.assert_called_once()
        self.assertEqual(read_dns.call_count, 2)

    def test_switch_dns_already_configured_is_not_repeated(self):
        broken = switch_network()
        broken["dns_configuration"]["configured_dns_matches_fallback"] = True
        with patch.object(network_repair, "get_dns_configuration", return_value={
            "adapter": "Wi-Fi", "servers": ["1.1.1.1", "1.0.0.1"]
        }), patch.object(network_repair, "set_adapter_ipv4_dns") as set_dns:
            result = network_repair.step_switch_dns_server(broken, True)
        self.assertEqual(result["status"], "skipped")
        set_dns.assert_not_called()

    def test_switch_dns_resolution_failure_rolls_back_saved_configuration(self):
        broken = switch_network()
        previous = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": False}
        applied = {"adapter": "Wi-Fi", "servers": ["1.1.1.1", "1.0.0.1"], "dns_managed_by_dhcp": False}
        with patch.object(network_repair, "get_dns_configuration", side_effect=[previous, applied, previous]), \
             patch.object(network_repair, "set_adapter_ipv4_dns", return_value=(True, "ok")) as set_dns, \
             patch.object(network_repair, "dns_probe", return_value=False):
            result = network_repair.step_switch_dns_server(broken, True)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_verified"])
        self.assertEqual(set_dns.call_args_list[0].args, ("Wi-Fi", ("1.1.1.1", "1.0.0.1")))
        self.assertEqual(set_dns.call_args_list[1].args, ("Wi-Fi", ["192.0.2.1"]))

    def test_switch_dns_set_failure_still_attempts_rollback(self):
        broken = switch_network()
        previous = {"adapter": "Wi-Fi", "servers": ["192.168.1.1"],
                    "dns_managed_by_dhcp": True}
        with patch.object(network_repair, "get_dns_configuration", side_effect=[previous, previous]), \
             patch.object(network_repair, "set_adapter_ipv4_dns", side_effect=[(False, "access denied"), (True, "restored")]) as set_dns:
            result = network_repair.step_switch_dns_server(broken, True)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_verified"])
        self.assertEqual(set_dns.call_count, 2)
        self.assertEqual(set_dns.call_args_list[1].args, ("Wi-Fi", []))

    def test_switch_commands_are_ipv4_only(self):
        with patch.object(network_repair, "run_command", return_value=(True, "ok")) as command:
            ok, _ = network_repair.set_adapter_ipv4_dns("Wi-Fi", ("1.1.1.1", "1.0.0.1"))
        self.assertTrue(ok)
        self.assertEqual(command.call_count, 1)
        args = command.call_args.args[0]
        self.assertEqual(args[0], "powershell.exe")
        self.assertIn("Set-DnsClientServerAddress", args[-1])
        self.assertIn("1.1.1.1", args[-1])
        self.assertIn("1.0.0.1", args[-1])
        self.assertNotIn("IPv6", args[-1])

    def test_run_command_timeout_is_a_structured_failure(self):
        with patch.object(network_repair.subprocess, "run", side_effect=network_repair.subprocess.TimeoutExpired("netsh", 15)):
            ok, output = network_repair.run_command(["netsh", "test"], 15)
        self.assertFalse(ok)
        self.assertIn("timed out", output)

    def test_switch_timeout_rolls_back_and_returns_failure(self):
        broken = switch_network()
        previous = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": False}
        with patch.object(network_repair, "get_dns_configuration", side_effect=[previous, previous]), \
             patch.object(network_repair, "run_command", side_effect=[
                 (False, "the command timed out"), (True, "previous DNS restored")
             ]) as command:
            result = network_repair.step_switch_dns_server(broken, True)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_verified"])
        self.assertFalse(result.get("interrupted", False))
        self.assertEqual(command.call_count, 2)

    def test_user_interrupt_during_switch_triggers_rollback(self):
        broken = switch_network()
        previous = {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dns_managed_by_dhcp": False}
        with patch.object(network_repair, "get_dns_configuration", side_effect=[previous, previous]), \
             patch.object(network_repair, "run_command", side_effect=[KeyboardInterrupt, (True, "restored")]):
            result = network_repair.step_switch_dns_server(broken, True)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["interrupted"])
        self.assertTrue(result["rollback_verified"])

    def test_run_command_nonzero_exit_is_a_structured_failure(self):
        completed = SimpleNamespace(returncode=1, stdout="", stderr="Access is denied")
        with patch.object(network_repair.subprocess, "run", return_value=completed):
            ok, output = network_repair.run_command(["powershell.exe", "fake"], 20)
        self.assertFalse(ok)
        self.assertIn("Access is denied", output)

    def test_switch_dns_requires_admin_dns_failure_and_exact_active_adapter(self):
        broken = switch_network()
        self.assertEqual(network_repair.step_switch_dns_server(broken, False)["status"], "skipped")
        healthy = network(dns=True)
        self.assertEqual(network_repair.step_switch_dns_server(healthy, True)["status"], "skipped")
        wrong_adapter = network()
        wrong_adapter["active_adapters"] = [{"name": "Ethernet"}]
        self.assertEqual(network_repair.step_switch_dns_server(wrong_adapter, True)["status"], "skipped")

    def test_switch_dns_action_is_selected_only_for_unreachable_dns_and_ai_can_propose_it(self):
        broken = switch_network()
        investigation = [{"tool": "analyze_network", "result": {"status": "completed", "result": broken}}]
        response = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=(
            '{"selected_action":"switch_dns_server","root_cause":"Resolver unreachable",'
            '"reason":"Use the configured alternative resolver."}'
        )) )])
        fake_client = Mock()
        fake_client.chat.completions.create.return_value = response
        with patch.object(controller, "client", fake_client):
            proposal = controller.ask_ai_for_network_repair(broken, [])
        self.assertEqual(proposal["selected_action"], "switch_dns_server")
        with patch.object(controller, "NETWORK_ALLOW_DNS_SWITCH", True):
            validated = controller.validate_decision(
                proposal, {"issues": ["Network Issue"]}, investigation
            )
        self.assertEqual(validated["selected_action"], "switch_dns_server")
        fallback_already_set = switch_network()
        fallback_already_set["dns_configuration"]["servers"] = ["1.1.1.1", "1.0.0.1"]
        fallback_already_set["dns_configuration"]["configured_dns_matches_fallback"] = True
        already_investigation = [{"tool": "analyze_network", "result": {"status": "completed", "result": fallback_already_set}}]
        with patch.object(controller, "NETWORK_ALLOW_DNS_SWITCH", True):
            rejected = controller.validate_decision(
                {"selected_action": "switch_dns_server"},
                {"issues": ["Network Issue"]}, already_investigation
            )
        self.assertEqual(rejected["selected_action"], "manual_review")

    @patch("healing.safety_gate._is_admin", new=lambda: True)  # test runs without admin
    def test_switch_dns_repair_dispatch_routes_to_network_executor(self):
        from healing.repair_approval import build_approval_request
        approval = {**build_approval_request("switch_dns_server"), "approved": True}
        with patch.object(auto_repair, "execute_network_repair_action", return_value={"status": "recovered"}) as run:
            result = auto_repair.execute_auto_repair(
                action="switch_dns_server", system_data={"network": network()},
                approval=approval,
            )
        self.assertEqual(result["status"], "recovered")
        run.assert_called_once_with("switch_dns_server", approval=approval)


if __name__ == "__main__":
    unittest.main()
