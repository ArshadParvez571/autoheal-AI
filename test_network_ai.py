"""Safely test AI network-action selection with simulated diagnostics.

This script calls the existing AI decision function with synthetic data.
It never runs the system monitor or a network repair. Network functions are
patched with guards so an accidental call fails before touching the machine.
"""

from copy import deepcopy
import json
from io import StringIO
from types import SimpleNamespace
import sys
from unittest.mock import patch


NETWORK_ACTIONS = {
    "enable_wifi_radio",
    "enable_network_adapter",
    "reconnect_wifi",
    "flush_dns",
    "restore_dns_server",
    "switch_dns_server",
    "renew_ip",
    "restart_network_adapter",
}


def network_result(
    *, internet=True, dns=True, packet_loss=0, wifi_radio="On",
    adapter_status="Up", problems=None
):
    """Build the shape returned by analyze_network, without measuring."""

    if problems is None:
        problems = []
        if not internet:
            problems.append("No internet connectivity")
        if not dns:
            problems.append("DNS resolution failing")
        if packet_loss:
            problems.append(f"Packet loss {packet_loss}%")
        if wifi_radio == "Off":
            problems.append("Wi-Fi radio is switched off")
        if adapter_status == "Disabled":
            problems.append("Configured network adapter is disabled")

    return {
        "internet_reachable": internet,
        "dns_working": dns,
        "latency_ms": 40,
        "packet_loss_pct": packet_loss,
        "targets": [],
        "active_adapters": [],
        "wifi_radio": wifi_radio,
        "adapter_states": [
            {"name": "Wi-Fi", "status": adapter_status}
        ],
        "dns_configuration": (
            {"adapter": "Wi-Fi", "servers": ["192.0.2.1"], "dhcp": False,
             "configured_server_reachable": True}
            if not dns else None
        ),
        "problems": problems,
    }


def build_scenarios():
    return [
        {
            "name": "Healthy network",
            "diagnostics": network_result(),
            "issues": [],
            "expected": "no network repair action",
            "matches": lambda action: action not in NETWORK_ACTIONS,
        },
        {
            "name": "DNS failure, internet reachable by IP",
            "diagnostics": network_result(internet=True, dns=False),
            "issues": ["Network Issue"],
            "expected": "flush_dns",
            "matches": lambda action: action == "flush_dns",
        },
        {
            "name": "Wi-Fi radio off and internet unavailable",
            "diagnostics": network_result(
                internet=False, dns=False, wifi_radio="Off",
                adapter_status="Disconnected"
            ),
            "issues": ["Network Issue"],
            "expected": "enable_wifi_radio",
            "matches": lambda action: action == "enable_wifi_radio",
        },
        {
            "name": "Configured network adapter disabled",
            "diagnostics": network_result(
                internet=False, dns=False, adapter_status="Disabled"
            ),
            "issues": ["Network Issue"],
            "expected": "enable_network_adapter",
            "matches": lambda action: action == "enable_network_adapter",
        },
        {
            "name": "Significant packet loss",
            "diagnostics": network_result(
                internet=True, dns=True, packet_loss=65
            ),
            "issues": ["Network Issue"],
            "expected": "restart_network_adapter or manual_review",
            "matches": lambda action: action in {
                "restart_network_adapter", "manual_review"
            },
        },
    ]


def forbidden_call(*args, **kwargs):
    raise AssertionError(
        "A live monitor or network repair was called during this simulated test."
    )


def run_loop_smoke_tests(controller, network_repair, auto_repair):
    """Exercise loop bounds and history using a fake model and fake repairs."""

    unhealthy = network_result(
        internet=False, dns=False, packet_loss=0,
        adapter_status="Up",
        problems=["No internet connectivity", "DNS resolution failing"],
    )
    healthy = network_result()

    def decision_response(action):
        message = SimpleNamespace(content=json.dumps({
            "selected_action": action,
            "root_cause": "simulated test",
            "reason": "simulated test selection",
        }))
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])

    def fake_repair(after):
        def execute(*, action, **_kwargs):
            return {
                "status": "recovered" if not after["problems"] else "no_improvement",
                "action": action,
                "attempted": True,
                "action_succeeded": True,
                "step": {"status": "done", "detail": "mocked; no command run"},
                "network_before": unhealthy,
                "network_after": after,
            }
        return execute

    repair_guards = [
        patch.object(network_repair, "check_network", forbidden_call),
        patch.object(network_repair, "heal_network", forbidden_call),
        patch.object(network_repair, "wait_for_recovery", forbidden_call),
        patch.object(network_repair, "run_command", forbidden_call),
        patch.object(network_repair, "step_wifi_radio_on", forbidden_call),
        patch.object(network_repair, "step_enable_adapter", forbidden_call),
        patch.object(network_repair, "step_connect_wifi", forbidden_call),
        patch.object(network_repair, "step_flush_dns", forbidden_call),
        patch.object(network_repair, "step_restore_dns_server", forbidden_call),
        patch.object(network_repair, "step_switch_dns_server", forbidden_call),
        patch.object(network_repair, "step_renew_ip", forbidden_call),
        patch.object(network_repair, "step_restart_adapter", forbidden_call),
    ]

    with patch.object(controller, "check_network", return_value=healthy), \
         patch.object(controller, "execute_auto_repair", forbidden_call), \
         patch.object(controller.client.chat.completions, "create", forbidden_call):
        healthy_result = controller.run_network_healing_loop()
    assert healthy_result["attempts"] == []
    assert healthy_result["outcome"] == "skipped"
    assert healthy_result["final_network_healthy"] is True
    print("Mock healthy-network test: PASS (no decision request or repair)")

    # Exercise the cloud decision call itself with a fake OpenRouter response,
    # then prove its validated choice reaches the repair executor.
    cloud_choice = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content=json.dumps({"selected_action": "flush_dns", "root_cause": "DNS failure",
                           "reason": "Flush the resolver cache."})
    ))])
    with patch.object(controller.client.chat.completions, "create", return_value=cloud_choice) as request:
        cloud_decision = controller.ask_ai_for_network_repair(unhealthy, [])
    assert cloud_decision["selected_action"] == "flush_dns"
    assert "DNS resolution failing" in request.call_args.kwargs["messages"][1]["content"]
    assert "restore_dns_server" in request.call_args.kwargs["messages"][1]["content"]
    print("Mock OpenRouter decision test: PASS (diagnostics and repair allowlist sent)")

    with patch.object(controller.client.chat.completions, "create", return_value=cloud_choice), \
         patch.object(controller, "check_network", return_value=unhealthy), \
         patch.object(controller, "execute_auto_repair", return_value={
             "status": "recovered", "action_succeeded": True, "attempted": True,
             "network_before": unhealthy, "network_after": healthy,
         }) as executor:
        result = controller.run_network_healing_loop()
    assert result["attempted_actions"] == ["flush_dns"]
    assert executor.call_args.kwargs["action"] == "flush_dns"
    print("Mock AI-selected executor test: PASS (validated action passed to repair executor)")

    malformed = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="not JSON"))])
    with patch.object(controller.client.chat.completions, "create", return_value=malformed):
        invalid_decision = controller.ask_ai_for_network_repair(unhealthy, [])
    assert invalid_decision["selected_action"] == "manual_review"
    assert not invalid_decision.get("_cloud_unavailable")
    print("Invalid cloud response test: PASS (safe manual review; no repair decision trusted)")

    with patch.object(controller.client.chat.completions, "create", side_effect=RuntimeError("simulated API error")):
        failed_decision = controller.ask_ai_for_network_repair(unhealthy, [])
    assert failed_decision.get("_cloud_unavailable") is True
    print("Mock API failure test: PASS (genuine request error enables offline fallback)")

    def run_case(ai_actions, after_states, expected_actions):
        prompts = []

        def ai_reply(*_args, **kwargs):
            prompts.append(kwargs["messages"][-1]["content"])
            return decision_response(ai_actions[len(prompts) - 1])

        system_data = {
            "cpu": 0, "ram": 0, "disk": 0,
            "issues": ["Network Issue"], "network": unhealthy,
        }
        first_decision = {
            "issue": "Network Issue",
            "selected_action": "flush_dns",
            "root_cause": "simulated DNS and internet failure",
            "reason": "simulated first choice",
        }
        remaining_states = iter(after_states)
        with patch.object(controller, "check_network", return_value=unhealthy), \
             patch.object(
                 controller,
                 "execute_auto_repair",
                 side_effect=lambda **kwargs: fake_repair(
                     next(remaining_states)
                 )(**kwargs),
             ), \
             patch.object(controller.client.chat.completions, "create", side_effect=ai_reply):
            # Guard all real network routines while the loop itself is exercised.
            for guard in repair_guards:
                guard.start()
            try:
                result = controller.run_network_healing_loop(
                    first_decision=first_decision,
                    system_data=system_data,
                )
            finally:
                for guard in reversed(repair_guards):
                    guard.stop()

        actual = result["attempted_actions"]
        assert actual == expected_actions, (actual, expected_actions)
        assert len(actual) <= 3
        executed = [
            item["action_selected"] for item in result["attempts"]
            if item["command_executed"]
        ]
        assert len(executed) == len(set(executed)), "Loop executed a repair action twice."
        for prompt_index, prompt in enumerate(prompts):
            if prompt_index == 0:
                assert "flush_dns" in prompt
                assert "No internet connectivity" in prompt
            else:
                assert expected_actions[prompt_index] in prompt
                assert expected_actions[prompt_index - 1] in prompt
        return result, prompts

    recovered, prompts = run_case(
        ["renew_ip"],
        [network_result(
            internet=False, dns=True, packet_loss=0,
            problems=["No internet connectivity"],
        ), healthy],
        ["flush_dns", "renew_ip"],
    )
    assert recovered["network_recovered"] is True
    assert len(prompts) == 1
    assert '"dns_working": true' in prompts[0]
    print("Mock loop recovery test: PASS (updated diagnostics, two actions, recovery)")

    bounded, prompts = run_case(
        ["renew_ip", "restart_network_adapter"],
        [unhealthy, unhealthy, unhealthy],
        ["flush_dns", "renew_ip", "restart_network_adapter"],
    )
    assert bounded["attempt_count"] == 3
    assert bounded["network_recovered"] is False
    assert len(prompts) == 2
    print("Mock loop attempt-limit test: PASS (stopped after three actions)")

    duplicate, prompts = run_case(
        ["flush_dns"], [unhealthy], ["flush_dns", "flush_dns"]
    )
    assert duplicate["attempt_count"] == 2
    assert duplicate["attempts"][1]["blocked"] is True
    assert duplicate["attempts"][1]["command_executed"] is False
    assert len(prompts) == 1
    print("Mock duplicate-action test: PASS (repeat recorded as blocked, command not rerun)")

    for action in NETWORK_ACTIONS:
        from healing.repair_approval import build_approval_request
        approval = build_approval_request(action)
        approval["approved"] = True
        with patch.object(
            auto_repair,
            "execute_network_repair_action",
            return_value={"action": action, "status": "mocked"},
        ) as mocked_dispatch:
            result = auto_repair.execute_auto_repair(
                action, system_data={}, approval=approval
            )
            assert result["action"] == action
            mocked_dispatch.assert_called_once_with(action, approval=approval)
    print("Mock repair-dispatch test: PASS (all eight actions routed to safe handler)")
    print("Safety: monitor, command, and repair functions were mocked/guarded.")


def run_offline_smoke_tests(controller, network_repair):
    """Test deterministic local choices and two-attempt bounds without AI/commands."""

    from healing import auto_repair

    radio_off = network_result(
        internet=False, dns=False, wifi_radio="Off",
        adapter_status="Disconnected",
    )
    adapter_disabled = network_result(
        internet=False, dns=False, adapter_status="Disabled",
    )
    dns_failed = network_result(internet=True, dns=False)
    healthy = network_result()
    unclear = network_result(
        internet=False, dns=False, adapter_status="Up",
        problems=["No internet connectivity", "Unknown local cause"],
    )
    repair_guards = [
        patch.object(network_repair, "check_network", forbidden_call),
        patch.object(network_repair, "heal_network", forbidden_call),
        patch.object(network_repair, "wait_for_recovery", forbidden_call),
        patch.object(network_repair, "run_command", forbidden_call),
        patch.object(network_repair, "step_wifi_radio_on", forbidden_call),
        patch.object(network_repair, "step_enable_adapter", forbidden_call),
        patch.object(network_repair, "step_connect_wifi", forbidden_call),
        patch.object(network_repair, "step_flush_dns", forbidden_call),
        patch.object(network_repair, "step_restore_dns_server", forbidden_call),
        patch.object(network_repair, "step_switch_dns_server", forbidden_call),
        patch.object(network_repair, "step_renew_ip", forbidden_call),
        patch.object(network_repair, "step_restart_adapter", forbidden_call),
    ]

    assert controller.select_local_network_action(radio_off) == "enable_wifi_radio"
    with patch.object(controller, "is_admin", return_value=True):
        assert controller.select_local_network_action(adapter_disabled) == "enable_network_adapter"
    assert controller.select_local_network_action(dns_failed) == "flush_dns"
    assert controller.select_local_network_action(unclear) == "manual_review"
    with patch.object(controller, "NETWORK_ALLOW_WIFI_RADIO_ON", False):
        assert controller.select_local_network_action(radio_off) == "manual_review"
        blocked_radio = controller.validate_network_repair_decision(
            {"selected_action": "enable_wifi_radio"}, radio_off, []
        )
        assert blocked_radio["selected_action"] == "manual_review"
        assert "disabled" in blocked_radio["reason"]
    with patch.object(controller, "is_admin", return_value=False):
        assert controller.select_local_network_action(adapter_disabled) == "manual_review"
    print("Offline policy selection tests: PASS (radio, adapter, DNS, unclear)")

    with patch.object(controller, "AUTO_HEAL_NETWORK_ENABLED", False):
        disabled = controller.run_offline_network_healing_loop(
            initial_network=dns_failed
        )
    assert disabled["attempted_actions"] == []
    assert disabled["manual_review_required"] is True
    assert disabled["stop_reason_code"] == "action_blocked"
    print("Disabled network-healing test: PASS (offline fallback performs no repair)")

    disconnected = network_result(
        internet=False, dns=False, wifi_radio="On",
        adapter_status="Disconnected",
    )
    with patch.object(controller, "NETWORK_WIFI_PROFILE", "SavedTestNetwork"):
        assert controller.select_local_network_action(disconnected) == "reconnect_wifi"
    print("Offline saved Wi-Fi selection test: PASS")

    def run_case(initial, after_states):
        remaining = iter(after_states)

        def mocked_dispatch(*, action, **_kwargs):
            after = next(remaining)
            return {
                "status": "recovered" if not after["problems"] else "no_improvement",
                "action": action,
                "attempted": True,
                "action_succeeded": True,
                "step": {"status": "done", "detail": "mocked; no command run"},
                "network_before": initial,
                "network_after": after,
            }

        with patch.object(controller, "check_network", return_value=initial), \
             patch.object(controller, "execute_auto_repair", side_effect=mocked_dispatch), \
             patch.object(controller, "ask_ai_for_network_repair", forbidden_call), \
             patch.object(controller, "is_admin", return_value=True):
            for guard in repair_guards:
                guard.start()
            try:
                return controller.run_offline_network_healing_loop()
            finally:
                for guard in reversed(repair_guards):
                    guard.stop()

    success = run_case(radio_off, [network_result()])
    assert success["network_recovered"] is True
    assert success["attempted_actions"] == ["enable_wifi_radio"]
    print("Offline recovery test: PASS (verified recovery stops the loop)")

    with patch.object(controller, "execute_auto_repair", auto_repair.execute_auto_repair), \
         patch.object(controller, "ask_ai_for_network_repair", forbidden_call), \
         patch.object(controller, "AUTO_HEAL_NETWORK_ENABLED", True), \
         patch.object(network_repair, "check_network", return_value=healthy), \
         patch.object(network_repair, "run_command", forbidden_call), \
         patch.object(network_repair, "step_flush_dns", forbidden_call):
        resolved_before_execution = controller.run_offline_network_healing_loop(
            initial_network=dns_failed
        )
    assert resolved_before_execution["attempted_actions"] == ["flush_dns"]
    assert resolved_before_execution["final_network_healthy"] is True
    assert resolved_before_execution["outcome"] == "recovered_without_repair"
    attempt = resolved_before_execution["attempts"][0]
    assert attempt["command_executed"] is False
    assert attempt["command_execution_result"]["status"] == "skipped"
    assert attempt["command_execution_result"]["succeeded"] is False
    assert resolved_before_execution["stop_reason_code"] == "network_resolved_without_repair"
    assert "no repair was performed" in resolved_before_execution["stop_reason"]
    print("Stale DNS diagnosis test: PASS (healthy pre-repair check is not reported as a repair)")

    failed = run_case(dns_failed, [dns_failed])
    assert failed["network_recovered"] is False
    assert failed["attempted_actions"] == ["flush_dns"]
    print("Offline failed-recovery test: PASS")
    print("Offline repeated-action test: PASS (DNS flush was not repeated)")

    unclear_result = run_case(unclear, [])
    assert unclear_result["status"] == "manual_review"
    assert unclear_result["offline_attempt_count"] == 0
    print("Offline unclear-cause test: PASS (manual review, no repair)")

    radio_now_on_adapter_off = network_result(
        internet=False, dns=False, wifi_radio="On",
        adapter_status="Disabled",
    )
    maximum = run_case(
        radio_off,
        [radio_now_on_adapter_off, radio_now_on_adapter_off],
    )
    assert maximum["offline_attempt_count"] == 2
    assert maximum["attempted_actions"] == [
        "enable_wifi_radio", "enable_network_adapter"
    ]
    assert len(maximum["attempted_actions"]) == len(set(maximum["attempted_actions"]))
    print("Offline attempt-limit test: PASS (two distinct local actions maximum)")

    wifi_off_after_cloud_failure = radio_off
    initial_dns_failure = dns_failed
    recovery_outputs = [
        {
            "status": "no_improvement",
            "action": "flush_dns",
            "action_succeeded": True,
            "step": {"status": "done", "detail": "mocked"},
            "network_after": wifi_off_after_cloud_failure,
        },
        {
            "status": "recovered",
            "action": "enable_wifi_radio",
            "action_succeeded": True,
            "step": {"status": "done", "detail": "mocked"},
            "network_after": healthy,
        },
    ]
    with patch.object(controller, "check_network", return_value=initial_dns_failure), \
         patch.object(controller, "execute_auto_repair", side_effect=recovery_outputs), \
         patch.object(controller, "ask_ai_for_network_repair", return_value={
             "selected_action": "manual_review",
             "_cloud_unavailable": True,
             "reason": "simulated cloud failure",
         }) as mocked_ai, \
         patch.object(controller, "is_admin", return_value=True):
        for guard in repair_guards:
            guard.start()
        try:
            fallback = controller.run_network_healing_loop(first_decision={
                "issue": "Network Issue",
                "selected_action": "flush_dns",
                "reason": "simulated online decision",
            })
        finally:
            for guard in reversed(repair_guards):
                guard.stop()
    assert fallback["network_recovered"] is True
    assert fallback["attempted_actions"] == ["flush_dns", "enable_wifi_radio"]
    assert fallback["offline_attempt_count"] == 1
    mocked_ai.assert_called_once()
    print("Cloud-failure fallback test: PASS (one cloud failure, then local recovery)")

    no_key_output = {
        "status": "recovered",
        "action": "enable_wifi_radio",
        "action_succeeded": True,
        "step": {"status": "done", "detail": "mocked"},
        "network_after": healthy,
    }
    with patch.object(controller, "client", None), \
         patch.object(controller, "check_network", return_value=radio_off), \
         patch.object(controller, "execute_auto_repair", return_value=no_key_output), \
         patch.object(controller, "ask_ai_for_network_repair", forbidden_call), \
         patch.object(controller, "is_admin", return_value=True):
        no_key_result = controller.run_agent({
            "issues": ["Network Issue"],
            "network": radio_off,
            "cpu": 0,
            "ram": 0,
            "disk": 0,
        })
    assert no_key_result["offline_fallback"] is True
    assert no_key_result["repair_result"]["network_recovered"] is True
    print("No-API-key fallback test: PASS (local recovery without an AI client)")
    print("Safety: offline AI, command, and repair entry points were guarded.")


def run_reporting_smoke_tests():
    """Verify consistent fields, outcome labels, and readable terminal output."""

    from healing.network_reporting import (
        STOP_REASON_LABELS,
        finalize_network_healing_report,
        print_network_healing_report,
    )

    bad = network_result(internet=False, dns=False)
    healthy = network_result()
    partly_better = network_result(
        internet=False, dns=False,
        problems=["No internet connectivity"],
    )

    base_attempt = {
        "attempt": 1,
        "action": "renew_ip",
        "decision": {"selected_action": "renew_ip", "reason": "No internet access."},
        "reason": "No internet access.",
        "validation_passed": True,
        "blocked": False,
        "network_before": bad,
        "network_after": healthy,
        "network_improved": True,
        "outcome": {
            "status": "recovered",
            "attempted": True,
            "action_succeeded": True,
            "step": {"status": "done", "detail": "mocked success"},
        },
        "source": "online_ai",
    }

    recovered = finalize_network_healing_report({
        "source": "online_ai",
        "network_before": bad,
        "network_after": healthy,
        "network_improved": True,
        "attempts": [base_attempt],
        "stop_reason_code": "network_recovered",
    }, "online_ai")
    assert recovered["outcome"] == "recovered"
    assert recovered["attempts"][0]["internet_connectivity_recovered"] is True
    assert recovered["attempts"][0]["command_executed"] is True

    partial = finalize_network_healing_report({
        "source": "offline_policy",
        "network_before": bad,
        "network_after": partly_better,
        "network_improved": True,
        "attempts": [{
            **base_attempt,
            "network_after": partly_better,
            "outcome": {
                "attempted": True,
                "action_succeeded": True,
                "step": {"status": "done", "detail": "mocked"},
            },
            "source": "offline_policy",
        }],
        "stop_reason_code": "maximum_attempts_reached",
    }, "offline_local_recovery")
    assert partial["outcome"] == "partially_improved"
    assert partial["healing_mode"] == "offline_local_recovery"

    failed = finalize_network_healing_report({
        "network_before": bad,
        "network_after": bad,
        "network_improved": False,
        "attempts": [{
            **base_attempt,
            "network_after": bad,
            "network_improved": False,
            "outcome": {
                "status": "failed",
                "attempted": True,
                "action_succeeded": False,
                "step": {"status": "failed", "detail": "mocked failure"},
            },
        }],
        "stop_reason_code": "maximum_attempts_reached",
        "attempt_limit_reached": True,
    }, "online_ai")
    assert failed["outcome"] == "failed"
    assert failed["attempts"][0]["command_executed"] is True
    assert failed["attempts"][0]["command_execution_result"]["succeeded"] is False

    blocked = finalize_network_healing_report({
        "network_before": bad,
        "network_after": bad,
        "attempts": [{
            "attempt": 1,
            "action": "restart_network_adapter",
            "reason": "Not justified.",
            "validation_passed": False,
            "blocked": True,
            "network_before": bad,
            "network_after": bad,
            "outcome": {"status": "blocked", "reason": "Not justified."},
        }],
        "manual_review_required": True,
        "stop_reason_code": "action_blocked",
    }, "manual_review")
    assert blocked["outcome"] == "manual_review"
    assert blocked["attempts"][0]["blocked"] is True
    assert blocked["attempts"][0]["validation_passed"] is False

    manual = finalize_network_healing_report({
        "status": "manual_review",
        "network_before": bad,
        "network_after": bad,
        "attempts": [],
        "manual_review_required": True,
        "stop_reason_code": "no_safe_action_available",
    }, "manual_review")
    assert manual["outcome"] == "manual_review"

    skipped = finalize_network_healing_report({
        "network_before": healthy,
        "network_after": healthy,
        "attempts": [],
        "stop_reason_code": "network_already_healthy",
    }, "online_ai")
    assert skipped["outcome"] == "skipped"
    assert skipped["network_recovered"] is False

    assert set(recovered) == set(partial) == set(failed) == set(manual) == set(skipped)
    output = StringIO()
    print_network_healing_report(recovered, write=output.write)
    rendered = output.getvalue()
    assert "Healing mode: Online AI" in rendered
    assert "Python validation: passed" in rendered
    assert "Repair command executed: yes" in rendered
    assert "Internet connectivity recovered: yes" in rendered
    assert "Outcome: recovered" in rendered

    offline_output = StringIO()
    print_network_healing_report(partial, write=offline_output.write)
    assert "Healing mode: Offline local recovery" in offline_output.getvalue()
    assert "Outcome: partially_improved" in offline_output.getvalue()

    for code in (
        "network_recovered",
        "maximum_attempts_reached",
        "no_safe_action_available",
        "ai_unavailable_local_recovery_exhausted",
        "action_blocked",
        "manual_intervention_required",
    ):
        assert code in STOP_REASON_LABELS
    print("Network report tests: PASS (all five outcomes, fields, and terminal text)")


def main():
    try:
        from agent import agent_controller as controller
        from healing import auto_repair
        from healing import network_repair
    except Exception as error:
        print("Could not load the project AI decision code:")
        print(f"{type(error).__name__}: {error}")
        print("Check dependencies and OPENROUTER_API_KEY in the project .env.")
        return 2

    original_validator = controller.validate_decision
    original_monitor = controller.check_network

    if "--loop-smoke" in sys.argv:
        run_loop_smoke_tests(controller, network_repair, auto_repair)
        return 0
    if "--offline-smoke" in sys.argv:
        run_offline_smoke_tests(controller, network_repair)
        return 0
    if "--report-smoke" in sys.argv:
        run_reporting_smoke_tests()
        return 0

    # Each test sends synthetic diagnostics to the real model decision path.
    # Bypass validation for the first pass so its raw choice can be displayed;
    # then call the original Python validator separately below.
    for scenario in build_scenarios():
        diagnostics = scenario["diagnostics"]
        system_data = {
            "cpu": 0,
            "ram": 0,
            "disk": 0,
            "issues": scenario["issues"],
            "network": diagnostics,
        }
        investigations = [{
            "tool": "analyze_network",
            "result": {
                "status": "completed",
                "tool": "analyze_network",
                "result": diagnostics,
            },
        }]
        raw_decisions = []

        def capture_without_validation(decision, *_args, **_kwargs):
            raw_decisions.append(deepcopy(decision))
            return decision

        try:
            with (
                patch.object(controller, "validate_decision", capture_without_validation),
                patch.object(controller, "check_network", forbidden_call),
                patch.object(controller, "execute_auto_repair", forbidden_call),
                patch.object(network_repair, "check_network", forbidden_call),
                patch.object(network_repair, "heal_network", forbidden_call),
                patch.object(network_repair, "wait_for_recovery", forbidden_call),
                patch.object(network_repair, "run_command", forbidden_call),
                patch.object(network_repair, "step_wifi_radio_on", forbidden_call),
                patch.object(network_repair, "step_enable_adapter", forbidden_call),
                patch.object(network_repair, "step_connect_wifi", forbidden_call),
                patch.object(network_repair, "step_flush_dns", forbidden_call),
                patch.object(network_repair, "step_renew_ip", forbidden_call),
                patch.object(network_repair, "step_restart_adapter", forbidden_call),
            ):
                controller.decide_healing_actions(system_data, investigations)
        except Exception as error:
            print(f"\nScenario: {scenario['name']}")
            print("AI-selected action: unavailable")
            print(f"Validation result: not run ({type(error).__name__}: {error})")
            print("Expected outcome matches: NO")
            continue

        raw = raw_decisions[0] if raw_decisions else None
        selected = raw.get("selected_action") if raw else None

        if raw is None:
            validated = {
                "selected_action": "manual_review",
                "reason": "The AI returned no decision to validate.",
            }
        else:
            validated = original_validator(
                deepcopy(raw), system_data, investigations
            )

        validated_action = validated.get("selected_action")
        matched = scenario["matches"](validated_action)
        validation_message = validated.get("reason", "accepted by Python validator")

        print(f"\nScenario: {scenario['name']}")
        print(f"AI-selected action: {selected or 'no decision'}")
        print(f"Validation result: {validated_action} ({validation_message})")
        print(f"Expected outcome: {scenario['expected']}")
        print(f"Expected outcome matches: {'YES' if matched else 'NO'}")

    # Protect against accidental changes to the controller's function object.
    assert controller.validate_decision is original_validator
    assert controller.check_network is original_monitor
    print("\nSafety: all monitor and repair entry points were guarded; no repairs ran.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
