"""Dashboard adapter to the existing exact-approval repair dispatcher."""

from healing.repair_approval import approval_matches


NETWORK_ACTIONS = {
    "enable_wifi_radio", "enable_network_adapter", "reconnect_wifi", "flush_dns",
    "restore_dns_server", "switch_dns_server", "renew_ip", "restart_network_adapter",
}


def consume_execution_token(proposal_id, executed_ids):
    """Atomically consume a UI-session proposal ID before any repair call."""
    if not isinstance(proposal_id, str) or not proposal_id.strip():
        return False
    if not isinstance(executed_ids, set) or proposal_id in executed_ids:
        return False
    executed_ids.add(proposal_id)
    return True


def dispatch_approved_repair(decision, system_data, approval, subsystem):
    """Dispatch one approved proposal through existing healing modules only."""
    decision = decision if isinstance(decision, dict) else {}
    action = decision.get("selected_action")
    pid = decision.get("target_pid")
    process = decision.get("target_process")
    device = decision.get("target_device")
    if not approval_matches(approval, action, pid, process, device):
        from healing.repair_approval import awaiting_approval_result
        return awaiting_approval_result(action, pid, process, device, approval)

    if decision.get("event_log_group"):
        from healing.event_log_healing import dispatch_event_repair
        _, outcome = dispatch_event_repair(
            decision["event_log_group"], system_data, approved_actions=[approval]
        )
        return outcome

    if action in NETWORK_ACTIONS:
        if subsystem == "OS":
            # AI OS approval authorizes one exact network action only. Avoid the
            # multi-step loop (and any follow-up model decision) in this route.
            from config import AUTO_HEAL_BRAVE_ENABLED
            from healing.auto_repair import execute_auto_repair
            return execute_auto_repair(
                action=action, system_data=system_data,
                auto_heal_enabled=AUTO_HEAL_BRAVE_ENABLED,
                target_pid=pid, target_process=process, target_device=device,
                approval=approval,
            )
        from agent.agent_controller import run_network_healing_loop
        return run_network_healing_loop(
            first_decision=decision, system_data=system_data,
            approved_actions=[approval],
        )

    from config import AUTO_HEAL_BRAVE_ENABLED
    from healing.auto_repair import execute_auto_repair
    return execute_auto_repair(
        action=action, system_data=system_data,
        auto_heal_enabled=AUTO_HEAL_BRAVE_ENABLED,
        target_pid=pid, target_process=process, target_device=device,
        approval=approval,
    )
