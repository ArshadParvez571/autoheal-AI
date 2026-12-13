"""Dashboard adapter to the existing exact-approval repair dispatcher."""

from healing.repair_approval import approval_matches
from healing.repair_registry import actions_for_domains


# The 8 registered network repairs (healing/repair_registry.py).
NETWORK_ACTIONS = actions_for_domains("network")


def consume_execution_token(proposal_id, executed_ids):
    """Atomically consume a one-use ID (attempt token or dispatched proposal ID)."""
    if not isinstance(proposal_id, str) or not proposal_id.strip():
        return False
    if not isinstance(executed_ids, set) or proposal_id in executed_ids:
        return False
    executed_ids.add(proposal_id)
    return True


def new_attempt_token():
    """A fresh random one-use token for one explicit Approve click."""
    import uuid
    return uuid.uuid4().hex


def begin_approval_attempt(pending, used_attempt_tokens, executed_ids):
    """Claim one approval click before any backend call. Returns (ok, reason).

    Token lifecycle:
    - Each Approve click gets its own random ``attempt_token``; it is consumed
      here, first, so a rerun or replay of the same click can never run again.
    - The proposal ID is *not* consumed here. It is reserved (with
      ``consume_execution_token``) only immediately before the repair is
      dispatched, so an attempt stopped earlier (stale, invalid, failed check)
      leaves the proposal free for a new, explicit approval.
    - A proposal that was already dispatched in this session stays blocked.
    """
    pending = pending if isinstance(pending, dict) else {}
    if not consume_execution_token(pending.get("attempt_token"), used_attempt_tokens):
        return False, ("This approval was already used or is incomplete; no repair was run. "
                       "Click Approve again to start a new attempt.")
    proposal_id = pending.get("proposal_id")
    if not isinstance(proposal_id, str) or not proposal_id.strip():
        return False, "This approval has no proposal ID; no repair was run."
    if not isinstance(executed_ids, set) or proposal_id in executed_ids:
        return False, ("This exact repair was already run in this session; it cannot run again. "
                       "Restart the dashboard and scan again if the problem returns.")
    return True, ""


def dispatch_approved_repair(decision, system_data, approval, subsystem):
    """Dispatch one approved proposal through existing healing modules only."""
    decision = decision if isinstance(decision, dict) else {}
    action = decision.get("selected_action")
    # Backup read-only block before any healing module is reached.
    from healing import read_only
    if read_only.read_only_enabled():
        return read_only.blocked_result(action)
    if decision.get("requires_ai_decision") is True and decision.get("ai_evaluated_service_start") is not True:
        # A Python-built candidate that still needs a validated AI decision.
        return {"status": "blocked", "action": action, "execution_attempted": False,
                "reason": "This service start needs an AI recommendation and Python validation "
                          "before it can be approved; it cannot run from the rule-based path."}
    pid = decision.get("target_pid")
    process = decision.get("target_process")
    device = decision.get("target_device")
    if not approval_matches(approval, action, pid, process, device):
        from healing.repair_approval import awaiting_approval_result
        return awaiting_approval_result(action, pid, process, device, approval)

    if not decision.get("event_log_group"):
        # Python safety gate on the freshly validated decision (can only block).
        from healing import safety_gate
        gate = safety_gate.evaluate(decision, domain="os" if subsystem == "OS" else "console",
                                    validated=True)
        if gate["repair"] and not gate["passed"]:
            return safety_gate.blocked_result(gate, action)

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
