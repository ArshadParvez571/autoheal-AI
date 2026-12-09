"""Shared structured and terminal reporting for network healing sessions."""


STOP_REASON_LABELS = {
    "network_recovered": "Network recovered",
    "network_resolved_without_repair": (
        "Network became healthy before repair execution; no repair was performed"
    ),
    "network_healthy_after_failed_attempt": (
        "Network is healthy, but the attempted repair did not succeed"
    ),
    "network_already_healthy": "Network already healthy; no repair needed",
    "maximum_attempts_reached": "Maximum attempts reached",
    "no_safe_action_available": "No safe action available",
    "ai_unavailable_local_recovery_exhausted": (
        "AI unavailable and local recovery exhausted"
    ),
    "action_blocked": "Action blocked",
    "manual_intervention_required": "Manual intervention required",
    "execution_status_unknown": "Network recovered; repair execution status is unknown",
}


def attempt_execution_metadata(attempt):
    """Return tri-state execution facts for one normalized attempt."""
    attempt = attempt if isinstance(attempt, dict) else {}
    details = attempt.get("outcome_details") or attempt.get("outcome") or attempt.get("repair_result") or {}
    details = details if isinstance(details, dict) else {}
    step = details.get("step") or {}
    step = step if isinstance(step, dict) else {}

    attempted = details.get("attempted")
    if not isinstance(attempted, bool):
        attempted = None
    command_executed = attempt.get("command_executed")
    if not isinstance(command_executed, bool):
        if isinstance(attempted, bool):
            command_executed = attempted
        elif step.get("status") in {"done", "failed"}:
            command_executed = True
        elif step.get("status") in {"skipped", "blocked"}:
            command_executed = False
        else:
            command_executed = None

    action_succeeded = details.get("action_succeeded")
    command_result = attempt.get("command_execution_result") or {}
    if not isinstance(action_succeeded, bool):
        candidate = command_result.get("succeeded") if isinstance(command_result, dict) else None
        if isinstance(candidate, bool):
            action_succeeded = candidate
        elif step.get("status") == "done":
            action_succeeded = True
        elif step.get("status") in {"failed", "skipped", "blocked"}:
            action_succeeded = False
        else:
            action_succeeded = None

    verification_performed = details.get("verification_performed")
    if not isinstance(verification_performed, bool):
        verification_performed = None
    return {
        "attempted": attempted,
        "command_executed": command_executed,
        "action_succeeded": action_succeeded,
        "verification_performed": verification_performed,
        "verification_result": details.get("verification_result"),
    }


def network_execution_summary(attempts):
    """Aggregate tri-state facts without turning missing values into No."""
    if not isinstance(attempts, list):
        return {key: None for key in (
            "attempted", "command_executed", "action_succeeded", "verification_performed",
        )}
    if not attempts:
        return {key: False for key in (
            "attempted", "command_executed", "action_succeeded", "verification_performed",
        )}
    metadata = [attempt_execution_metadata(item) for item in attempts]

    def aggregate(key):
        values = [item[key] for item in metadata]
        if any(value is True for value in values):
            return True
        if values and all(value is False for value in values):
            return False
        return None

    return {key: aggregate(key) for key in (
        "attempted", "command_executed", "action_succeeded", "verification_performed",
    )}


def _command_result(result):
    step = result.get("step") or {}
    status = step.get("status") or result.get("command_status") or result.get("status", "unknown")
    succeeded = result.get("action_succeeded")
    if not isinstance(succeeded, bool):
        succeeded = True if status == "done" else False if status in {"failed", "skipped", "blocked"} else None
    return {
        "status": status,
        "succeeded": succeeded,
        "detail": step.get("detail") or result.get("reason") or result.get("message", ""),
    }


def _normalize_attempt(entry, index):
    result = entry.get("outcome_details") or entry.get("outcome") or entry.get("repair_result") or {}
    decision = entry.get("decision") or {}
    before = entry.get("network_before") or result.get("network_before") or {}
    after = entry.get("network_after") or result.get("network_after") or before
    command = _command_result(result)
    validation_passed = entry.get("validation_passed", True)
    blocked = bool(
        entry.get("blocked")
        or result.get("status") == "blocked"
        or (result.get("step") or {}).get("status") == "skipped"
    )
    return {
        "attempt_number": entry.get("attempt", index),
        "action_selected": entry.get("action") or decision.get("selected_action", "unknown"),
        "reason": entry.get("reason") or decision.get("reason", ""),
        "validation_passed": bool(validation_passed),
        "blocked": blocked,
        "command_executed": (
            result.get("attempted") if isinstance(result.get("attempted"), bool)
            else True if (result.get("step") or {}).get("status") in {"done", "failed"}
            else False if (result.get("step") or {}).get("status") in {"skipped", "blocked"}
            else None
        ),
        "attempted": result.get("attempted") if isinstance(result.get("attempted"), bool) else None,
        "action_succeeded": result.get("action_succeeded") if isinstance(result.get("action_succeeded"), bool) else command["succeeded"],
        "verification_performed": result.get("verification_performed") if isinstance(result.get("verification_performed"), bool) else None,
        "command_execution_result": command,
        "dns_configuration_changed": bool(
            result.get("dns_configuration_changed")
            or (result.get("step") or {}).get("dns_configuration_changed")
        ),
        "dns_resolution_verified": bool((result.get("step") or {}).get("dns_resolution_verified")),
        "dns_servers_before": (result.get("step") or {}).get("dns_servers_before", []),
        "dns_servers_after": (result.get("step") or {}).get("dns_servers_after", []),
        "rollback_attempted": bool((result.get("step") or {}).get("rollback_attempted")),
        "rollback_verified": (result.get("step") or {}).get("rollback_verified"),
        "dns_recovered": (not before["dns_working"] and after["dns_working"])
            if isinstance(before.get("dns_working"), bool) and isinstance(after.get("dns_working"), bool) else None,
        "network_recovered": not after["problems"] if isinstance(after.get("problems"), list) else None,
        "network_health_before": before,
        "network_health_after": after,
        "network_health_improved": entry.get("network_improved", result.get("network_improved")),
        "internet_connectivity_recovered": (not before["internet_reachable"] and after["internet_reachable"])
            if isinstance(before.get("internet_reachable"), bool) and isinstance(after.get("internet_reachable"), bool) else None,
        # Retain source details for logs and future dashboard views.
        "source": entry.get("source", "online_ai"),
        "outcome_details": result,
        "action": entry.get("action") or decision.get("selected_action", "unknown"),
        "outcome": result,
        "decision": decision,
    }


def finalize_network_healing_report(raw, healing_mode=None):
    """Normalize online and offline loop results to the same report schema."""

    raw = dict(raw or {})
    initial = raw.get("initial_network_status") or raw.get("network_before") or {}
    final = raw.get("final_network_status") or raw.get("network_after") or initial
    raw_attempts = raw.get("attempts") or []
    attempts = [
        _normalize_attempt(entry, index)
        for index, entry in enumerate(raw_attempts, start=1)
    ]
    initially_healthy = "problems" in initial and not initial.get("problems")
    final_healthy = "problems" in final and not final.get("problems")
    recovered = bool(initial.get("problems")) and final_healthy
    improved = bool(raw.get("network_improved", False))
    successful_repair = any(
        item["command_executed"] is True
        and item["command_execution_result"]["succeeded"]
        and item["outcome_details"].get("action_succeeded") is True
        for item in attempts
    )
    repair_attempted = any(item["command_executed"] is True for item in attempts)
    execution_unknown = any(
        item["command_executed"] is None
        or (item["command_executed"] is True and (
            item["action_succeeded"] is None
            or item["command_execution_result"].get("succeeded") is None
        ))
        for item in attempts
    )

    if initially_healthy:
        outcome = "skipped"
    elif recovered:
        if successful_repair:
            outcome = "recovered"
        elif repair_attempted:
            outcome = "recovered_execution_unknown" if execution_unknown else "recovered_after_failed_attempt"
        elif execution_unknown:
            outcome = "recovered_execution_unknown"
        else:
            outcome = "recovered_without_repair"
    elif improved:
        outcome = "partially_improved"
    elif (
        not any(item["command_executed"] for item in attempts)
        or raw.get("stop_reason_code") in {"action_blocked", "manual_intervention_required"}
        or (raw.get("status") == "manual_review" and not raw.get("attempt_limit_reached") and not attempts)
    ):
        outcome = "manual_review"
    else:
        outcome = "failed"

    stop_code = raw.get("stop_reason_code")
    if not stop_code:
        if recovered:
            stop_code = (
                "network_recovered"
                if successful_repair
                else "execution_status_unknown"
                if execution_unknown
                else "network_healthy_after_failed_attempt"
                if repair_attempted
                else "network_resolved_without_repair"
            )
        elif initially_healthy:
            stop_code = "network_already_healthy"
        elif raw.get("attempt_limit_reached"):
            stop_code = "maximum_attempts_reached"
        elif raw.get("ai_unavailable"):
            stop_code = "ai_unavailable_local_recovery_exhausted"
        elif raw.get("action_blocked") or any(item["blocked"] for item in attempts):
            stop_code = "action_blocked"
        elif raw.get("manual_review_required") or raw.get("status") == "manual_review":
            stop_code = "no_safe_action_available"
        elif not attempts:
            stop_code = "no_safe_action_available"
        else:
            stop_code = "maximum_attempts_reached"
    elif recovered and not successful_repair:
        stop_code = (
            "execution_status_unknown"
            if execution_unknown else "network_healthy_after_failed_attempt"
            if repair_attempted else "network_resolved_without_repair"
        )

    if healing_mode is None:
        healing_mode = raw.get("healing_mode")
    if healing_mode is None:
        if raw.get("source") in {"offline_policy", "offline_fallback"}:
            healing_mode = (
                "offline_local_recovery" if attempts else "manual_review"
            )
        elif outcome == "manual_review" and not attempts:
            healing_mode = "manual_review"
        else:
            healing_mode = "online_ai"

    message = raw.get("message") or STOP_REASON_LABELS.get(stop_code, "Healing session stopped")
    return {
        # `status` remains a convenient legacy field; values now match outcome.
        "status": outcome,
        "action": "network_heal",
        "source": raw.get("source"),
        "healing_mode": healing_mode,
        "initial_network_status": initial,
        "initial_problems": initial.get("problems", []),
        "attempt_count": len(attempts),
        "attempted_actions": [item["action_selected"] for item in attempts],
        "attempts": attempts,
        "final_network_status": final,
        "final_problems": final.get("problems", []),
        "final_network_healthy": final_healthy,
        "outcome": outcome,
        "stop_reason_code": stop_code,
        "stop_reason": STOP_REASON_LABELS.get(stop_code, message),
        "message": message,
        "network_before": initial,
        "network_after": final,
        "problems_before": initial.get("problems", []),
        "problems_after": final.get("problems", []),
        "network_improved": improved,
        "network_recovered": recovered,
        "internet_connectivity_recovered": bool(
            not initial.get("internet_reachable")
            and final.get("internet_reachable")
        ),
        "steps": raw.get("steps", []),
        "attempt_limit": raw.get("attempt_limit"),
        "offline_attempt_count": raw.get("offline_attempt_count", 0),
        "online_attempt_count": raw.get("online_attempt_count", 0),
        "manual_review_required": raw.get("manual_review_required", False),
        "attempt_limit_reached": raw.get("attempt_limit_reached", False),
        "ai_unavailable": raw.get("ai_unavailable", False),
    }


def _network_summary(network):
    if not network:
        return "Diagnostics unavailable"
    internet = "reachable" if network.get("internet_reachable") else "unavailable"
    dns = "working" if network.get("dns_working") else "failing"
    latency = network.get("latency_ms")
    latency_text = f"{latency} ms" if latency is not None else "unknown"
    loss = network.get("packet_loss_pct", "unknown")
    health = "healthy" if not network.get("problems") else "problems detected"
    return (
        f"{health}; internet {internet}; DNS {dns}; "
        f"latency {latency_text}; packet loss {loss}%"
    )


def print_network_healing_report(report, write=print):
    """Print a compact beginner-friendly report from the structured result."""

    write("\n========== NETWORK HEALING REPORT ==========")
    write(f"Initial status: {_network_summary(report.get('initial_network_status', {}))}")
    problems = report.get("initial_problems", [])
    write("Initial problems: " + ("; ".join(problems) if problems else "none"))
    mode_labels = {
        "online_ai": "Online AI",
        "offline_local_recovery": "Offline local recovery",
        "manual_review": "Manual review",
    }
    mode = report.get("healing_mode", "manual_review")
    write(f"Healing mode: {mode_labels.get(mode, mode)}")
    write(f"Repair attempts: {report.get('attempt_count', 0)}")

    for attempt in report.get("attempts", []):
        write(
            f"\nAttempt {attempt['attempt_number']}: "
            f"{attempt['action_selected']}"
        )
        write(f"  Reason: {attempt.get('reason') or 'No reason supplied.'}")
        write(f"  Python validation: {'passed' if attempt.get('validation_passed') else 'failed'}")
        write(f"  Blocked: {'yes' if attempt.get('blocked') else 'no'}")
        write(f"  Repair command executed: {'yes' if attempt.get('command_executed') else 'no'}")
        command = attempt.get("command_execution_result", {})
        command_result = "succeeded" if command.get("succeeded") else "did not succeed"
        write(f"  Command result: {command_result} ({command.get('status', 'unknown')})")
        if command.get("detail"):
            write(f"  Repair detail: {command['detail']}")
        write(f"  DNS resolution recovered: {'yes' if attempt.get('dns_recovered') else 'no'}")
        if attempt.get("action_selected") == "switch_dns_server":
            write(f"  DNS resolution test passed: {'yes' if attempt.get('dns_resolution_verified') else 'no'}")
            if attempt.get("dns_servers_before") or attempt.get("dns_servers_after"):
                write(f"  IPv4 DNS servers: {attempt.get('dns_servers_before', [])} -> {attempt.get('dns_servers_after', [])}")
            if attempt.get("rollback_attempted"):
                write(f"  Previous DNS settings restored: {'yes' if attempt.get('rollback_verified') else 'no'}")
        write(f"  DNS configuration changed successfully: {'yes' if attempt.get('dns_configuration_changed') else 'no'}")
        write(f"  Network before: {_network_summary(attempt.get('network_health_before', {}))}")
        write(f"  Network after: {_network_summary(attempt.get('network_health_after', {}))}")
        write(f"  Network health improved: {'yes' if attempt.get('network_health_improved') else 'no'}")
        write(f"  Internet connectivity recovered: {'yes' if attempt.get('internet_connectivity_recovered') else 'no'}")
        write(f"  Network actually recovered: {'yes' if attempt.get('network_recovered') else 'no'}")

    write(f"\nFinal status: {_network_summary(report.get('final_network_status', {}))}")
    problems = report.get("final_problems", [])
    write("Final problems: " + ("; ".join(problems) if problems else "none"))
    write(f"Outcome: {report.get('outcome', 'manual_review')}")
    write(f"Stopped because: {report.get('stop_reason', 'Manual intervention required')}")
    write("============================================\n")
