"""Subsystem-specific healing result displays backed by execution results."""

from healing.network_reporting import attempt_execution_metadata, network_execution_summary


def _status(result):
    status = str((result or {}).get("status", "unknown")).lower()
    return {"completed": "Success", "recovered": "Success",
            "recovered_after_failed_attempt": "Partial",
            "recovered_without_repair": "Unverified", "improved": "Partial",
            "recovered_execution_unknown": "Unverified",
            "partially_improved": "Partial", "no_improvement": "Unverified",
            "unknown": "Unverified", "not_verified": "Unverified",
            "manual_review": "Unverified", "skipped": "Unverified"}.get(
                status, status.replace("_", " ").title()
            )


REPAIR_STAGES = ("Repair recommended", "Awaiting approval", "Executing", "Successful",
                 "Partially successful", "Failed", "Manual review", "Blocked: read-only mode")

_SUCCESS = {"completed", "recovered", "success", "succeeded", "already_at_target", "verified"}
_PARTIAL = {"recovered_after_failed_attempt", "improved", "partially_improved"}
_FAILED = {"failed", "error", "rolled_back", "rollback_failed", "execution_failed",
           "verification_failed", "no_improvement"}


def repair_stage(result):
    """One plain label for where a repair stands (display only; never changes a decision)."""
    result = result or {}
    if result.get("read_only") is True:
        return "Blocked: read-only mode"
    status = str(result.get("status") or result.get("outcome") or "").lower()
    if status == "awaiting_approval":
        return "Awaiting approval"
    if status in {"executing", "running"}:
        return "Executing"
    if status in _SUCCESS:
        return "Successful"
    if status in _PARTIAL:
        return "Partially successful"
    if status in _FAILED:
        return "Failed"
    if status in {"proposed", "recommended"}:
        return "Repair recommended"
    # manual_review, blocked, denied, skipped, unknown, not verified, missing ...
    return "Manual review"


def _value(value):
    return "Unavailable" if value is None else value


def _yes_no_unknown(value):
    return "Yes" if value is True else "No" if value is False else "Unknown / Not recorded"


def render_cpu_result(st, record):
    result = record.get("outcome") or {}
    decision = result.get("decision") or {}
    verification = result.get("cpu_verification") or {}
    priority_status = result.get("status", "unknown")
    priority_labels = {
        "completed": "Success — priority changed",
        "already_at_target": "Already at target priority — no change required.",
        "failed": "Failed — priority change failed",
        "unverified": "Unverified — priority change could not be verified",
    }
    st.subheader("CPU Healing Results")
    st.write(f"Repair status: **{priority_labels.get(priority_status, _status(result))}**")
    st.write(f"Target process: {_value(result.get('process') or decision.get('target_process'))} · PID {_value(result.get('pid') or decision.get('target_pid'))}")
    action = result.get("action") or record.get("action")
    st.write(f"Action performed: {_value(action)}")
    cols = st.columns(5)
    cols[0].metric("Process CPU before", f"{result['process_cpu_before']}%" if result.get("process_cpu_before") is not None else "Unavailable")
    cols[1].metric("Process CPU after", f"{result['process_cpu_after']}%" if result.get("process_cpu_after") is not None else "Unavailable")
    cols[2].metric("System CPU before", f"{result['system_cpu_before']}%" if result.get("system_cpu_before") is not None else "Unavailable")
    cols[3].metric("System CPU after", f"{result['system_cpu_after']}%" if result.get("system_cpu_after") is not None else "Unavailable")
    cols[4].metric("CPU measurement", verification.get("status", "Unavailable"))
    st.write(f"Previous priority: {_value(result.get('old_priority'))}")
    st.write(f"New priority: {_value(result.get('new_priority'))}")
    if priority_status == "already_at_target":
        st.write("Priority change verified: Not applicable — the existing target priority was confirmed.")
    else:
        st.write(f"Priority change verified: {'Yes' if result.get('priority_change_verified') is True else 'No' if result.get('priority_change_verified') is False else 'Unavailable'}")
    if priority_status not in {"completed", "already_at_target"}:
        st.write(f"Failure reason: {_value(result.get('reason') or result.get('message') or record.get('reason'))}")


def render_ram_result(st, record):
    result = record.get("outcome") or {}
    decision = result.get("decision") or {}
    verification = result.get("verification") or {}
    action = result.get("action") or record.get("action")
    st.subheader("RAM Healing Results")
    st.write(f"Repair status: **{_status(result)}**")
    st.write(f"Target application: {_value(result.get('process') or decision.get('target_process'))}")
    pids = result.get("pids") or result.get("target_pids") or ([result.get("pid")] if result.get("pid") is not None else ([decision.get("target_pid")] if decision.get("target_pid") is not None else []))
    st.write("PID(s): " + (", ".join(map(str, pids)) if pids else "Unavailable"))
    st.write(f"Action performed: {_value(action)}")
    before, after = result.get("ram_before", verification.get("ram_before")), result.get("ram_after", verification.get("ram_after"))
    cols = st.columns(3)
    cols[0].metric("RAM before", f"{before}%" if before is not None else "Unavailable")
    cols[1].metric("RAM after", f"{after}%" if after is not None else "Unavailable")
    cols[2].metric("RAM freed", f"{result['ram_freed_mb']} MB" if result.get("ram_freed_mb") is not None else "Unavailable")
    st.write(f"Application closed successfully: {_value(result.get('closed_successfully'))}")
    st.write(f"Application restarted successfully: {_value(result.get('restarted')) if action == 'restart_approved_app' else 'Not applicable'}")
    st.write(f"Verification: {verification.get('status', 'Unavailable')}")
    if _status(result) != "Success":
        st.write(f"Failure reason: {_value(result.get('reason') or result.get('message') or record.get('reason'))}")


def render_network_result(st, record):
    result = record.get("outcome") or {}
    before = result.get("initial_network_status") or result.get("network_before") or {}
    after = result.get("final_network_status") or result.get("network_after") or {}
    attempts_value = result.get("attempts")
    attempts = attempts_value if isinstance(attempts_value, list) else []
    action = ", ".join(result.get("attempted_actions") or [a.get("action") or a.get("action_selected", "") for a in attempts if a.get("action") or a.get("action_selected")]) or result.get("action") or record.get("action")
    adapter_before = before.get("adapter_states") or []
    adapter_after = after.get("adapter_states") or []
    step = result.get("step") or {}
    adapter_name = (result.get("affected_adapter") or step.get("adapter") or
                    next((a.get("name") for a in adapter_before + adapter_after if a.get("name")), None))
    st.subheader("Network Healing Results")
    classification = result.get("outcome") or result.get("status") or "unknown"
    st.write(f"Healing outcome: **{str(classification).replace('_', ' ').title()}**")
    st.write(f"Repair action(s) selected: {_value(action)}")
    summary = network_execution_summary(attempts_value if isinstance(attempts_value, list) else None)
    st.write(f"Action attempted: {_yes_no_unknown(summary['attempted'])}")
    st.write(f"Command executed: {_yes_no_unknown(summary['command_executed'])}")
    st.write(f"Repair executed successfully: {_yes_no_unknown(summary['action_succeeded'])}")
    st.write(f"Verification performed: {_yes_no_unknown(summary['verification_performed'])}")
    for index, attempt in enumerate(attempts, start=1):
        metadata = attempt_execution_metadata(attempt)
        selected = attempt.get("action_selected") or attempt.get("action") or "Unknown action"
        st.write(
            f"Attempt {attempt.get('attempt_number', index)} ({selected}): "
            f"attempted {_yes_no_unknown(metadata['attempted'])}; "
            f"command executed {_yes_no_unknown(metadata['command_executed'])}; "
            f"action succeeded {_yes_no_unknown(metadata['action_succeeded'])}; "
            f"verification performed {_yes_no_unknown(metadata['verification_performed'])}."
        )
    st.write(f"Target adapter: {_value(adapter_name)}")
    cols = st.columns(4)
    cols[0].metric("Adapter state before / after", f"{adapter_before[0].get('status', 'Unavailable') if adapter_before else 'Unavailable'} / {adapter_after[0].get('status', 'Unavailable') if adapter_after else 'Unavailable'}")
    cols[1].metric("Wi-Fi radio before / after", f"{_value(before.get('wifi_radio'))} / {_value(after.get('wifi_radio'))}")
    cols[2].metric("Internet before / after", f"{_value(before.get('internet_reachable'))} / {_value(after.get('internet_reachable'))}")
    cols[3].metric("DNS before / after", f"{_value(before.get('dns_working'))} / {_value(after.get('dns_working'))}")
    cols = st.columns(2)
    cols[0].metric("Latency before / after (ms)", f"{_value(before.get('latency_ms'))} / {_value(after.get('latency_ms'))}")
    cols[1].metric("Packet loss before / after (%)", f"{_value(before.get('packet_loss_pct'))} / {_value(after.get('packet_loss_pct'))}")
    st.write(f"Network recovered: {_yes_no_unknown(result.get('network_recovered'))}")
    st.write(f"Final network health: {_yes_no_unknown(result.get('final_network_healthy'))}")
    if classification not in {"recovered", "recovered_without_repair", "recovered_after_failed_attempt"}:
        st.write(f"Failure reason: {_value(result.get('reason') or result.get('stop_reason') or result.get('message') or record.get('reason'))}")

