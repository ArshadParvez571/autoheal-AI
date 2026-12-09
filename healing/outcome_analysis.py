"""Outcome analysis: did an approved repair actually fix the problem? (Phase 6)

Deterministic Python only (no AI). It reads the measured verification fields
that the existing healers already report and classifies the real outcome.
Command success alone is never treated as recovery: a ``completed`` result
without a positive verification signal is ``unverified``.

Outcomes:
    resolved            verified recovery after execution
    partially_resolved  executed; verification mixed or partial
    not_resolved        executed; verification shows no recovery
    pending_restart     executed; Windows applies it only after a restart (never forced)
    rolled_back         a change was undone by the healer's rollback
    failed              execution failed
    unverified          executed, but no verification evidence is available
    awaiting_approval   nothing ran: the exact approval is missing
    blocked             nothing ran: validation, safety or policy blocked it
    skipped             nothing ran: preconditions not met (admin, test mode, ...)
    not_executed        no repair result at all
"""

POSITIVE = {"verified", "both_improved", "process_improved", "system_improved", "running"}
PARTIAL = {"mixed_result", "partial"}          # "partial": repair state verified, symptom needs a retry
NEGATIVE = {"not_verified", "not_improved", "worsened", "failed", "unverified_failure"}

_NOT_RUN = {
    "awaiting_approval": "awaiting_approval",
    "blocked": "blocked", "rejected": "blocked", "manual_review": "blocked",
    "unsupported": "blocked", "stale_target": "blocked", "cancelled": "blocked",
    "skipped": "skipped", "test_mode": "skipped", "not_needed": "skipped",
}
_FAILED = {"failed", "error", "verification_failed"}


def _verification_signal(result):
    """Return (signal, evidence) from the fields the existing healers report."""
    if isinstance(result.get("network_recovered"), bool):
        return ("verified" if result["network_recovered"] else "not_verified",
                "check_network() after the repair")
    outcome = result.get("verification_outcome")
    if isinstance(outcome, str) and outcome:
        return outcome, "verification_outcome reported by the healer"
    for key in ("verification", "cpu_verification"):
        value = result.get(key)
        if isinstance(value, dict) and isinstance(value.get("status"), str):
            return value["status"], f"{key}.status"
    return None, None


def analyze_outcome(action, repair_result):
    """Classify one repair result. Never raises."""
    result = repair_result if isinstance(repair_result, dict) else None
    report = {"action": action, "outcome": "not_executed", "verified": None,
              "execution_attempted": False, "evidence": None,
              "status": None if result is None else result.get("status")}
    if result is None:
        return report

    status = str(result.get("status") or "").lower()
    attempted = result.get("execution_attempted", result.get("attempted"))
    if status in _NOT_RUN and attempted is not True:
        report["outcome"] = _NOT_RUN[status]
        return report

    report["execution_attempted"] = True if attempted is None else bool(attempted)
    if result.get("rolled_back") is True or result.get("rollback_verified") is True \
            or status == "rolled_back":
        report.update(outcome="rolled_back", verified=False, evidence="healer rollback")
        return report

    signal, evidence = _verification_signal(result)
    report["evidence"] = evidence
    if signal == "pending_restart" or status == "pending_restart":
        report.update(outcome="pending_restart", verified=None)
    elif signal in POSITIVE:
        report.update(outcome="partially_resolved" if status == "partial" else "resolved",
                      verified=True)
    elif signal in PARTIAL:
        report.update(outcome="partially_resolved", verified=False)
    elif signal in NEGATIVE:
        report.update(outcome="failed" if status in _FAILED else "not_resolved", verified=False)
    elif status in _FAILED:
        report.update(outcome="failed", verified=False)
    else:
        # Includes "completed" with no measurement: success of a command is not recovery.
        report.update(outcome="unverified", verified=None)
    return report


def summarize_outcomes(history_entries):
    """Per-action outcome counts from saved history entries (``repair_results`` rows)."""
    summary = {}
    for entry in history_entries or []:
        if not isinstance(entry, dict):
            continue
        for row in entry.get("repair_results") or []:
            if not isinstance(row, dict) or not row.get("action"):
                continue
            outcome = row.get("outcome_analysis", {}).get("outcome") if isinstance(
                row.get("outcome_analysis"), dict) else analyze_outcome(row["action"], row)["outcome"]
            counts = summary.setdefault(row["action"], {"total": 0})
            counts["total"] += 1
            counts[outcome] = counts.get(outcome, 0) + 1
    for counts in summary.values():
        executed = counts["total"] - sum(counts.get(key, 0) for key in (
            "awaiting_approval", "blocked", "skipped", "not_executed"))
        counts["verified_success_rate"] = (
            round(counts.get("resolved", 0) / executed, 3) if executed else None)
    return summary
