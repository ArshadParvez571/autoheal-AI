"""History context for AI repair decisions (pure Python, read-only, no AI).

Summarizes the saved monitoring history (``logs/system_history.json``) so the AI
does not decide from one snapshot alone:

- baseline:     this PC's usual CPU / RAM / disk level over the window
- persistence:  whether an issue is new or has been flagged for a while
- past_repairs: how often each repair actually worked for that issue

``apply_ineffective_rule`` is the Python side: a CPU/RAM/disk/network repair that
ran often for the same issue but rarely worked becomes ``manual_review``. It can
only block a repair, never allow one. Nothing here executes or approves anything.
"""

import json
import statistics
from datetime import datetime, timedelta
from pathlib import Path

from config import (
    HISTORY_CONTEXT_WINDOW_DAYS,
    INEFFECTIVE_REPAIR_MAX_SUCCESS_RATE,
    INEFFECTIVE_REPAIR_MIN_RUNS,
)


HISTORY_PATH = Path(__file__).resolve().parents[1] / "logs" / "system_history.json"
RECENT_CHECKS = 10
_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# Issue -> (history field, system_data field) for the usual-level baseline.
METRICS = {
    "High CPU Usage": ("cpu_usage", "cpu"),
    "High RAM Usage": ("ram_usage", "ram"),
    "Low Disk Space": ("disk_usage", "disk"),
}
# Repairs the ineffective-repair rule applies to (console domain only).
RESOURCE_ACTIONS = frozenset({
    "reduce_process_priority", "enable_efficiency_mode", "close_approved_brave",
    "close_approved_app", "restart_approved_app", "temp_cleanup",
    "enable_wifi_radio", "enable_network_adapter", "reconnect_wifi", "flush_dns",
    "restore_dns_server", "switch_dns_server", "renew_ip", "restart_network_adapter",
})
# Repairs whose "completed" only means the setting changed; CPU must be measured lower.
MEASURED_CPU_ACTIONS = frozenset({"reduce_process_priority", "enable_efficiency_mode"})
# Stored repair statuses grouped by what actually happened.
WORKED = frozenset({"completed", "recovered", "verified", "success", "succeeded"})
DID_NOT_WORK = frozenset({"partial", "failed", "start_failed", "verification_failed",
                          "not_improved", "not_recovered", "rolled_back"})
# reduce_process_priority reports "completed" once the priority changed; whether
# CPU actually went down is in its cpu_verification result.
CPU_IMPROVED = frozenset({"improved", "both_improved", "process_improved", "system_improved"})
CPU_NOT_IMPROVED = frozenset({"worsened", "no_significant_change", "mixed_result", "not_improved"})


def load_records(path=None):
    """Return the saved history as a list of dicts ([] if missing or unreadable)."""
    try:
        with open(path or HISTORY_PATH, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    # Learn only from this PC's history (records from another PC are skipped).
    from monitoring.target_pc import record_belongs_here
    return [item for item in data if isinstance(item, dict) and record_belongs_here(item)]


def _time(record):
    try:
        return datetime.strptime(str(record.get("timestamp"))[:19], _TIME_FORMAT)
    except (TypeError, ValueError):
        return None


def _in_window(records, now, window_days):
    start = now - timedelta(days=window_days)
    dated = [(stamp, record) for record in records or []
             if isinstance(record, dict) and (stamp := _time(record)) is not None
             and start <= stamp <= now]
    dated.sort(key=lambda item: item[0])
    return dated


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _issue_names(value):
    return {part.strip() for part in str(value or "").split(",") if part.strip()}


def _cpu_verification_status(repair, record):
    """The measured CPU result for a priority change, from the entry or its agent details."""
    candidates = [repair]
    details = record.get("agent_details") if isinstance(record.get("agent_details"), dict) else {}
    for item in details.get("repairs") or []:
        if isinstance(item, dict):
            candidates.append(item.get("repair_result"))
    candidates.append(details.get("repair_result"))
    # Only CPU process repairs (priority / Efficiency Mode, one per record) carry
    # cpu_verification; older records did not store an "action" next to it, so
    # the first one found is the match.
    for item in candidates:
        if isinstance(item, dict) and isinstance(item.get("cpu_verification"), dict):
            return str(item["cpu_verification"].get("status") or "").lower()
    return None


def _outcome(repair, record):
    status = str(repair.get("status") or "").lower()
    if repair.get("action") in MEASURED_CPU_ACTIONS and status in WORKED:
        # The setting changed; only a measured CPU improvement counts as "worked".
        cpu = _cpu_verification_status(repair, record)
        if cpu in CPU_IMPROVED:
            return "worked"
        if cpu in CPU_NOT_IMPROVED:
            return "did_not_work"
        return "unverified"
    if status in WORKED:
        return "worked"
    if status in DID_NOT_WORK:
        return "did_not_work"
    return "not_run"


def _action_stats(dated, issue, action):
    # "unverified": the repair ran but no improvement was measured; not counted as worked.
    stats = {"worked": 0, "did_not_work": 0, "unverified": 0, "not_run": 0,
             "last_status": None, "last_time": None}
    for stamp, record in dated:
        for repair in record.get("repair_results") or []:
            if not isinstance(repair, dict) or repair.get("action") != action:
                continue
            names = _issue_names(repair.get("issue"))
            if issue and names and issue not in names:
                continue
            stats[_outcome(repair, record)] += 1
            stats["last_status"] = repair.get("status")
            stats["last_time"] = stamp.strftime(_TIME_FORMAT)
    runs = stats["worked"] + stats["did_not_work"]
    stats["runs"] = runs
    stats["success_rate"] = round(stats["worked"] / runs, 2) if runs else None
    stats["repeatedly_ineffective"] = bool(
        runs >= INEFFECTIVE_REPAIR_MIN_RUNS
        and stats["worked"] / runs < INEFFECTIVE_REPAIR_MAX_SUCCESS_RATE)
    return stats


def _baseline(dated, history_field, current):
    values = [record[history_field] for _stamp, record in dated
              if _is_number(record.get(history_field))]
    if len(values) < 3:
        return {"samples": len(values), "assessment": "not_enough_history"}
    ordered = sorted(values)
    p90 = ordered[min(len(ordered) - 1, int(round(0.9 * (len(ordered) - 1))))]
    result = {"samples": len(values), "median": round(statistics.median(values), 1),
              "p90": round(p90, 1), "current": current if _is_number(current) else None}
    if not _is_number(current):
        result["assessment"] = "current_value_unavailable"
    elif current <= p90:
        result["assessment"] = "within_this_pc_usual_range"
    else:
        result["assessment"] = "above_this_pc_usual_range"
    return result


def build_history_context(records, system_data, *, now=None, window_days=None):
    """Compact, factual history summary for the detected issues (no AI)."""
    now = now or datetime.now()
    window_days = window_days or HISTORY_CONTEXT_WINDOW_DAYS
    system_data = system_data if isinstance(system_data, dict) else {}
    dated = _in_window(records, now, window_days)
    recent = dated[-RECENT_CHECKS:]
    context = {
        "source": "Python summary of saved AutoHeal history (not AI)",
        "window_days": window_days, "records_in_window": len(dated), "issues": {},
    }
    for issue in system_data.get("issues") or []:
        if not isinstance(issue, str):
            continue
        flagged = [stamp for stamp, record in dated
                   if issue in (record.get("detected_issues") or [])]
        entry = {
            "persistence": {
                "flagged_in_recent_checks": sum(
                    1 for _stamp, record in recent if issue in (record.get("detected_issues") or [])),
                "recent_checks": len(recent),
                "first_seen_in_window": flagged[0].strftime(_TIME_FORMAT) if flagged else None,
                "last_seen_before_now": flagged[-1].strftime(_TIME_FORMAT) if flagged else None,
            },
            "past_repairs": {},
        }
        if issue in METRICS:
            history_field, current_field = METRICS[issue]
            entry["baseline"] = _baseline(dated, history_field, system_data.get(current_field))
        actions = sorted({repair.get("action") for _stamp, record in dated
                          for repair in record.get("repair_results") or []
                          if isinstance(repair, dict) and repair.get("action") in RESOURCE_ACTIONS
                          and (not _issue_names(repair.get("issue"))
                               or issue in _issue_names(repair.get("issue")))})
        for action in actions:
            entry["past_repairs"][action] = _action_stats(dated, issue, action)
        context["issues"][issue] = entry
    return context


def apply_ineffective_rule(decision, records, *, now=None, window_days=None):
    """Turn a repeatedly ineffective resource repair into manual_review. Only blocks."""
    if not isinstance(decision, dict):
        return decision
    action = decision.get("selected_action")
    if action not in RESOURCE_ACTIONS:
        return decision
    issue = decision.get("issue")
    issue = issue if isinstance(issue, str) and issue not in {"", "Unknown"} else None
    dated = _in_window(records, now or datetime.now(), window_days or HISTORY_CONTEXT_WINDOW_DAYS)
    stats = _action_stats(dated, issue, action)
    if not stats["repeatedly_ineffective"]:
        return decision
    return {
        **decision,
        "selected_action": "manual_review",
        "blocked_action": action,
        "reason": (f"History check: {action} worked in only {stats['worked']} of "
                   f"{stats['runs']} recorded runs for this issue in the last "
                   f"{window_days or HISTORY_CONTEXT_WINDOW_DAYS} days, so it is not offered "
                   "again automatically. Review the cause manually."),
        "history_block": {"action": action, **{key: stats[key] for key in
                                                ("worked", "did_not_work", "runs", "success_rate")}},
    }
