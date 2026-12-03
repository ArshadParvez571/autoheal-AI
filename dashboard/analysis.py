"""Read-only dashboard analysis flows, separated by subsystem."""
from __future__ import annotations

import logging
import traceback

logger = logging.getLogger(__name__)

ISSUE_FOR_SUBSYSTEM = {
    "CPU": "High CPU Usage",
    "RAM": "High RAM Usage",
    "Disk": "Low Disk Space",
    "Network": "Network Issue",
}
TOOL_FOR_SUBSYSTEM = {
    "CPU": "analyze_high_cpu",
    "RAM": "analyze_high_ram",
    "Disk": "preview_temp_cleanup",
    "Network": "analyze_network",
}


def investigate(snapshot, subsystem):
    """Run only read-only whitelisted investigations for this subsystem."""
    from agent.agent_controller import execute_investigation

    if subsystem == "Overview":
        requested = [
            TOOL_FOR_SUBSYSTEM[name]
            for name, issue in ISSUE_FOR_SUBSYSTEM.items()
            if issue in (snapshot.get("issues") or [])
        ]
    else:
        tool = TOOL_FOR_SUBSYSTEM.get(subsystem)
        requested = [tool] if tool else []
    return [execute_investigation(tool) for tool in requested]


def agent_investigation_envelope(results):
    """Use the same nested evidence shape that agent_controller.run_agent creates."""
    return [
        {"tool": item.get("tool"), "result": item}
        for item in results
        if isinstance(item, dict) and item.get("tool")
    ]


def _evidence_value(investigations, tool):
    for item in investigations:
        if item.get("tool") == tool and item.get("status") == "completed":
            return item.get("result")
    return None


def analyze_subsystem(snapshot, subsystem):
    """Collect focused evidence and a validated, read-only AI assessment."""
    if subsystem not in TOOL_FOR_SUBSYSTEM:
        raise ValueError(f"Unsupported subsystem analysis: {subsystem}")

    issue = ISSUE_FOR_SUBSYSTEM[subsystem]
    investigations = investigate(snapshot, subsystem)
    active_issues = [issue] if issue in (snapshot.get("issues") or []) else []
    scoped_system = {"issues": active_issues}
    metric_key = {"CPU": "cpu", "RAM": "ram", "Disk": "disk"}.get(subsystem)
    if metric_key:
        scoped_system[metric_key] = snapshot.get(metric_key)
    if subsystem == "Network":
        scoped_system["network"] = snapshot.get("network") or {}
    decisions = []
    error_traceback = None

    # The existing Python decision pipeline validates CPU PIDs/protected targets,
    # RAM application allowlists, disk support and network action evidence. It
    # only returns decisions here; this function never dispatches a repair.
    if active_issues:
        try:
            from agent.agent_controller import decide_healing_actions
            decisions = decide_healing_actions(
                scoped_system,
                agent_investigation_envelope(investigations),
            )
            if isinstance(decisions, dict):
                decisions = [decisions]
            decisions = [
                item for item in decisions
                if item.get("issue") == issue
                or (item.get("selected_action") == "manual_review"
                    and item.get("issue") in (None, "Unknown"))
            ]
            for item in decisions:
                item.setdefault("issue", issue)
        except Exception as error:
            error_traceback = traceback.format_exc()
            logger.exception("Dashboard %s analysis decision failed", subsystem)
            fallback_action = None
            if subsystem == "Network":
                # A model outage must not discard a clear, locally verifiable
                # network case. This only stages a recommendation; dashboard
                # confirmation and fresh execution-time validation still apply.
                from agent.agent_controller import select_local_network_action
                network = scoped_system.get("network") or {}
                fallback_action = select_local_network_action(network)
            decisions = [{
                "issue": issue,
                "selected_action": fallback_action or "manual_review",
                "root_cause": (
                    "Clear network condition matched the deterministic local policy."
                    if fallback_action and fallback_action != "manual_review"
                    else "Subsystem analysis decision is unavailable."
                ),
                "reason": (
                    f"AI decision unavailable ({type(error).__name__}); "
                    "local policy selected a supported action that requires confirmation and fresh validation."
                    if fallback_action and fallback_action != "manual_review"
                    else f"Decision failed ({type(error).__name__}); no safe local fallback was available."
                ),
                "fallback_source": "offline_policy" if fallback_action and fallback_action != "manual_review" else None,
            }]

    evidence = {"metrics": {}, "investigation": _evidence_value(
        investigations, TOOL_FOR_SUBSYSTEM[subsystem]
    )}
    if subsystem == "CPU":
        evidence["metrics"] = {"cpu_usage_percent": snapshot.get("cpu")}
        evidence["top_cpu_processes"] = evidence["investigation"] or []
        evidence["eligible_priority_target"] = next((
            {"pid": item.get("target_pid"), "process": item.get("target_process"),
             "root_cause": item.get("root_cause"), "action": item.get("selected_action")}
            for item in decisions if item.get("selected_action") == "reduce_process_priority"
        ), None)
    elif subsystem == "RAM":
        from config import APPROVED_CLOSE_APPS, RESTART_APPS
        applications = evidence["investigation"] or []
        close_allowlist = {name.lower() for name in APPROVED_CLOSE_APPS}
        restart_allowlist = {name.lower() for name in RESTART_APPS}
        evidence["metrics"] = {
            "ram_usage_percent": snapshot.get("ram"),
            "available_ram_gb": snapshot.get("ram_available_gb"),
        }
        evidence["top_memory_applications"] = applications
        evidence["approved_app_candidates"] = [
            {**app,
             "can_close": (app.get("name") or "").lower() in close_allowlist,
             "can_restart": (app.get("name") or "").lower() in restart_allowlist}
            for app in applications
            if (app.get("name") or "").lower() in close_allowlist
        ]
    elif subsystem == "Disk":
        evidence["metrics"] = {
            "volume": snapshot.get("disk_path"),
            "usage_percent": snapshot.get("disk"),
            "total_gb": snapshot.get("disk_total_gb"),
            "used_gb": snapshot.get("disk_used_gb"),
            "free_gb": snapshot.get("disk_free_gb"),
        }
        evidence["cleanup_mode"] = "approval_required"
    else:
        network = evidence["investigation"] or snapshot.get("network") or {}
        evidence["network"] = network

    if decisions:
        decision = decisions[0]
        diagnosis = (
            f"{decision.get('root_cause') or 'Cause not established from available evidence.'} "
            f"Recommendation: {decision.get('selected_action', 'manual_review')}. "
            f"{decision.get('reason', '')}"
        ).strip()
    elif error_traceback:
        diagnosis = f"{subsystem} analysis could not produce a validated decision. Review the diagnostic details."
    elif not active_issues:
        diagnosis = f"No {subsystem.lower()} issue crossed the configured detection threshold."
    else:
        diagnosis = f"{subsystem} evidence was collected; no automatic recommendation was returned."

    return {
        "subsystem": subsystem,
        "snapshot": snapshot,
        "issues": active_issues,
        "investigations": investigations,
        "decisions": decisions,
        "diagnosis": diagnosis,
        "evidence": evidence,
        "analysis_error_traceback": error_traceback,
    }


def analyze_general(snapshot):
    """Read-only general AI Agent diagnosis across the active system issues."""
    from diagnosis.ai_diagnosis import diagnose_system

    investigations = investigate(snapshot, "Overview")
    cpu_processes = _evidence_value(investigations, "analyze_high_cpu") or []
    ram_apps = _evidence_value(investigations, "analyze_high_ram") or []
    ram_processes = [
        {"pid": proc.get("pid"), "name": app.get("name"), "ram": proc.get("ram")}
        for app in ram_apps for proc in app.get("processes", [])
    ]
    processes = (cpu_processes[:5] or ram_processes[:5])
    error_traceback = None
    try:
        diagnosis = diagnose_system(
            snapshot.get("cpu"), snapshot.get("ram"), snapshot.get("disk"),
            snapshot.get("issues", []), processes, snapshot.get("network"),
        )
    except Exception as error:
        error_traceback = traceback.format_exc()
        logger.exception("Dashboard general AI diagnosis failed")
        diagnosis = f"Overall AI diagnosis is unavailable ({type(error).__name__}); measurements and evidence are still shown."
    return {
        "subsystem": "General",
        "snapshot": snapshot,
        "issues": snapshot.get("issues", []),
        "investigations": investigations,
        "decisions": [],
        "diagnosis": diagnosis,
        "evidence": {"metrics": snapshot, "investigations": investigations},
        "analysis_error_traceback": error_traceback,
    }
