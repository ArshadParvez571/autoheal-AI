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
# Extra read-only evidence some subsystems need for their AI-proposable repairs.
EXTRA_TOOLS_FOR_SUBSYSTEM = {"RAM": ("analyze_ram_workload",)}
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
            tool
            for name, issue in ISSUE_FOR_SUBSYSTEM.items()
            if issue in (snapshot.get("issues") or [])
            for tool in (TOOL_FOR_SUBSYSTEM[name], *EXTRA_TOOLS_FOR_SUBSYSTEM.get(name, ()))
        ]
    else:
        tool = TOOL_FOR_SUBSYSTEM.get(subsystem)
        requested = [tool, *EXTRA_TOOLS_FOR_SUBSYSTEM.get(subsystem, ())] if tool else []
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


def _engine_decision(entry):
    """Dashboard view of one decision-engine entry; a gate block becomes manual review."""
    decision = dict(entry["decision"])
    decision.setdefault("decision_source", entry["decision_source"])
    decision["safety_gate"] = entry["safety_gate"]
    decision["engine_status"] = entry["status"]
    if entry["status"] == "blocked":
        action = decision.get("selected_action")
        reasons = "; ".join(entry["safety_gate"]["blocked_reasons"]) or "safety check failed"
        # No approval request can be staged for a blocked repair.
        decision.update(blocked_action=action, selected_action="manual_review",
                        reason=f"Safety gate blocked {action}: {reasons}")
    return decision


SUBSYSTEM_MISMATCH_REASON = (
    "Fresh safety validation returned a decision for a different subsystem."
)


def fresh_decision_for_subsystem(decision, issue):
    """Keep a fresh validation result only if it belongs to the confirmed subsystem.

    Python validation refuses with build_manual_review_fallback(), whose issue
    is the generic "Unknown". That refusal still concerns this subsystem, so it
    keeps its real reason (e.g. "the network investigation found no problem").
    "Unknown" is accepted only for non-executing results; any other issue name
    is a real mismatch and becomes manual_review.
    """
    if not issue:
        return decision
    found = decision.get("issue")
    if found in (None, issue):
        return decision
    if found == "Unknown" and decision.get("selected_action") in {"manual_review", "no_action"}:
        return {**decision, "issue": issue}
    return {"issue": issue, "selected_action": "manual_review",
            "reason": SUBSYSTEM_MISMATCH_REASON}


RAM_OPTION_DIAGNOSIS = "User-selected Python-eligible RAM repair (not an AI decision)"


def ram_repair_options(investigations, scoped_system, *, attempted_actions=()):
    """Python-built RAM repair options, independent of the AI recommendation.

    Every allowlisted app in the fresh analyze_high_ram evidence becomes a
    candidate (close, plus restart when RESTART_APPS allows it). Each candidate
    goes through the same decision_engine.review() as an AI proposal: Python
    validation (PID ownership, allowlists, protected processes, RAM threshold),
    the history rule for repeatedly ineffective repairs and the safety gate.
    Nothing is approved or executed here.
    """
    from datetime import datetime
    from config import APPROVED_CLOSE_APPS, RESTART_APPS
    from agent import decision_engine

    applications = _evidence_value(investigations, "analyze_high_ram") or []
    close_allowlist = {name.lower() for name in APPROVED_CLOSE_APPS}
    restart_allowlist = {name.lower() for name in RESTART_APPS}
    proposals, sizes = [], []
    for app in applications:
        name = (app.get("name") or "") if isinstance(app, dict) else ""
        if name.lower() not in close_allowlist:
            continue
        actions = ["close_approved_app"]
        if name.lower() in restart_allowlist:
            actions.append("restart_approved_app")
        for action in actions:
            proposals.append({
                "issue": "High RAM Usage", "selected_action": action,
                "target_process": name,
                "reason": "Allowlisted app among the top memory users (Python eligibility rule).",
                "decision_source": "deterministic_rule",
            })
            sizes.append(app.get("total_ram"))

    entries = decision_engine.review(
        "console", proposals, scoped_system, agent_investigation_envelope(investigations),
        default_source="deterministic_rule", attempted_actions=attempted_actions,
    ) if proposals else []

    eligible, blocked = [], []
    for raw, size, entry in zip(proposals, sizes, entries):
        decision = entry.get("decision") or {}
        option = {
            "action": raw["selected_action"],
            "target_process": decision.get("target_process") or raw["target_process"],
            "target_pid": decision.get("target_pid"),
            "memory_percent": size,
            "decision_source": "deterministic_rule",
        }
        if entry.get("status") == "awaiting_approval":
            eligible.append(option)
            continue
        gate_reasons = (entry.get("safety_gate") or {}).get("blocked_reasons") or []
        option["reason"] = (decision.get("reason") if decision.get("selected_action") != raw["selected_action"]
                            else "; ".join(gate_reasons)) or "Blocked by a Python safety rule."
        blocked.append(option)
    return {"eligible": eligible, "blocked": blocked,
            "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")}


# analyze_ram_workload list -> (id field, action). These options are only shown to
# the AI; the dashboard keeps offering them in their own sections.
WORKLOAD_OPTION_FIELDS = (
    ("startup_apps", "entry_id", "disable_startup_app"),
    ("background_apps", "family", "disable_background_app"),
    ("browsers", "key", "apply_browser_memory_settings"),
)
AI_MAX_APP_OPTIONS = 8
AI_MAX_WORKLOAD_OPTIONS = 6


def ram_workload_options(investigations, scoped_system):
    """Startup / background / browser candidates that pass the same Python review."""
    from agent import decision_engine

    evidence = _evidence_value(investigations, "analyze_ram_workload") or {}
    evidence = evidence if isinstance(evidence, dict) else {}
    proposals = []
    for list_name, field, action in WORKLOAD_OPTION_FIELDS:
        for item in evidence.get(list_name) or []:
            if isinstance(item, dict) and isinstance(item.get(field), str) and item[field]:
                proposals.append({
                    "issue": "High RAM Usage", "selected_action": action,
                    "target_device": item[field], "name": item.get("name") or item.get("label"),
                    "ram_mb": item.get("ram_mb"), "decision_source": "deterministic_rule",
                })
    entries = decision_engine.review(
        "console", proposals, scoped_system, agent_investigation_envelope(investigations),
        default_source="deterministic_rule",
    ) if proposals else []
    return [{"action": raw["selected_action"], "target_device": raw["target_device"],
             "name": raw["name"], "ram_mb": raw["ram_mb"]}
            for raw, entry in zip(proposals, entries) if entry.get("status") == "awaiting_approval"]


def ai_ram_options(app_options, workload_options):
    """The Python-eligible RAM repairs the AI must choose from (no exe paths, no titles)."""
    options = [{"action": item["action"], "target_process": item["target_process"],
                "target_pid": item["target_pid"], "memory_percent": item.get("memory_percent")}
               for item in (app_options or [])[:AI_MAX_APP_OPTIONS]]
    options += [dict(item) for item in (workload_options or [])[:AI_MAX_WORKLOAD_OPTIONS]]
    return options


def flag_ignored_ram_options(engine_entries, decisions, option_count):
    """Mark an AI manual_review for RAM that ignored eligible options. Never changes the decision."""
    if not option_count:
        return
    ignored = any(
        entry.get("decision_source") == "ai"
        and (entry.get("proposal") or {}).get("selected_action") in {"manual_review", "no_action"}
        and (entry.get("proposal") or {}).get("issue") in ("High RAM Usage", None, "Unknown")
        for entry in engine_entries or [])
    if not ignored:
        return
    for decision in decisions:
        if decision.get("selected_action") in {"manual_review", "no_action"}:
            decision["ai_ignored_eligible_options"] = option_count
    try:
        from agent import ai_engine
        ai_engine.record_telemetry({"event": "ram_rule_not_followed", "domain": "console",
                                    "eligible_options": option_count})
    except Exception:
        pass


def reusable_analysis(state, subsystem, now, max_age_seconds):
    """Return ``state`` when "Propose repair" may reuse it instead of a new AI call.

    Reuse only a recent, error-free analysis of the same subsystem that had an
    active issue (so it really holds a decision). Staging never executes: the
    approval step still re-measures and re-validates the decision in Python.
    """
    if not isinstance(state, dict) or state.get("subsystem") != subsystem:
        return None
    if state.get("analysis_error_traceback") or not state.get("issues") or not state.get("decisions"):
        return None
    analyzed_at = state.get("analyzed_at")
    if not isinstance(analyzed_at, (int, float)) or isinstance(analyzed_at, bool):
        return None
    age = now - analyzed_at
    if age < 0 or age > max_age_seconds:
        return None
    return state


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

    # RAM: Python works out the eligible repairs BEFORE the AI call, so the AI
    # chooses from what is actually allowed. The same result feeds the table.
    ram_options = None
    ai_option_count = 0
    if subsystem == "RAM":
        try:
            ram_options = ram_repair_options(investigations, scoped_system)
        except Exception as error:
            logger.exception("Dashboard RAM repair options failed")
            ram_options = {"eligible": [], "blocked": [],
                           "error": f"Eligible repairs could not be checked ({type(error).__name__})."}
        if active_issues:
            try:
                workload_options = ram_workload_options(investigations, scoped_system)
            except Exception:
                logger.exception("Dashboard RAM workload options failed")
                workload_options = []
            options_for_ai = ai_ram_options(ram_options.get("eligible"), workload_options)
            if options_for_ai:
                scoped_system["eligible_repair_options"] = options_for_ai
                ai_option_count = len(options_for_ai)

    # The existing Python decision pipeline validates CPU PIDs/protected targets,
    # RAM application allowlists, disk support and network action evidence. It
    # only returns decisions here; this function never dispatches a repair.
    if active_issues:
        try:
            # Unified decision engine: AI proposal -> Python validation -> safety
            # gate. AI failures are re-raised to keep the local fallback below.
            from agent import decision_engine
            engine_result = decision_engine.decide(
                "console", scoped_system, agent_investigation_envelope(investigations),
                on_ai_failure="raise",
            )
            decisions = [_engine_decision(entry) for entry in engine_result["decisions"]]
            decisions = [
                item for item in decisions
                if item.get("issue") == issue
                or (item.get("selected_action") == "manual_review"
                    and item.get("issue") in (None, "Unknown"))
            ]
            for item in decisions:
                item.setdefault("issue", issue)
            flag_ignored_ram_options(engine_result["decisions"], decisions, ai_option_count)
        except Exception as error:
            error_traceback = traceback.format_exc()
            logger.exception("Dashboard %s analysis decision failed", subsystem)
            fallback_action = None
            blocked_reason = None
            if subsystem == "Network":
                # A model outage must not discard a clear, locally verifiable
                # network case. This only stages a recommendation; dashboard
                # confirmation and fresh execution-time validation still apply.
                from agent.agent_controller import (
                    explain_local_network_manual_review,
                    select_local_network_action,
                )
                network = scoped_system.get("network") or {}
                fallback_action = select_local_network_action(network)
                if not fallback_action or fallback_action == "manual_review":
                    # Say why a safety gate blocked the case (e.g. admin rights).
                    blocked_reason = explain_local_network_manual_review(network)
            decisions = [{
                "issue": issue,
                "selected_action": fallback_action or "manual_review",
                "root_cause": (
                    "Clear network condition matched the deterministic local policy."
                    if fallback_action and fallback_action != "manual_review"
                    else blocked_reason or "Subsystem analysis decision is unavailable."
                ),
                "reason": (
                    f"AI decision unavailable ({type(error).__name__}); "
                    "local policy selected a supported action that requires confirmation and fresh validation."
                    if fallback_action and fallback_action != "manual_review"
                    else f"Decision failed ({type(error).__name__}); no safe local fallback was available."
                    + (f" {blocked_reason}" if blocked_reason else "")
                ),
                "fallback_source": "offline_policy" if fallback_action and fallback_action != "manual_review" else None,
            }]
            if fallback_action == "reconnect_wifi":
                # Show and bind the exact Wi-Fi network in the approval.
                from healing.network_repair import resolve_reconnect_profile
                decisions[0]["target_device"] = resolve_reconnect_profile(
                    scoped_system.get("network") or {}
                )[0]
            # The deterministic fallback passes the same Python validation and
            # safety gate as an AI decision before anything can be staged.
            decisions[0]["decision_source"] = (
                "deterministic_rule" if decisions[0]["selected_action"] != "manual_review" else "manual")
            decisions[0]["ai_unavailable"] = True
            from agent import decision_engine
            decisions = [_engine_decision(entry) for entry in decision_engine.review(
                "console", decisions, scoped_system,
                agent_investigation_envelope(investigations),
                default_source="deterministic_rule",
            )]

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
        # Shown even when the AI recommends manual review (built before the AI call).
        evidence["ram_repair_options"] = ram_options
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
