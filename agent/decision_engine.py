"""Unified AI Repair Decision Engine (Phase 5).

One front door for repair decisions in every domain. The AI is the primary
decision-maker; Python stays the safety and approval authority:

    AI proposal (or deterministic fallback when AI is unavailable)
      -> domain Python validator (existing, unchanged)
      -> safety gate (healing.safety_gate: can only block)
      -> unapproved, exact-target approval request (only if the gate passed)

Nothing here executes a repair or marks anything approved. Execution still
happens only through ``execute_auto_repair`` / the dashboard dispatcher with an
explicit user approval for the exact action and target.

Domains: ``console`` (CPU, RAM, disk and network issues together, the same
scope as ``decide_healing_actions``) and ``os`` (Windows OS findings).
"""

from agent import agent_controller, ai_engine, history_context, repair_discovery
from healing import safety_gate
from healing.repair_approval import build_approval_request
from healing.repair_registry import describe_for_ai, get_capability


DOMAINS = ("console", "os")
NO_REPAIR = safety_gate.NO_REPAIR_ACTIONS


def _source(raw, fallback_source):
    raw = raw if isinstance(raw, dict) else {}
    # "ai_rejected": the AI replied but Python validation rejected it (never "ai").
    if raw.get("decision_source") in {"ai", "ai_rejected", "deterministic_rule", "manual"}:
        return raw["decision_source"]
    if raw.get("ai_unavailable") or raw.get("ai_reply_unusable"):
        return "manual"
    return fallback_source


def _capability_view(action):
    capability = get_capability(action)
    if capability is None:
        return None
    return next(item for item in describe_for_ai({capability.domain})
                if item["action"] == action)


def _entry(raw, validated, *, domain, source, admin, remote_session):
    raw = raw if isinstance(raw, dict) else {}
    validated = validated if isinstance(validated, dict) else {}
    action = validated.get("selected_action")
    gate = safety_gate.evaluate(validated, domain=domain, validated=True,
                                admin=admin, remote_session=remote_session)
    request = None
    if gate["passed"]:
        request = build_approval_request(action, target_pid=validated.get("target_pid"),
                                         target_process=validated.get("target_process"),
                                         target_device=validated.get("target_device"))
    return {
        "proposal": raw,                       # what the AI (or fallback) proposed
        "decision": validated,                 # what Python validation allowed
        "decision_source": source,
        "validation": {"original_action": raw.get("selected_action"),
                       "final_action": action,
                       "changed": raw.get("selected_action") != action},
        "capability": _capability_view(action),
        "safety_gate": gate,
        # Unapproved request for the user to confirm; never approved here.
        "approval_request": request,
        "status": ("awaiting_approval" if request else
                   "no_repair" if action in NO_REPAIR else "blocked"),
        "executed": False,
    }


def _event_entry(raw, source):
    """Event-log groups: the classifier fixed the action and the event dispatcher
    builds its own exact approval; the gate runs inside execute_auto_repair."""
    action = raw.get("selected_action")
    return {
        "proposal": raw, "decision": dict(raw), "decision_source": source,
        "validation": {"original_action": action, "final_action": action, "changed": False},
        "capability": _capability_view(action),
        "safety_gate": {"passed": None, "repair": True, "action": action, "checks": [],
                        "blocked_reasons": [], "deferred_to": "execution"},
        "approval_request": None, "status": "event_dispatch", "executed": False,
    }


def _rule_os_candidate(raw, source):
    """Console OS candidates built by Python eligibility rules (not by the AI)."""
    capability = get_capability(raw.get("selected_action"))
    return source == "deterministic_rule" and capability is not None and capability.domain == "os"


def review(domain, proposals, system_data, investigations, *, default_source="ai",
           attempted_actions=(), admin=None, remote_session=None, history_records=None):
    """Python validation + safety gate for proposals (no AI call). Never executes.

    Console repairs that saved history shows to be repeatedly ineffective become
    manual_review (history_context.apply_ineffective_rule; it can only block).
    """
    if domain not in DOMAINS:
        raise ValueError(f"Unknown decision domain: {domain!r}")
    system_data = system_data if isinstance(system_data, dict) else {}
    investigations = list(investigations or [])
    if domain == "os":
        validate = lambda item: agent_controller.validate_os_decision(item, system_data, investigations)
    else:
        validate = lambda item: agent_controller.validate_decision(
            item, system_data, investigations, attempted_actions)

    entries = []
    for raw in proposals or []:
        if not isinstance(raw, dict):
            continue
        source = _source(raw, default_source)
        if domain == "console" and raw.get("event_log_group"):
            entries.append(_event_entry(raw, source))
            continue
        gate_domain = domain
        if domain == "console" and _rule_os_candidate(raw, source):
            # Already justified by service_start_is_justified / classify_device;
            # validate_decision does not handle OS actions, so gate as OS.
            validated, gate_domain = dict(raw), "os"
        else:
            try:
                validated = validate(dict(raw))
            except Exception as error:
                validated = {**raw, "selected_action": "manual_review",
                             "reason": f"Validation failed safely ({type(error).__name__})."}
            if not isinstance(validated, dict):
                validated = {**raw, "selected_action": "manual_review",
                             "reason": "Validator returned no decision."}
        if gate_domain == "console":
            if history_records is None:
                history_records = history_context.load_records()
            validated = history_context.apply_ineffective_rule(validated, history_records)
        validated.setdefault("decision_source", source)
        entries.append(_entry(raw, validated, domain=gate_domain, source=source,
                              admin=admin, remote_session=remote_session))
    return entries


def _console_fallback(system_data):
    """Deterministic, no-AI proposals used when the cloud AI cannot decide."""
    decisions = []
    issues = list(system_data.get("issues") or [])
    network = system_data.get("network")
    if "Network Issue" in issues and isinstance(network, dict):
        action = agent_controller.select_local_network_action(network)
        decisions.append({"issue": "Network Issue", "selected_action": action,
                          "reason": "Deterministic offline network policy (no AI).",
                          "decision_source": "deterministic_rule",
                          "source": "offline_policy", "ai_unavailable": True})
    for issue in issues:
        if issue != "Network Issue":
            decisions.append({"issue": issue, "selected_action": "manual_review",
                              "reason": "Cloud AI unavailable; review manually.",
                              "decision_source": "manual", "ai_unavailable": True})
    return decisions


def _record_decisions(domain, entries):
    """Telemetry: what was proposed vs what Python allowed. Metadata only, never raises."""
    for entry in entries:
        try:
            ai_engine.record_telemetry({
                "event": "repair_decision", "domain": domain,
                "decision_source": entry.get("decision_source"),
                "proposed_action": entry["validation"]["original_action"],
                "final_action": entry["validation"]["final_action"],
                "changed_by_validation": entry["validation"]["changed"],
                "status": entry.get("status"),
                "safety_gate_passed": (entry.get("safety_gate") or {}).get("passed"),
            })
        except Exception:
            pass


def decide(domain, system_data, investigations, *, attempted_actions=(),
           admin=None, remote_session=None, discover=False, discovery_path=None,
           on_ai_failure="fallback"):
    """Return validated, gated decisions for ``domain``. Never executes or approves.

    ``on_ai_failure="raise"`` re-raises a failed AI decision request so callers
    keep their existing offline fallback (e.g. run_offline_agent_fallback).
    With ``discover=True`` and no repair able to proceed, the AI is asked once
    for ideas for new repairs; they are stored as non-executable text only.
    """
    if domain not in DOMAINS:
        raise ValueError(f"Unknown decision domain: {domain!r}")
    system_data = system_data if isinstance(system_data, dict) else {}
    investigations = list(investigations or [])

    history_records = None
    if domain == "os":
        try:
            proposals = agent_controller.decide_os_healing_actions(system_data, investigations)
        except Exception as error:
            if on_ai_failure == "raise":
                raise
            proposals = [{**agent_controller._os_manual_decision(
                finding, agent_controller._os_finding_id(finding),
                f"OS AI decision failed safely ({type(error).__name__}); review manually."),
                "ai_unavailable": True, "decision_source": "manual"}
                for finding in system_data.get("os_findings") or [] if isinstance(finding, dict)]
        default_source = "ai"
    else:
        # Python history summary (baseline, persistence, past repair outcomes) so the
        # AI does not decide from one snapshot. Read-only; never blocks a decision.
        history_records = history_context.load_records()
        try:
            system_data = {**system_data, "history_context":
                           history_context.build_history_context(history_records, system_data)}
        except Exception:
            pass
        try:
            proposals = agent_controller.decide_healing_actions(system_data, investigations)
            default_source = "ai"
        except Exception:
            if on_ai_failure == "raise":
                raise
            proposals = _console_fallback(system_data)
            default_source = "deterministic_rule"

    entries = review(domain, proposals, system_data, investigations,
                     default_source=default_source, attempted_actions=attempted_actions,
                     admin=admin, remote_session=remote_session,
                     history_records=history_records if domain == "console" else None)
    _record_decisions(domain, entries)
    ai_unavailable = any(bool((entry["proposal"] or {}).get("ai_unavailable")) for entry in entries)

    result = {"domain": domain, "decisions": entries, "ai_unavailable": ai_unavailable,
              "executed": False, "repair_discoveries": None}
    if discover and entries and agent_controller.client is not None and not any(
            entry["status"] == "awaiting_approval" for entry in entries):
        context = {
            "issues": system_data.get("issues"),
            "findings": [{key: item.get(key) for key in ("category", "issue", "target")}
                         for item in system_data.get("os_findings") or [] if isinstance(item, dict)],
            "blocked": [entry["safety_gate"]["blocked_reasons"] or
                        [entry["decision"].get("reason")] for entry in entries],
        }
        try:
            ideas = repair_discovery.request_discoveries(agent_controller.client, domain, context)
            result["repair_discoveries"] = repair_discovery.record_discoveries(
                ideas, "os" if domain == "os" else None, discovery_path)
        except Exception as error:
            result["repair_discoveries"] = {"recorded": [], "rejected": [],
                                            "error": type(error).__name__}
    return result
