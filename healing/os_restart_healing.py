"""Restart/crash diagnosis that reuses Event Log Healing proposals.

The existing restart monitor reports pending-reboot registry indicators only.
This module uses the read-only event snapshot for restart history and attaches
correlated, already-classified event groups to the normal approval workflow.
It never restarts or shuts down Windows.
"""

from datetime import datetime, timezone
import logging

from healing import event_log_healing


CORRELATION_WINDOW_SECONDS = 10 * 60
_LOGGER = logging.getLogger(__name__)


def _event_id(event):
    try:
        return int(event.get("event_id"))
    except (TypeError, ValueError, AttributeError):
        return None


def _timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _event_kind(event):
    source = str(event.get("source") or "").casefold()
    event_id = _event_id(event)
    message = str(event.get("message") or "").casefold()
    if event_id == 41 and "kernel-power" in source:
        return "unexpected_shutdown"
    if event_id == 6008 and "eventlog" in source:
        return "unexpected_shutdown"
    if event_id == 1001 and (
        "bugcheck" in source or "systemerrorreporting" in source
    ):
        return "system_crash"
    if event_id == 1074 and ("user32" in source or "user32" in message):
        return "planned_restart"
    if event_id == 6006 and "eventlog" in source:
        return "clean_shutdown"
    if event_id == 12 and "kernel-general" in source:
        return "boot_observed"
    if event_id == 13 and "kernel-general" in source:
        return "shutdown_observed"
    return None


def _incident_count(unexpected):
    """Count shutdown/crash incidents, coalescing different IDs from one boot."""
    stamps = sorted(
        stamp for stamp in (_timestamp(event.get("timestamp")) for event, _ in unexpected)
        if stamp is not None
    )
    if not stamps:
        return 1 if unexpected else 0
    incidents = 0
    previous = None
    for stamp in stamps:
        if previous is None or (stamp - previous).total_seconds() > CORRELATION_WINDOW_SECONDS:
            incidents += 1
        previous = stamp
    return incidents


def _build_incidents(classified):
    """Build one incident per shutdown record, pairing a nearby 41/6008 once."""
    primary = [(event, kind) for event, kind in classified
               if kind in {"unexpected_shutdown", "planned_restart"}]
    used = set()
    incidents = []
    shutdown_records = [(event, kind) for event, kind in primary
                        if kind == "unexpected_shutdown"]
    for event, kind in shutdown_records:
        if id(event) in used:
            continue
        stamp = _timestamp(event.get("timestamp"))
        members = [event]
        used.add(id(event))
        if _event_id(event) in {41, 6008} and stamp:
            other_id = 6008 if _event_id(event) == 41 else 41
            candidates = [candidate for candidate, candidate_kind in shutdown_records
                          if id(candidate) not in used and _event_id(candidate) == other_id
                          and _timestamp(candidate.get("timestamp"))
                          and abs((_timestamp(candidate.get("timestamp")) - stamp).total_seconds())
                          <= CORRELATION_WINDOW_SECONDS]
            if candidates:
                match = min(candidates, key=lambda item: abs(
                    (_timestamp(item.get("timestamp")) - stamp).total_seconds()))
                members.append(match)
                used.add(id(match))
        incidents.append({"classification": "unexpected", "events": members})
    for event, kind in primary:
        if id(event) in used:
            continue
        incidents.append({"classification": "planned" if kind == "planned_restart" else "unexpected",
                          "events": [event]})
        used.add(id(event))
    for event, kind in classified:
        if kind != "system_crash":
            continue
        stamp = _timestamp(event.get("timestamp"))
        nearest = None
        if stamp:
            candidates = [(incident, abs((stamp - other_stamp).total_seconds()))
                          for incident in incidents
                          for member in incident["events"]
                          if (other_stamp := _timestamp(member.get("timestamp")))
                          and incident["classification"] == "unexpected"
                          and abs((stamp - other_stamp).total_seconds()) <= CORRELATION_WINDOW_SECONDS]
            if candidates:
                nearest = min(candidates, key=lambda item: item[1])[0]
        if nearest:
            nearest["events"].append(event)
        else:
            incidents.append({"classification": "unexpected", "events": [event]})
    incidents.sort(key=lambda item: min(
        (_timestamp(event.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
        for event in item["events"]))
    return incidents


def _event_evidence(event):
    return {"event_id": _event_id(event), "source": event.get("source"),
            "timestamp": event.get("timestamp"), "level": event.get("severity") or event.get("level"),
            "message": event.get("message")}


def analyze_restart_history(restart_status, events, boot_time=None):
    """Classify restart evidence and correlate nearby actionable event groups.

    A nearby service/network/application event is reported as a possible
    contributing symptom only; event proximity does not prove causation.
    """
    records = [item for item in (events or []) if isinstance(item, dict)]
    unique_records = []
    seen = set()
    for item in records:
        key = (item.get("timestamp"), item.get("source"), _event_id(item),
               item.get("log_name"), item.get("message"))
        if key not in seen:
            seen.add(key)
            unique_records.append(item)
    records = unique_records
    classified = [(event, _event_kind(event)) for event in records]
    unexpected = [(event, kind) for event, kind in classified
                  if kind in {"unexpected_shutdown", "system_crash"}]
    planned = [event for event, kind in classified if kind == "planned_restart"]
    clean = [event for event, kind in classified if kind == "clean_shutdown"]
    boots = [event for event, kind in classified if kind == "boot_observed"]
    shutdowns = [event for event, kind in classified if kind == "shutdown_observed"]
    crash_count = sum(kind == "system_crash" for _, kind in unexpected)
    incidents = _build_incidents(classified)
    unexpected_count = sum(item["classification"] == "unexpected" for item in incidents)
    restart_ids = sorted({
        _event_id(event) for event, kind in classified if kind is not None
    })

    if unexpected_count > 1:
        status = "repeated_unexpected_restart"
        diagnosis = f"{unexpected_count} unexpected shutdown/crash incidents were found in the monitored event window."
    elif unexpected and crash_count:
        status = "system_crash"
        diagnosis = "A Windows bugcheck/crash record was found in the monitored event window."
    elif unexpected:
        status = "unexpected_restart"
        diagnosis = "Windows recorded an unexpected shutdown; the event record does not establish its cause."
    elif planned or clean:
        status = "normal_restart"
        diagnosis = "The monitored event window contains planned restart or clean shutdown evidence."
    elif boots or shutdowns:
        status = "restart_activity_observed"
        diagnosis = "Windows boot/shutdown activity was observed, but the available records do not classify it as unexpected."
    else:
        status = "no_restart_history"
        diagnosis = "No restart or crash history was present in the monitored event records."

    restart_records = [event for event, kind in classified if kind]
    restart_times = [
        (event, _timestamp(event.get("timestamp")))
        for event in restart_records
    ]
    restart_times = [(event, stamp) for event, stamp in restart_times if stamp]
    context_terms = ("tpm", "bitlocker", "windowsupdateclient", "windows update")
    context_records = [event for event in records if any(
        term in str(event.get("source") or "").casefold() for term in context_terms)]
    for incident in incidents:
        incident_stamps = [_timestamp(item.get("timestamp")) for item in incident["events"]]
        incident_stamps = [stamp for stamp in incident_stamps if stamp]
        center = min(incident_stamps) if incident_stamps else None
        nearby = [(item, _timestamp(item.get("timestamp"))) for item in context_records]
        nearby = [(item, stamp) for item, stamp in nearby if center and stamp and
                  abs((stamp - center).total_seconds()) <= CORRELATION_WINDOW_SECONDS]
        timeline = [(item, _timestamp(item.get("timestamp"))) for item in incident["events"]]
        timeline += nearby
        timeline.sort(key=lambda pair: pair[1] or datetime.min.replace(tzinfo=timezone.utc))
        incident["timestamp"] = min(incident_stamps).isoformat() if incident_stamps else None
        incident["supporting_events"] = [_event_evidence(item) for item, _ in timeline]
        incident["related_event_count"] = len(nearby)
        incident["evidence_limitations"] = (
            "Nearby TPM, BitLocker, or Windows Update records are context only; timing does not prove they caused the shutdown."
            if nearby else "No TPM, BitLocker, or Windows Update records were available within the correlation window."
        )
        incident["diagnosis"] = (
            "Windows recorded an unexpected shutdown. The available records do not confirm its cause."
            if incident["classification"] == "unexpected" else
            "Windows recorded a planned restart request. This does not indicate an unexpected shutdown."
        )
        incident["confidence"] = "High for event classification; low for cause"
        incident["repairability"] = "No safe automatic restart or shutdown repair identified"
    event_groups = event_log_healing.group_event_records(records)
    correlated = []
    if unexpected:
        for group in event_groups:
            action = group.get("proposed_action")
            if not action:
                continue
            group_time = _timestamp(group.get("latest_timestamp"))
            if group_time is None:
                continue
            matches = [
                (restart_event, abs((group_time - restart_time).total_seconds()))
                for restart_event, restart_time in restart_times
                if abs((group_time - restart_time).total_seconds()) <= CORRELATION_WINDOW_SECONDS
            ]
            if not matches:
                continue
            restart_event, delta = min(matches, key=lambda pair: pair[1])
            correlated.append({
                **group,
                "restart_event_id": _event_id(restart_event),
                "restart_event_timestamp": restart_event.get("timestamp"),
                "correlation_seconds": int(delta),
                "correlation_note": "Temporally associated event; causal relationship is unconfirmed.",
            })

    for incident in incidents:
        incident_stamp = _timestamp(incident.get("timestamp"))
        incident["related_recovery_proposals"] = [
            {"action": item.get("proposed_action"), "group_id": item.get("group_id"),
             "diagnosis": item.get("diagnosis"),
             "approval_status": "See the related Event Log finding",
             "verification_status": "See the related repair result"}
            for item in correlated
            if incident_stamp and _timestamp(item.get("restart_event_timestamp"))
            and abs((incident_stamp - _timestamp(item.get("restart_event_timestamp"))).total_seconds())
            <= CORRELATION_WINDOW_SECONDS
        ]

    update_related = any(
        kind == "planned_restart"
        and any(term in str(event.get("message") or "").casefold()
                for term in ("windows update", "trustedinstaller", "tiworker", "mousocoreworker"))
        for event, kind in classified
    )
    if correlated:
        cause_group = min(correlated, key=lambda item: item["correlation_seconds"])
        cause = {
            "type": {
                "start_windows_service": "service_failure",
                "flush_dns": "network_dns_issue",
                "restart_approved_app": "application_crash",
            }.get(cause_group.get("proposed_action"), "known_recoverable_event"),
            "diagnosis": cause_group.get("diagnosis"),
            "proposed_action": cause_group.get("proposed_action"),
            "event_ids": list(cause_group.get("event_ids") or []),
            "group_id": cause_group.get("group_id"),
            "causal_link_confirmed": False,
        }
    elif update_related:
        cause = {
            "type": "update_related_restart",
            "diagnosis": "A planned restart record names a Windows update component; no update settings will be changed.",
            "proposed_action": None,
            "event_ids": [1074],
            "group_id": None,
            "causal_link_confirmed": False,
        }
    elif unexpected:
        cause = {
            "type": "unknown",
            "diagnosis": "No known recoverable event pattern could be correlated with the unexpected restart.",
            "proposed_action": None,
            "event_ids": [],
            "group_id": None,
            "causal_link_confirmed": False,
        }
    else:
        cause = {
            "type": "unknown",
            "diagnosis": "No actionable restart cause was identified.",
            "proposed_action": None,
            "event_ids": [],
            "group_id": None,
            "causal_link_confirmed": False,
        }

    previous_boot = {
        "reported_boot_time": boot_time,
        "boot_events": [event.get("timestamp") for event in boots if event.get("timestamp")],
        "note": "The restart monitor reports pending-reboot registry flags; prior boot state is inferred from monitored event timestamps.",
    }
    pending = bool((restart_status or {}).get("restart_required"))
    return {
        "status": status,
        "unexpected_count": unexpected_count,
        "unexpected_event_count": len(unexpected),
        "crash_count": crash_count,
        "planned_restart_count": len(planned),
        "clean_shutdown_count": len(clean),
        "repeated": unexpected_count > 1,
        "restart_event_ids": restart_ids,
        "diagnosis": diagnosis,
        "cause": cause,
        "correlated_event_groups": correlated,
        "incidents": incidents,
        "pending_restart_required": pending,
        "previous_boot": previous_boot,
    }


def log_restart_analysis(analysis):
    """Log restart diagnosis; repair outcomes are logged by Event Log Healing."""
    cause = analysis.get("cause") or {}
    payload = {
        "restart_status": analysis.get("status"),
        "restart_event_ids": list(analysis.get("restart_event_ids") or []),
        "unexpected_count": analysis.get("unexpected_count", 0),
        "diagnosis": analysis.get("diagnosis"),
        "cause": cause.get("type"),
        "cause_diagnosis": cause.get("diagnosis"),
        "proposed_action": cause.get("proposed_action"),
        "approval_result": "pending" if cause.get("proposed_action") else "not_required",
        "recovery_outcome": "proposal_created" if cause.get("proposed_action") else "diagnosis_only",
    }
    try:
        _LOGGER.info("Windows restart/crash analysis", extra={"restart_healing": payload})
    except Exception:
        pass
    return payload
