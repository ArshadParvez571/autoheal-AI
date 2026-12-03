"""Conservative grouping and classification of monitored Windows events.

This module proposes only fixed, existing repair actions. It never performs a
repair; callers must route proposals through the regular approval dispatcher.
"""

from collections import defaultdict
import hashlib
import logging
import re
import time

from config import RESTART_APPS
from healing.os_service_healing import ALLOWED_SERVICE_NAMES
from healing.repair_approval import (
    approval_status,
    find_approved_action,
)


COOLDOWN_SECONDS = 30 * 60
_ATTEMPTED_AT = {}
_LOGGER = logging.getLogger(__name__)

_SERVICE_FAILURE_IDS = {7000, 7001, 7009, 7011, 7023, 7031, 7034}
_APPLICATION_FAILURE_IDS = {1000, 1001}


def _event_id(event):
    try:
        return int(event.get("event_id"))
    except (TypeError, ValueError):
        return None


def _service_target(message):
    for name in ALLOWED_SERVICE_NAMES:
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", message, re.IGNORECASE):
            return name
    return None


def _application_target(message):
    name_match = re.search(
        r"Faulting application name:\s*([^,\r\n]+)", message, re.IGNORECASE
    )
    pid_match = re.search(
        r"Faulting process id:\s*(0x[0-9a-f]+|\d+)", message, re.IGNORECASE
    )
    if not name_match or not pid_match:
        return None, None
    name = name_match.group(1).strip().lower()
    if name not in {item.lower() for item in RESTART_APPS}:
        return None, None
    try:
        pid_text = pid_match.group(1)
        pid = int(pid_text, 16) if pid_text.lower().startswith("0x") else int(pid_text)
    except ValueError:
        return None, None
    if pid <= 4:
        return None, None
    return name, pid


def classify_event(event):
    """Classify one event; unknown or incomplete records are diagnosis-only."""
    event = event if isinstance(event, dict) else {}
    source = str(event.get("source") or "").strip()
    source_key = source.casefold()
    message = str(event.get("message") or "")
    event_id = _event_id(event)
    result = {
        "source": source,
        "event_id": event_id,
        "proposed_action": None,
        "target_process": None,
        "target_pid": None,
        "diagnosis": "Event pattern is not allowlisted; diagnosis only.",
    }

    if "service control manager" in source_key and event_id in _SERVICE_FAILURE_IDS:
        service_name = _service_target(message)
        if service_name:
            result.update(
                proposed_action="start_windows_service",
                target_process=service_name,
                diagnosis=f"Service Control Manager event {event_id} reports a failure for {service_name}.",
            )
        else:
            result["diagnosis"] = (
                f"Service Control Manager event {event_id} reports a service failure, "
                "but no allowlisted service target was identified. Diagnosis only."
            )
    elif "dns-client" in source_key and event_id == 1014:
        result.update(
            proposed_action="flush_dns",
            diagnosis="DNS Client event 1014 reports a DNS name-resolution timeout.",
        )
    elif (
        source_key in {"application error", "windows error reporting"}
        and event_id in _APPLICATION_FAILURE_IDS
    ):
        process_name, pid = _application_target(message)
        if process_name and pid is not None:
            result.update(
                proposed_action="restart_approved_app",
                target_process=process_name,
                target_pid=pid,
                diagnosis=f"Application failure event {event_id} identifies configured app {process_name} (PID {pid}).",
            )
        else:
            result["diagnosis"] = (
                f"Application failure event {event_id} does not identify a configured "
                "restartable application and process ID. Diagnosis only."
            )
    return result


def _group_identity(item):
    return (
        str(item.get("source") or "").casefold(),
        item.get("event_id"),
        item.get("proposed_action"),
        item.get("target_process"),
    )


def group_event_records(events):
    """Group repeated events by source, event ID, action, and target."""
    buckets = defaultdict(list)
    for event in events or []:
        if not isinstance(event, dict):
            continue
        classification = classify_event(event)
        identity = _group_identity(classification)
        buckets[identity].append((event, classification))

    groups = []
    for identity, records in buckets.items():
        first_event, classification = records[0]
        latest_classification = records[-1][1]
        ids = sorted({item.get("event_id") for _, item in records if item.get("event_id") is not None})
        event_id = classification.get("event_id")
        stable = "|".join(str(value) for value in identity)
        group_id = hashlib.sha256(stable.encode("utf-8")).hexdigest()[:20]
        latest_timestamp = next(
            (event.get("timestamp") for event, _ in reversed(records) if event.get("timestamp")),
            None,
        )
        group = {
            "group_id": group_id,
            "source": first_event.get("source"),
            "event_ids": ids,
            "event_id": event_id,
            "occurrences": len(records),
            "first_timestamp": next((event.get("timestamp") for event, _ in records if event.get("timestamp")), None),
            "latest_timestamp": latest_timestamp,
            "severity": first_event.get("severity"),
            "diagnosis": classification["diagnosis"],
            "proposed_action": classification["proposed_action"],
            "target_process": latest_classification["target_process"],
            "target_pid": latest_classification["target_pid"],
        }
        groups.append(group)
    return groups


def cooldown_key(group):
    """Return a stable key for one recognized event repair pattern."""
    return "|".join(str(value) for value in (
        str(group.get("source") or "").casefold(),
        group.get("event_id"),
        group.get("proposed_action"),
        group.get("target_process"),
    ))


def cooldown_active(group, now=None):
    if not group.get("proposed_action"):
        return False
    current = time.monotonic() if now is None else now
    return current - _ATTEMPTED_AT.get(cooldown_key(group), float("-inf")) < COOLDOWN_SECONDS


def record_attempt(group, now=None):
    if group.get("proposed_action"):
        _ATTEMPTED_AT[cooldown_key(group)] = time.monotonic() if now is None else now


def clear_cooldowns():
    """Clear process-local cooldowns; useful for isolated test runs."""
    _ATTEMPTED_AT.clear()


def log_event_outcome(group, approval_result, repair_outcome):
    """Write structured event evidence and its approval/repair outcome."""
    payload = {
        "event_ids": list(group.get("event_ids") or []),
        "source": group.get("source"),
        "occurrences": group.get("occurrences", 1),
        "diagnosis": group.get("diagnosis"),
        "proposed_action": group.get("proposed_action"),
        "target_process": group.get("target_process"),
        "target_pid": group.get("target_pid"),
        "restart_context": group.get("restart_context"),
        "approval_result": approval_result,
        "repair_outcome": repair_outcome,
    }
    try:
        _LOGGER.info("Windows event healing outcome", extra={"event_healing": payload})
    except Exception:
        pass
    return payload


def dispatch_event_repair(group, system_data, approved_actions=None):
    """Route one event proposal through the existing exact-action gate."""
    action = group.get("proposed_action")
    target_pid = group.get("target_pid")
    target_process = group.get("target_process")
    if not action:
        outcome = {"status": "diagnosis_only", "reason": "No allowlisted action matches this event."}
        log_event_outcome(group, "not_required", outcome)
        return "not_required", outcome
    if cooldown_active(group):
        outcome = {"status": "cooldown", "action": action,
                   "approval_result": "cooldown", "execution_attempted": False}
        log_event_outcome(group, "cooldown", outcome)
        return "cooldown", outcome

    approval = find_approved_action(
        approved_actions, action, target_pid, target_process
    )
    exact_request = next((
        item for item in (approved_actions or [])
        if isinstance(item, dict)
        and item.get("action") == action
        and item.get("target_pid") == target_pid
        and item.get("target_process") == target_process
    ), None) if isinstance(approved_actions, (list, tuple)) else None
    approval_result = approval_status(
        approval or exact_request, action, target_pid, target_process
    )

    # A denied or pending approval also enters cooldown, preventing repeated
    # prompts for a burst of matching historical records.
    record_attempt(group)
    try:
        from healing.auto_repair import execute_auto_repair
        outcome = execute_auto_repair(
            action=action,
            system_data=system_data,
            target_pid=target_pid,
            target_process=target_process,
            approval=approval,
        )
    except Exception as error:
        outcome = {
            "status": "failed",
            "action": action,
            "reason": f"Event repair failed safely: {type(error).__name__}: {str(error)[:200]}",
        }
    if isinstance(outcome, dict):
        outcome.setdefault("approval_result", approval_result)
        outcome.setdefault("execution_attempted", False)
    log_event_outcome(group, approval_result, outcome)
    return approval_result, outcome
