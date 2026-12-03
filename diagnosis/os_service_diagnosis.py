"""Conservative diagnosis of selected Windows service state and history."""

import re


SERVICE_FAILURE_EVENT_IDS = frozenset({7000, 7001, 7009, 7011, 7023, 7031, 7034})


def _event_id(event):
    try:
        return int(event.get("event_id"))
    except (TypeError, ValueError, AttributeError):
        return None


def _service_matches(event, service):
    message = str(event.get("message") or "")
    name = str(service.get("name") or "")
    display = str(service.get("display_name") or "")
    if name and re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", message, re.IGNORECASE):
        return True
    return bool(display and display.casefold() in message.casefold())


def _start_type(value):
    text = re.sub(r"\s+", " ", str(value or "").strip().casefold())
    return {
        "auto start": "automatic", "automatic start": "automatic",
        "demand start": "manual", "manual start": "manual",
        "delayed auto start": "delayed automatic", "delayed automatic start": "delayed automatic",
        "disabled": "disabled",
    }.get(text, text)


def analyze_service_history(service, events=None, recovery_configuration=None):
    """Return deduplicated SCM failure and startup-change evidence for one service."""
    service = service if isinstance(service, dict) else {}
    relevant = []
    seen = set()
    for event in events or []:
        if not isinstance(event, dict):
            continue
        source = str(event.get("source") or "").casefold()
        event_id = _event_id(event)
        if "service control manager" not in source or event_id not in SERVICE_FAILURE_EVENT_IDS | {7040}:
            continue
        if not _service_matches(event, service):
            continue
        key = (event.get("timestamp"), source, event_id, event.get("message"))
        if key in seen:
            continue
        seen.add(key)
        relevant.append(event)
    relevant.sort(key=lambda item: str(item.get("timestamp") or ""))
    failures = [item for item in relevant if _event_id(item) in SERVICE_FAILURE_EVENT_IDS]
    changes = []
    for item in relevant:
        if _event_id(item) != 7040:
            continue
        message = str(item.get("message") or "")
        transition = re.search(r"changed\s+from\s+(.+?)\s+to\s+(.+?)(?:\.|$)", message, re.IGNORECASE)
        changes.append({
            "timestamp": item.get("timestamp"),
            "from": transition.group(1).strip() if transition else None,
            "to": transition.group(2).strip() if transition else None,
            "message": message,
            "actor_identified": False,
        })

    current_start = _start_type(service.get("start_type"))
    last_change = changes[-1] if changes else None
    changed_to = _start_type(last_change.get("to")) if last_change else None
    config_matches_monitor = changed_to is None or current_start in {"unknown", ""} or changed_to == current_start
    recovery = recovery_configuration if isinstance(recovery_configuration, dict) else {}
    config_missing = bool(failures and recovery.get("status") == "available"
                          and recovery.get("has_actions") is False)
    status = str(service.get("status") or "Unknown")
    expectation = service.get("state_expectation") or "unknown"
    if status.casefold() == "stopped" and expectation == "should_run":
        diagnosis = "This service is stopped even though its startup policy or monitoring policy expects it to run."
    elif status.casefold() == "stopped" and expectation == "may_be_stopped_when_idle":
        diagnosis = "This demand-start service is stopped; that can be normal when no application currently needs it."
    elif status.casefold() == "stopped" and expectation == "disabled_or_policy_managed":
        diagnosis = "This service is disabled or policy-managed, so its stopped state is not treated as a service failure."
    else:
        diagnosis = f"The current service state is {status}."
    if failures:
        diagnosis += f" The Service Control Manager recorded {len(failures)} related failure event(s) in the available event window."
    if changes:
        diagnosis += f" Startup-type change records were found {len(changes)} time(s); Windows event evidence does not identify who made the change."
    return {
        "service_name": service.get("name"),
        "current_status": status,
        "startup_type": service.get("start_type"),
        "state_expectation": expectation,
        "failure_count": len(failures),
        "repeated_failure": len(failures) > 1,
        "failure_events": failures,
        "startup_type_changes": changes,
        "repeated_startup_type_change": len(changes) > 1,
        "latest_startup_type_change_matches_current": config_matches_monitor,
        "recovery_configuration": recovery,
        "missing_recovery_actions": config_missing,
        "diagnosis": diagnosis,
        "confirmed_evidence": [*failures, *changes],
    }

