"""Evidence-based classification of every Windows service's current state.

Pure Python: no Windows queries, no AI, no repairs. It reads records produced
by ``monitoring.service_inventory`` plus optional Service Control Manager
events and an optional set of services seen running on earlier scans, and
explains for each service whether its stopped state looks normal.

Phase 1: nothing calls this yet. It does not decide repairs, eligibility or
approval, and it never marks a service unexpectedly stopped without evidence.
Windows does not record who stopped a service, so a clean stop is reported as
"may have been stopped on purpose", never as a crash.
"""

from datetime import datetime, timedelta
import os

from diagnosis.os_service_diagnosis import SERVICE_FAILURE_EVENT_IDS, _event_id, _service_matches


RUNNING = "running"
IDLE_DEMAND_OR_TRIGGER = "idle_demand_or_trigger"
DISABLED_OR_POLICY = "disabled_or_policy"
BLOCKED_BY_DEPENDENCY = "blocked_by_dependency"
VENDOR_SELF_STOPPING = "vendor_self_stopping"
UNEXPECTEDLY_STOPPED = "unexpectedly_stopped"
# Windows automatic service, stopped cleanly, never seen running by AutoHeal:
# the evidence is complete, only the history is missing.
STOPPED_NO_HISTORY = "stopped_no_history"
# "unknown" means insufficient evidence (unreadable or missing data). It always
# goes to manual review; INSUFFICIENT_EVIDENCE is the same class by its meaning.
UNKNOWN = "unknown"
INSUFFICIENT_EVIDENCE = UNKNOWN
CLASSIFICATIONS = (RUNNING, IDLE_DEMAND_OR_TRIGGER, DISABLED_OR_POLICY, BLOCKED_BY_DEPENDENCY,
                   VENDOR_SELF_STOPPING, UNEXPECTEDLY_STOPPED, STOPPED_NO_HISTORY, UNKNOWN)

RECENT_FAILURE_DAYS = 7
# Dashboard and AI category for findings built from the all-service inventory.
INVENTORY_FINDING_CATEGORY = "Windows service inventory"
# Classes that are shown as findings (and given to the AI investigation).
ATTENTION_CLASSES = frozenset({UNEXPECTEDLY_STOPPED, BLOCKED_BY_DEPENDENCY, STOPPED_NO_HISTORY, UNKNOWN})
_AUTOMATIC = {"automatic", "delayed automatic"}


def _default_system_root():
    return os.environ.get("SystemRoot") or "C:\\Windows"


def _program_path(binary_path):
    """Return the executable part of a service command line, lower-cased."""
    text = str(binary_path or "").strip()
    if not text:
        return None
    if text.startswith('"'):
        end = text.find('"', 1)
        text = text[1:end] if end > 0 else text[1:]
    else:
        lowered = text.casefold()
        cut = lowered.find(".exe")
        text = text[:cut + 4] if cut >= 0 else text.split(" ", 1)[0]
    return text.replace("/", "\\").casefold()


def windows_hosted(binary_path, system_root=None):
    """True when the program is under the Windows folder, False when it is not,
    None when the path is unknown."""
    path = _program_path(binary_path)
    if not path:
        return None
    root = str(system_root or _default_system_root()).rstrip("\\/").replace("/", "\\").casefold()
    return (path.startswith(root + "\\") or path.startswith("\\systemroot\\")
            or path.startswith("%systemroot%\\") or path.startswith("system32\\"))


def _parse_time(value):
    try:
        moment = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone().replace(tzinfo=None)
    return moment


def _failure_events(record, events, now, days):
    """Count Service Control Manager failure events for this service.

    Events without a readable time are counted separately and never used as
    evidence of a recent failure.
    """
    recent, undated = 0, 0
    cutoff = now - timedelta(days=days)
    for event in events or []:
        if not isinstance(event, dict):
            continue
        if "service control manager" not in str(event.get("source") or "").casefold():
            continue
        if _event_id(event) not in SERVICE_FAILURE_EVENT_IDS:
            continue
        if not _service_matches(event, record):
            continue
        moment = _parse_time(event.get("timestamp"))
        if moment is None:
            undated += 1
        elif cutoff <= moment <= now + timedelta(minutes=5):
            recent += 1
    return recent, undated


def _result(record, classification, confidence, reasons, evidence, expected_to_run):
    return {
        "name": record.get("name"),
        "display_name": record.get("display_name"),
        "classification": classification,
        "confidence": confidence,
        "expected_to_run": expected_to_run,
        "reasons": reasons,
        "evidence": evidence,
        "monitored_by_autoheal": bool(record.get("monitored_by_autoheal")),
    }


def classify_service(record, *, inventory_by_name=None, events=None, previously_running=None,
                     now=None, system_root=None, recent_days=RECENT_FAILURE_DAYS):
    """Classify one inventory record. Missing evidence never becomes a stronger class.

    ``previously_running``: a set of service names seen running on earlier
    scans, or ``None`` when no such history exists.
    """
    record = record if isinstance(record, dict) else {}
    now = now or datetime.now()
    status = record.get("status")
    start_type = record.get("start_type")
    trigger = record.get("trigger_start")
    recent_failures, undated_failures = _failure_events(record, events, now, recent_days)
    hosted = windows_hosted(record.get("binary_path"), system_root)
    seen_running = (None if previously_running is None
                    else str(record.get("name") or "").casefold()
                    in {str(item).casefold() for item in previously_running})
    evidence = {
        "status": status, "start_type": start_type,
        "start_type_detail": record.get("start_type_detail"),
        "trigger_start": trigger, "delayed_start": record.get("delayed_start"),
        "win32_exit_code": record.get("win32_exit_code"),
        "last_exit_code_nonzero": record.get("last_exit_code_nonzero"),
        "recent_failure_events": recent_failures,
        "undated_failure_events": undated_failures,
        "windows_hosted": hosted, "previously_running": seen_running,
        "stopped_dependencies": [], "access_denied": bool(record.get("access_denied")),
    }

    def done(classification, confidence, reasons, expected=None):
        return _result(record, classification, confidence, reasons, evidence, expected)

    if not record.get("name"):
        return done(UNKNOWN, "low", ["The service record has no name."])
    if status is None:
        return done(UNKNOWN, "low", ["The current status could not be read."])
    if status == "running":
        return done(RUNNING, "high", ["The service is running."],
                    True if start_type in _AUTOMATIC else None)
    if status != "stopped":
        return done(UNKNOWN, "low", [f"The service is changing state ({status})."])
    if start_type is None:
        return done(UNKNOWN, "low", ["The startup type could not be read."])
    if start_type == "disabled":
        return done(DISABLED_OR_POLICY, "high",
                    ["The service is disabled, so being stopped is expected. "
                     "It may have been disabled on purpose (by you, an app or your organization)."], False)
    failure_note = ([f"{recent_failures} Service Control Manager failure event(s) in the last "
                     f"{recent_days} days."] if recent_failures else [])
    if start_type == "manual":
        return done(IDLE_DEMAND_OR_TRIGGER, "high",
                    ["Manual (demand-start) services run only when Windows or an app needs them."]
                    + failure_note, False)
    if start_type not in _AUTOMATIC:
        return done(UNKNOWN, "low", [f"Startup type '{start_type}' is not classified."])
    if trigger is True:
        return done(IDLE_DEMAND_OR_TRIGGER, "high",
                    ["Trigger-start service: Windows starts it when a device, event or feature needs it."]
                    + failure_note, False)
    if trigger is None:
        return done(UNKNOWN, "low",
                    ["The trigger-start setting could not be read, so a stopped state cannot be judged."])

    # Automatic, not trigger-started, and stopped: should normally be running.
    lookup = {str(name).casefold(): item for name, item in (inventory_by_name or {}).items()}
    for dependency in record.get("dependencies") or []:
        other = lookup.get(str(dependency).casefold())
        if other is not None and other.get("status") != "running":
            evidence["stopped_dependencies"].append(
                {"name": other.get("name"), "status": other.get("status"),
                 "start_type": other.get("start_type")})
    if evidence["stopped_dependencies"]:
        names = ", ".join(str(item["name"]) for item in evidence["stopped_dependencies"])
        return done(BLOCKED_BY_DEPENDENCY, "medium",
                    [f"Automatic service is stopped and a service it depends on is not running: {names}."],
                    True)

    exit_failed = record.get("last_exit_code_nonzero") is True
    if recent_failures or exit_failed:
        reasons = ["Automatic service (not trigger-started) is stopped."]
        if exit_failed:
            reasons.append(f"It last stopped with exit code {record.get('win32_exit_code')}: "
                           f"{record.get('exit_code_meaning')} Some services stop themselves this way.")
        reasons += failure_note
        return done(UNEXPECTEDLY_STOPPED, "high" if recent_failures else "medium", reasons, True)
    if hosted is False and record.get("win32_exit_code") == 0:
        return done(VENDOR_SELF_STOPPING, "medium",
                    ["Third-party automatic service stopped cleanly (exit code 0) with no failure events. "
                     "Many updaters run briefly and stop themselves."], None)
    if hosted is True and seen_running is True:
        return done(UNEXPECTEDLY_STOPPED, "medium",
                    ["Windows automatic service (not trigger-started) is stopped, and AutoHeal saw it "
                     "running earlier.",
                     "It stopped cleanly with no failure event, so it may have been stopped on purpose."], True)
    if hosted is True:
        return done(STOPPED_NO_HISTORY, "low",
                    ["Windows automatic service (not trigger-started) is stopped cleanly with no failure "
                     "evidence, and AutoHeal has not seen it running yet, so it cannot tell whether this "
                     "is expected. It may have been stopped on purpose."], None)
    return done(UNKNOWN, "low",
                ["Automatic service is stopped cleanly with no failure evidence, and its program "
                 "location is unknown or third-party, so AutoHeal cannot tell whether this is expected."], None)


def classify_inventory(inventory, *, events=None, previously_running=None, now=None, system_root=None):
    """Classify every service in a ``get_windows_service_inventory()`` result."""
    services = [item for item in (inventory or {}).get("services") or [] if isinstance(item, dict)]
    by_name = {item["name"]: item for item in services if item.get("name")}
    now = now or datetime.now()
    results = [classify_service(item, inventory_by_name=by_name, events=events,
                                previously_running=previously_running, now=now,
                                system_root=system_root)
               for item in services]
    summary = {name: 0 for name in CLASSIFICATIONS}
    for item in results:
        summary[item["classification"]] += 1
    summary["total"] = len(results)
    return {"read_only": True, "services": results, "summary": summary,
            "inventory_errors": list((inventory or {}).get("errors") or [])}
