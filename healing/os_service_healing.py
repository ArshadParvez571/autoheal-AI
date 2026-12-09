"""Explicitly approved, start-only recovery for a small Windows service set.

This module never writes service configuration. All Windows interactions are
kept behind small helpers so callers and tests can replace them safely.
"""

import logging
import platform
import subprocess
import time

import psutil
from healing import os_recovery_cooldown
from healing.repair_approval import approval_matches, approval_status, build_approval_request


# Services are intentionally limited to optional, non-security services.
# Critical Windows and security services (for example RpcSs, EventLog,
# WinDefend, and MpsSvc) are deliberately absent.
ALLOWED_SERVICE_NAMES = frozenset({
    "wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time",
})
ACTION = "start_windows_service"
# Start types whose stopped state means the service is expected to be running.
# Manual (demand/trigger) services are often stopped normally while idle.
PROPOSAL_START_TYPES = frozenset({"automatic", "delayed automatic", "boot", "system"})
DEFAULT_TIMEOUT_SECONDS = 20
POLL_INTERVAL_SECONDS = 0.25
START_COMMAND_TIMEOUT_SECONDS = 20

_LOGGER = logging.getLogger(__name__)


def build_service_approval(service_name):
    """Return the exact approval payload expected for this service start."""
    return build_approval_request(ACTION, target_process=service_name)


def service_start_is_justified(service):
    """One eligibility policy for proposing start_windows_service.

    Used by the rule-based proposals and by AI validation. A start is justified
    only for an allowlisted service that is stopped, reported unhealthy, expected
    to run, and has an automatic-style start type. Missing evidence -> False.
    """
    if not isinstance(service, dict):
        return False
    start_type = str(service.get("start_type") or "").strip().casefold().replace("_", " ")
    return (
        service.get("name") in ALLOWED_SERVICE_NAMES
        and str(service.get("status") or "").strip().casefold() == "stopped"
        and service.get("healthy") is False
        and service.get("state_expectation") == "should_run"
        and start_type in PROPOSAL_START_TYPES
    )


# ---- Windows-wide starts: services you add to config.SERVICE_START_EXTRA_ALLOWLIST ----
INVENTORY_START_TYPES = frozenset({"automatic", "delayed automatic"})
_UNSAFE_NAME_CHARACTERS = set('\\/"\'<>|&;%')


def _config_names(attribute):
    """Service names from one config setting; anything malformed is ignored."""
    try:
        import config
        value = getattr(config, attribute, ())
    except Exception:
        return set()
    if isinstance(value, str):
        value = (value,)
    try:
        items = list(value)
    except TypeError:
        return set()
    return {item.strip() for item in items
            if isinstance(item, str) and item.strip()
            and not any(char in _UNSAFE_NAME_CHARACTERS or char.isspace() for char in item.strip())}


def denied_service_names():
    """Casefolded names that may never be started (config denylist always wins)."""
    return {name.casefold() for name in _config_names("SERVICE_START_DENYLIST")}


def extra_service_names():
    """Casefolded names you added for Windows-wide starts (never built-ins, never denied)."""
    denied = denied_service_names()
    builtin = {name.casefold() for name in ALLOWED_SERVICE_NAMES}
    return {name.casefold() for name in _config_names("SERVICE_START_EXTRA_ALLOWLIST")} - denied - builtin


def is_extra_service(service_name):
    return isinstance(service_name, str) and service_name.casefold() in extra_service_names()


def service_start_allowed(service_name):
    """Built-in allowlist (exact name) or your extra list; the denylist always wins."""
    if not isinstance(service_name, str) or not service_name:
        return False
    if service_name.casefold() in denied_service_names():
        return False
    return service_name in ALLOWED_SERVICE_NAMES or is_extra_service(service_name)


def inventory_service_start_is_justified(record, classification):
    """Eligibility policy for starting a service found by the all-service inventory.

    Used by the scan proposals and by AI validation. All must hold: the service is
    in your extra list (not denied), the classifier found it unexpectedly stopped
    with at least medium confidence, it is stopped, automatic, and not
    trigger-started. Missing evidence -> False.
    """
    if not isinstance(record, dict) or not isinstance(classification, dict):
        return False
    name = record.get("name")
    start_type = str(record.get("start_type") or "").strip().casefold()
    return (
        is_extra_service(name)
        and service_start_allowed(name)
        and classification.get("name") == name
        and classification.get("classification") == "unexpectedly_stopped"
        and classification.get("confidence") in {"medium", "high"}
        and record.get("status") == "stopped"
        and start_type in INVENTORY_START_TYPES
        and record.get("trigger_start") is False
    )


def _read_service_inventory():
    """Fresh read-only inventory of every installed service (replaced in tests)."""
    from monitoring.service_inventory import get_windows_service_inventory
    return get_windows_service_inventory()


def live_ai_start_check(service_name, *, inventory_reader=None):
    """Re-check an AI-evaluated start at the execution boundary, from live data only.

    Re-reads the whole service inventory and re-applies the protected-service
    policy and the eligibility floor (state, automatic start, trigger start,
    dependencies running, Windows-hosted, failure memory). It trusts nothing
    from the caller or the AI. Returns the floor result.
    """
    from diagnosis.service_state_classifier import classify_service
    from healing import service_start_memory, service_start_policy

    try:
        inventory = (inventory_reader or _read_service_inventory)()
    except Exception as error:
        return {"name": service_name, "eligible": False,
                "blocked_reasons": [f"Could not read the live service inventory: {type(error).__name__}."]}
    records = [item for item in (inventory or {}).get("services") or [] if isinstance(item, dict)]
    by_name = {str(item.get("name")): item for item in records if item.get("name")}
    record = by_name.get(service_name)
    if record is None:
        return {"name": service_name, "eligible": False,
                "blocked_reasons": ["The service was not found in the live service inventory."]}
    classification = classify_service(record, inventory_by_name=by_name)
    return service_start_policy.ai_start_floor(
        record, classification, inventory_by_name=by_name,
        recent_failed_starts=service_start_memory.recent_start_failures())


def _stability_seconds():
    try:
        import config
        value = float(getattr(config, "SERVICE_START_STABILITY_SECONDS", 30))
    except Exception:
        value = 30.0
    return min(max(value, 0.0), 300.0)


def _approval_matches(approval, service_name):
    return approval_matches(approval, ACTION, target_process=service_name)


def _is_administrator():
    """Check the current Windows token without changing system state."""
    if platform.system().lower() != "windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _get_service_snapshot(service_name):
    service = psutil.win_service_get(service_name)
    data = service.as_dict()
    return service, str(data.get("status") or "unknown").lower(), str(
        data.get("start_type") or "unknown"
    ).lower().replace("_", " ")


def _record(result):
    """Record one action result; logging must never alter repair behavior."""
    try:
        _LOGGER.info("Windows service healing action", extra={"service_healing": dict(result)})
    except Exception:
        pass
    return result


def start_approved_service(
    service_name,
    approval=None,
    *,
    timeout=DEFAULT_TIMEOUT_SECONDS,
    poll_interval=POLL_INTERVAL_SECONDS,
    is_administrator=None,
    service_get=None,
    clock=None,
    sleeper=None,
    command_runner=None,
    stability_seconds=None,
    inventory_reader=None,
):
    """Start one stopped, allowlisted service after exact explicit approval.

    ``approval`` must identify both ``start_windows_service`` and the exact
    service name with ``approved=True``. Status and start type are re-read at
    the execution boundary; a disabled or changing service is never started.
    """
    approval_valid = _approval_matches(approval, service_name)
    result = {
        "action": ACTION,
        "service_name": service_name,
        "approval_result": approval_status(approval, ACTION, target_process=service_name),
        "execution_attempted": False,
        "verification_outcome": "not_run",
    }

    def finish(status, reason, **extra):
        result.update(status=status, reason=reason, **extra)
        if result.get("execution_attempted") and "after_state" not in result:
            try:
                _, after_status, after_start_type = _get_service_snapshot_with(
                    get_service, service_name
                )
                result["after_state"] = {
                    "status": after_status, "start_type": after_start_type,
                }
            except Exception as error:
                result["after_state"] = {
                    "status": "unavailable",
                    "error": f"{type(error).__name__}: {str(error)[:160]}",
                }
        if status == "completed":
            result["verification_outcome"] = "verified"
        elif status == "already_running":
            result["verification_outcome"] = "verified"
            result["verified_status"] = "running"
        elif status == "verification_failed":
            result["verification_outcome"] = "failed"
        if (status in {"start_failed", "verification_failed"} and result.get("execution_attempted")
                and result.get("allowlist_source") != "built_in"):
            # Failure memory: no AI-evaluated start of this service for a while.
            from healing import service_start_memory
            result["failure_remembered"] = service_start_memory.record_start_failure(service_name, reason)
        return _record(result)

    if (not isinstance(service_name, str) or not service_name
            or service_name.casefold() in denied_service_names()):
        return finish("blocked", "Service is not in the explicit recovery allowlist.")
    if service_start_allowed(service_name):
        extra_service = service_name not in ALLOWED_SERVICE_NAMES
        result["allowlist_source"] = "config_extra" if extra_service else "built_in"
    else:
        # Not on any list: only an AI-evaluated start that passes the live policy re-check.
        extra_service = True
        result["allowlist_source"] = "ai_evaluated_policy"
    if not approval_valid:
        result["approval_request"] = build_service_approval(service_name)
        return finish("awaiting_approval", "Exact service start approval is required.")

    admin_check = is_administrator or _is_administrator
    try:
        if not admin_check():
            return finish("blocked", "Administrator privileges are unavailable.")
    except Exception as error:
        return finish("blocked", f"Administrator permission check failed: {type(error).__name__}: {error}")

    if result["allowlist_source"] == "ai_evaluated_policy":
        live_check = live_ai_start_check(service_name, inventory_reader=inventory_reader)
        result["live_policy_check"] = {"eligible": live_check.get("eligible") is True,
                                       "blocked_reasons": list(live_check.get("blocked_reasons") or [])}
        if live_check.get("eligible") is not True:
            return finish("blocked", "Live safety re-check blocked this start: "
                          + " ".join(live_check.get("blocked_reasons") or ["not eligible"]))

    get_service = service_get or psutil.win_service_get
    now = clock or time.monotonic
    sleep = sleeper or time.sleep
    run_command = command_runner or subprocess.run
    try:
        service, status, start_type = _get_service_snapshot_with(get_service, service_name)
    except Exception as error:
        return finish("blocked", f"Could not inspect service: {type(error).__name__}: {error}")

    if status == "running":
        return finish("already_running", "Service is already running; no start command was needed.")
    if status != "stopped":
        return finish("blocked", f"Service is not stopped (current state: {status}).", current_status=status)
    if start_type == "disabled":
        return finish("blocked", "Disabled services cannot be started.", current_start_type=start_type)
    if start_type not in {"automatic", "manual", "delayed automatic", "boot", "system"}:
        return finish("blocked", f"Service start type is not eligible: {start_type}.", current_start_type=start_type)

    # Re-fetch immediately before invoking start to detect intervening changes.
    try:
        service, current_status, current_start_type = _get_service_snapshot_with(get_service, service_name)
    except Exception as error:
        return finish("blocked", f"Could not recheck service before start: {type(error).__name__}: {error}")
    if current_status != "stopped":
        return finish("already_running" if current_status == "running" else "blocked",
                      f"Service state changed before execution (current state: {current_status}).",
                      current_status=current_status)
    if current_start_type == "disabled":
        return finish("blocked", "Service became disabled before execution.", current_start_type=current_start_type)
    if current_start_type not in {"automatic", "manual", "delayed automatic", "boot", "system"}:
        return finish("blocked", f"Service start type is not eligible: {current_start_type}.", current_start_type=current_start_type)
    if extra_service and current_start_type not in INVENTORY_START_TYPES:
        return finish("blocked", f"Only automatic services outside the built-in list can be started (current: {current_start_type}).",
                      current_start_type=current_start_type)

    result["before_state"] = {
        "status": current_status, "start_type": current_start_type,
    }

    # Cooldown starts at the real attempt (success or failure), every caller alike.
    os_recovery_cooldown.record(ACTION, service_name)
    try:
        result["execution_attempted"] = True
        command = ["sc.exe", "start", service_name]
        completed = run_command(
            command, capture_output=True, text=True, timeout=START_COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        if completed.returncode != 0:
            details = (completed.stderr or completed.stdout or "no command output").strip()
            return finish("start_failed", f"Service start command failed (exit {completed.returncode}): {details}")
    except subprocess.TimeoutExpired as error:
        details = error.stderr or error.stdout or "no command output"
        if isinstance(details, bytes):
            details = details.decode(errors="replace")
        return finish("start_failed", f"Service start command timed out after {error.timeout} seconds: {str(details).strip()}")
    except Exception as error:
        return finish("start_failed", f"Service start command failed: {type(error).__name__}: {error}")

    deadline = now() + max(0, timeout)
    while True:
        try:
            _, current_status, _ = _get_service_snapshot_with(get_service, service_name)
        except Exception as error:
            return finish("verification_failed", f"Could not verify service status: {type(error).__name__}: {error}")
        if current_status == "running":
            if extra_service:
                # Newly covered services must also stay running for a short while.
                wait = _stability_seconds() if stability_seconds is None else max(0, stability_seconds)
                result["stability_check_seconds"] = wait
                sleep(wait)
                try:
                    _, stable_status, _ = _get_service_snapshot_with(get_service, service_name)
                except Exception as error:
                    return finish("verification_failed",
                                  f"Could not recheck the service after {wait:g} s: {type(error).__name__}: {error}")
                if stable_status != "running":
                    return finish("verification_failed",
                                  f"Service reached RUNNING but was {stable_status} {wait:g} s later; "
                                  "it did not stay running.",
                                  verified_status=stable_status, stability_check="failed",
                                  after_state={"status": stable_status, "start_type": current_start_type})
                result["stability_check"] = "passed"
            return finish("completed", "Service reached RUNNING state.", verified_status="running",
                          after_state={"status": current_status, "start_type": current_start_type})
        if current_status not in {"stopped", "start_pending"}:
            return finish("verification_failed", f"Unexpected state after start: {current_status}.",
                          verified_status=current_status,
                          after_state={"status": current_status, "start_type": current_start_type})
        if now() >= deadline:
            return finish("verification_failed", "Timed out waiting for service to reach RUNNING.",
                          verified_status=current_status,
                          after_state={"status": current_status, "start_type": current_start_type})
        sleep(max(0, min(poll_interval, deadline - now())))


def _get_service_snapshot_with(service_get, service_name):
    """Like ``_get_service_snapshot``, but use an injected query operation."""
    service = service_get(service_name)
    data = service.as_dict()
    return service, str(data.get("status") or "unknown").lower(), str(
        data.get("start_type") or "unknown"
    ).lower().replace("_", " ")
