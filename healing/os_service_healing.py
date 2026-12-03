"""Explicitly approved, start-only recovery for a small Windows service set.

This module never writes service configuration. All Windows interactions are
kept behind small helpers so callers and tests can replace them safely.
"""

import logging
import platform
import subprocess
import time

import psutil
from healing.repair_approval import approval_matches, approval_status, build_approval_request


# Services are intentionally limited to optional, non-security services.
# Critical Windows and security services (for example RpcSs, EventLog,
# WinDefend, and MpsSvc) are deliberately absent.
ALLOWED_SERVICE_NAMES = frozenset({
    "wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time",
})
ACTION = "start_windows_service"
DEFAULT_TIMEOUT_SECONDS = 20
POLL_INTERVAL_SECONDS = 0.25
START_COMMAND_TIMEOUT_SECONDS = 20

_LOGGER = logging.getLogger(__name__)


def build_service_approval(service_name):
    """Return the exact approval payload expected for this service start."""
    return build_approval_request(ACTION, target_process=service_name)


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
        return _record(result)

    if service_name not in ALLOWED_SERVICE_NAMES:
        return finish("blocked", "Service is not in the explicit recovery allowlist.")
    if not approval_valid:
        result["approval_request"] = build_service_approval(service_name)
        return finish("awaiting_approval", "Exact service start approval is required.")

    admin_check = is_administrator or _is_administrator
    try:
        if not admin_check():
            return finish("blocked", "Administrator privileges are unavailable.")
    except Exception as error:
        return finish("blocked", f"Administrator permission check failed: {type(error).__name__}: {error}")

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

    result["before_state"] = {
        "status": current_status, "start_type": current_start_type,
    }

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
