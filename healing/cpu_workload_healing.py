"""Windows Efficiency Mode (EcoQoS) repair for one CPU-heavy process.

Efficiency Mode asks Windows to run a process with "power throttling" on:
the scheduler prefers efficient cores and lower clock speeds for it, so other
apps stay responsive. The process keeps running; nothing is closed or killed.

This repair:
- targets one exact PID + name (re-checked here, protected processes refused);
- turns EcoQoS on with SetProcessInformation(ProcessPowerThrottling) and lowers
  the priority to BELOW_NORMAL (Task Manager uses the even lower IDLE class);
- reads both settings back, so "the call returned" is never the success test;
- measures process and system CPU before and after (the same measurement the
  priority repair uses), and reports honestly when CPU did not drop.

``disable_efficiency_mode`` is the undo: power throttling goes back to
"Windows decides" and a BELOW_NORMAL priority goes back to NORMAL.
"""

import ctypes
import os

import psutil

from config import PROTECTED_PROCESSES


ENABLE_ACTION = "enable_efficiency_mode"
DISABLE_ACTION = "disable_efficiency_mode"

# Windows constants (processthreadsapi.h).
_PROCESS_POWER_THROTTLING = 4                 # PROCESS_INFORMATION_CLASS.ProcessPowerThrottling
_THROTTLING_VERSION = 1                       # PROCESS_POWER_THROTTLING_CURRENT_VERSION
_THROTTLE_EXECUTION_SPEED = 0x1               # PROCESS_POWER_THROTTLING_EXECUTION_SPEED
_PROCESS_SET_INFORMATION = 0x0200
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class _PowerThrottlingState(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_ulong),
                ("ControlMask", ctypes.c_ulong),
                ("StateMask", ctypes.c_ulong)]


def _kernel32():
    return ctypes.WinDLL("kernel32", use_last_error=True)


def _set_power_throttling(pid, enabled):
    """Turn EcoQoS on (enabled=True) or hand it back to Windows (False).

    Returns (ok, error_text). Never raises.
    """
    try:
        kernel32 = _kernel32()
        handle = kernel32.OpenProcess(_PROCESS_SET_INFORMATION, False, int(pid))
        if not handle:
            return False, f"OpenProcess failed (Windows error {ctypes.get_last_error()})."
        try:
            mask = _THROTTLE_EXECUTION_SPEED if enabled else 0
            state = _PowerThrottlingState(_THROTTLING_VERSION, mask, mask)
            ok = kernel32.SetProcessInformation(
                handle, _PROCESS_POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state))
            if not ok:
                return False, f"SetProcessInformation failed (Windows error {ctypes.get_last_error()})."
            return True, ""
        finally:
            kernel32.CloseHandle(handle)
    except Exception as error:                      # no ctypes/Windows API available
        return False, f"Efficiency Mode is not available: {error}"


def _read_power_throttling(pid):
    """Return True (EcoQoS on), False (off / Windows decides) or None (unreadable)."""
    try:
        kernel32 = _kernel32()
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            state = _PowerThrottlingState(_THROTTLING_VERSION, 0, 0)
            ok = kernel32.GetProcessInformation(
                handle, _PROCESS_POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state))
            if not ok:
                return None
            return bool(state.ControlMask & _THROTTLE_EXECUTION_SPEED
                        and state.StateMask & _THROTTLE_EXECUTION_SPEED)
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def _blocked(action, reason, **extra):
    return {"status": "blocked", "action": action, "execution_attempted": False,
            "reason": reason, **extra}


def _verified_target(action, pid, expected_name):
    """Re-check the exact target. Returns (process, actual_name, None) or (None, None, result)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 4:
        return None, None, _blocked(action, "A valid process ID is required.")
    if not isinstance(expected_name, str) or not expected_name.strip():
        return None, None, _blocked(action, "A verified process name is required.")
    if pid == os.getpid():
        return None, None, _blocked(action, "AutoHeal does not change its own process.")
    try:
        process = psutil.Process(pid)
        actual_name = process.name()
    except psutil.NoSuchProcess:
        return None, None, {"status": "stale_target", "action": action, "pid": pid,
                            "execution_attempted": False,
                            "reason": "The process has already exited."}
    except (psutil.Error, ValueError, OverflowError) as error:
        return None, None, _blocked(action, f"The process could not be inspected: {error}")
    if actual_name.lower() != expected_name.strip().lower():
        return None, None, _blocked(action, "Process name does not match the approved target.",
                                    pid=pid, process=actual_name)
    if actual_name.lower() in {name.lower() for name in PROTECTED_PROCESSES}:
        return None, None, _blocked(action, "Protected Windows process.", pid=pid, process=actual_name)
    return process, actual_name, None


def enable_efficiency_mode(pid, expected_name):
    """Turn on Efficiency Mode for one exact process and verify the result."""
    from healing.auto_repair import build_cpu_verification, measure_cpu

    action = ENABLE_ACTION
    process, name, problem = _verified_target(action, pid, expected_name)
    if problem:
        return problem

    base = {"action": action, "pid": pid, "process": name}
    try:
        old_priority = process.nice()
    except psutil.Error as error:
        return {**base, "status": "failed", "execution_attempted": False,
                "reason": f"The current priority could not be read: {error}"}

    was_throttled = _read_power_throttling(pid)
    target_priority = psutil.BELOW_NORMAL_PRIORITY_CLASS
    idle_priority = getattr(psutil, "IDLE_PRIORITY_CLASS", None)
    priority_already_low = old_priority in {target_priority, idle_priority}
    if was_throttled is True and priority_already_low:
        return {**base, "status": "already_at_target", "execution_attempted": False,
                "efficiency_mode": True, "old_priority": str(old_priority),
                "message": "Efficiency Mode was already on for this process; nothing was changed."}

    process_cpu_before, system_cpu_before = measure_cpu(process)

    ok, error_text = _set_power_throttling(pid, True)
    if not ok:
        return {**base, "status": "failed", "execution_attempted": True,
                "efficiency_mode": _read_power_throttling(pid),
                "old_priority": str(old_priority), "reason": error_text}

    priority_error = ""
    if not priority_already_low:
        try:
            process.nice(target_priority)
        except psutil.Error as error:
            priority_error = f"Priority could not be lowered: {error}"

    # Read both settings back; the API call returning is not proof.
    throttled_now = _read_power_throttling(pid)
    try:
        new_priority = process.nice()
    except psutil.Error:
        new_priority = None
    priority_ok = new_priority in {target_priority, idle_priority}

    base.update({"old_priority": str(old_priority),
                 "new_priority": str(new_priority) if new_priority is not None else None,
                 "efficiency_mode_before": was_throttled,
                 "efficiency_mode": throttled_now,
                 "undo_action": DISABLE_ACTION})

    if throttled_now is not True:
        status = "unverified" if throttled_now is None else "failed"
        return {**base, "status": status, "execution_attempted": True,
                "reason": "Windows did not confirm that Efficiency Mode is on for this process."}

    process_cpu_after, system_cpu_after = measure_cpu(process)
    verification = build_cpu_verification(
        process_cpu_before, process_cpu_after, system_cpu_before, system_cpu_after)
    result = {**base, "execution_attempted": True,
              "process_cpu_before": process_cpu_before, "process_cpu_after": process_cpu_after,
              "system_cpu_before": system_cpu_before, "system_cpu_after": system_cpu_after,
              "cpu_cores": psutil.cpu_count(), "cpu_verification": verification}
    if not priority_ok:
        return {**result, "status": "partial",
                "reason": priority_error or "Efficiency Mode is on, but the priority was not lowered."}
    return {**result, "status": "completed",
            "message": "Efficiency Mode is on and verified (EcoQoS + BELOW_NORMAL priority). "
                       "The process keeps running; see cpu_verification for the measured effect."}


def disable_efficiency_mode(pid, expected_name):
    """Undo: hand power throttling back to Windows and restore NORMAL priority."""
    action = DISABLE_ACTION
    process, name, problem = _verified_target(action, pid, expected_name)
    if problem:
        return problem

    base = {"action": action, "pid": pid, "process": name, "execution_attempted": True}
    ok, error_text = _set_power_throttling(pid, False)
    if not ok:
        return {**base, "status": "failed", "reason": error_text}

    priority_error = ""
    try:
        if process.nice() == psutil.BELOW_NORMAL_PRIORITY_CLASS:
            process.nice(psutil.NORMAL_PRIORITY_CLASS)
        new_priority = process.nice()
    except psutil.Error as error:
        new_priority, priority_error = None, f"Priority could not be restored: {error}"

    throttled_now = _read_power_throttling(pid)
    base.update({"efficiency_mode": throttled_now,
                 "new_priority": str(new_priority) if new_priority is not None else None})
    if throttled_now is None:
        return {**base, "status": "unverified",
                "reason": "Windows did not report the Efficiency Mode state after the change."}
    if throttled_now:
        return {**base, "status": "failed", "reason": "Efficiency Mode is still on."}
    if priority_error or new_priority == psutil.BELOW_NORMAL_PRIORITY_CLASS:
        return {**base, "status": "partial",
                "reason": priority_error or "Efficiency Mode is off, but the priority is still low."}
    return {**base, "status": "completed",
            "message": "Efficiency Mode is off; Windows manages this process normally again."}
