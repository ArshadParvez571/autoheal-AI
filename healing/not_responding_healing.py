"""Repairs for "Not Responding" applications (exact-target approval required).

Two separate actions, each approved on its own:

1. ``close_not_responding_app``: asks every visible window of that one process
   to close (the normal close request). Nothing is force-ended.
2. ``end_not_responding_app``: ends that one process, like Task Manager's
   "End task". Offered only when the app is STILL not responding (re-checked
   right before acting). Unsaved work in that app is lost.

Both re-check the exact PID, its name, the protected/excluded lists and the
"Not Responding" state immediately before acting. Success means the process
actually exited; a sent close request alone is never reported as success.
Approval and the safety gate are enforced by ``execute_auto_repair``.
"""

import time

import psutil

from config import NOT_RESPONDING_CLOSE_WAIT_SECONDS
from monitoring import not_responding

WM_CLOSE = 0x0010
END_WAIT_SECONDS = 5


def _post_close(hwnd):
    import ctypes
    return ctypes.windll.user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)


def _windows_of(pid):
    return [hwnd for hwnd, window_pid, _title, _hung in not_responding._enumerate_windows()
            if window_pid == pid]


def _wait_for_exit(process, seconds):
    try:
        process.wait(timeout=seconds)
        return True
    except psutil.TimeoutExpired:
        return False
    except psutil.NoSuchProcess:
        return True


def _ram_percent():
    try:
        return psutil.virtual_memory().percent
    except Exception:
        return None


def _check_target(action, pid, expected_name):
    """Return (process, None) when the exact target may be acted on, else (None, result)."""
    def stop(status, reason):
        return None, {"status": status, "action": action, "pid": pid, "process": expected_name,
                      "execution_attempted": False, "reason": reason}

    if isinstance(pid, bool) or not isinstance(pid, int):
        return stop("blocked", "An exact process ID is required.")
    if not isinstance(expected_name, str) or not expected_name.strip():
        return stop("blocked", "An exact process name is required.")
    try:
        process = psutil.Process(pid)
        actual = process.name()
    except psutil.NoSuchProcess:
        return stop("skipped", "The app is no longer running; nothing was done.")
    except (psutil.Error, ValueError) as error:
        return stop("blocked", f"The process could not be checked ({type(error).__name__}).")
    if actual.lower() != expected_name.lower():
        return stop("blocked", "The process ID now belongs to a different program; nothing was done.")
    reason = not_responding.exclusion_reason(pid, actual)
    if reason:
        return stop("blocked", f"This process is never closed by AutoHeal ({reason}).")
    try:
        hung = not_responding.pid_is_not_responding(pid)
    except Exception as error:
        return stop("blocked", f"The Not Responding state could not be re-checked ({type(error).__name__}).")
    if not hung:
        return stop("skipped", f"{actual} is responding again; nothing was closed.")
    return process, None


def close_not_responding_app(pid, expected_name):
    action = "close_not_responding_app"
    process, problem = _check_target(action, pid, expected_name)
    if problem:
        return problem
    ram_before = _ram_percent()
    windows = _windows_of(pid)
    for hwnd in windows:
        _post_close(hwnd)
    exited = _wait_for_exit(process, NOT_RESPONDING_CLOSE_WAIT_SECONDS)
    result = {"action": action, "pid": pid, "process": expected_name,
              "execution_attempted": True, "close_requests_sent": len(windows),
              "ram_before": ram_before, "ram_after": _ram_percent() if exited else None}
    if exited:
        return {**result, "status": "completed",
                "verification": {"status": "verified", "process_exited": True},
                "message": f"{expected_name} closed after the close request."}
    try:
        still_hung = not_responding.pid_is_not_responding(pid)
    except Exception:
        still_hung = None
    if still_hung:
        reason = (f"{expected_name} is still not responding after "
                  f"{NOT_RESPONDING_CLOSE_WAIT_SECONDS} seconds. You can approve "
                  "'End Not Responding app' separately; unsaved work in it will be lost.")
    else:
        reason = (f"{expected_name} is responding again but did not close. It may be asking "
                  "you to save; check its window.")
    return {**result, "status": "partial",
            "verification": {"status": "not_verified", "process_exited": False,
                             "still_not_responding": still_hung},
            "force_end_available": still_hung is True, "reason": reason}


def end_not_responding_app(pid, expected_name):
    action = "end_not_responding_app"
    process, problem = _check_target(action, pid, expected_name)
    if problem:
        return problem
    ram_before = _ram_percent()
    try:
        process.terminate()          # this one process only, like "End task"
    except psutil.NoSuchProcess:
        pass
    except psutil.Error as error:
        return {"status": "failed", "action": action, "pid": pid, "process": expected_name,
                "execution_attempted": True,
                "reason": f"Windows refused to end the process ({type(error).__name__})."}
    exited = _wait_for_exit(process, END_WAIT_SECONDS)
    result = {"action": action, "pid": pid, "process": expected_name,
              "execution_attempted": True, "ram_before": ram_before,
              "ram_after": _ram_percent() if exited else None,
              "verification": {"status": "verified" if exited else "not_verified",
                               "process_exited": exited}}
    if exited:
        return {**result, "status": "completed",
                "message": f"{expected_name} was ended. Unsaved work in it was lost."}
    return {**result, "status": "failed",
            "reason": f"{expected_name} did not exit after being ended; check Task Manager."}
