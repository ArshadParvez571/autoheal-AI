"""Read-only detection of "Not Responding" applications.

Uses the same signal as Windows itself: ``IsHungAppWindow`` on visible, titled
top-level windows. An app counts only if the SAME window is still hung on a
second check a few seconds later, so a brief stall is never reported.

Nothing here closes, changes or signals any process or window.
"""

import os
import time

import psutil

from config import PROTECTED_PROCESSES

CONFIRM_SECONDS = 3
TITLE_LIMIT = 80
# Explorer is the Windows shell (taskbar, desktop); it gets its own dedicated
# repair later and is never offered by the generic Not Responding repair.
EXCLUDED_PROCESSES = frozenset({"explorer.exe"})


def _enumerate_windows():
    """Visible titled top-level windows as (hwnd, pid, title, is_hung). Windows only."""
    import ctypes
    user32 = ctypes.windll.user32
    found = []
    callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def collect(hwnd, _):
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buffer = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buffer, length + 1)
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        found.append((int(hwnd or 0), int(pid.value), buffer.value, bool(user32.IsHungAppWindow(hwnd))))
        return True

    user32.EnumWindows(callback_type(collect), 0)
    return found


def _hung_windows():
    """{hwnd: (pid, title)} for windows Windows currently reports as hung."""
    return {hwnd: (pid, title) for hwnd, pid, title, hung in _enumerate_windows() if hung}


def _process_name(pid):
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, ValueError):
        return None


def exclusion_reason(pid, name):
    """Why this process may never be offered for the Not Responding repair (None if allowed)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
        return "system process"
    if pid == os.getpid():
        return "AutoHeal itself"
    lowered = str(name or "").lower()
    if not lowered:
        return "process name unavailable"
    if lowered in {item.lower() for item in PROTECTED_PROCESSES}:
        return "protected Windows process"
    if lowered in EXCLUDED_PROCESSES:
        return "Windows Explorer (needs its own repair)"
    return None


def pid_is_not_responding(pid):
    """Fresh single check: does this PID have a hung window right now?"""
    return any(window_pid == pid for window_pid, _title in _hung_windows().values())


def find_not_responding_apps(confirm_seconds=CONFIRM_SECONDS):
    """Return apps whose window stayed hung across two checks. Read-only."""
    try:
        first = _hung_windows()
        if first:
            time.sleep(confirm_seconds)
            second = _hung_windows()
        else:
            second = {}
    except Exception as error:
        return {"status": "unavailable", "apps": [], "excluded": [],
                "reason": f"Window check failed ({type(error).__name__})."}

    # Same window, same process, hung both times (the title may change meanwhile).
    confirmed = {hwnd: info for hwnd, info in first.items()
                 if hwnd in second and second[hwnd][0] == info[0]}
    apps, excluded = {}, []
    for hwnd, (pid, title) in confirmed.items():
        if pid in apps:
            apps[pid]["hung_windows"] += 1
            continue
        name = _process_name(pid)
        reason = exclusion_reason(pid, name)
        if reason:
            excluded.append({"pid": pid, "name": name, "reason": reason})
            continue
        apps[pid] = {"pid": pid, "name": name, "window_title": str(title)[:TITLE_LIMIT],
                     "hung_windows": 1}
    return {"status": "completed", "apps": sorted(apps.values(), key=lambda item: item["pid"]),
            "excluded": excluded, "confirm_seconds": confirm_seconds if first else 0,
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S")}
