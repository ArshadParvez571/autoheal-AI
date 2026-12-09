"""Read-only app details for the RAM investigation (what an app is and how it is used).

Adds, per application from analyze_high_ram:
- description / publisher : from the .exe version info (e.g. "Google Chrome", "Google LLC")
- visible_windows         : number of visible titled windows (titles are never kept)
- in_foreground           : whether the app owns the window the user is using now
- running_minutes         : since its oldest process started
- memory_mb               : resident memory of all its processes
- memory_trend            : "growing" / "not_growing" / "unknown", from saved process
                            samples of the last hour only

Nothing is changed on the PC. Exe paths are used only to read version info and are
never returned (they contain the Windows user name). Any detail that cannot be
read is None / "unknown"; it never makes the investigation fail.
"""
from __future__ import annotations

import logging
import time

logger = logging.getLogger(__name__)

_MB = 1024 * 1024
_TEXT_LIMIT = 80
TREND_MAX_AGE_HOURS = 1
_DEFAULT_CODEPAGE = (0x0409, 0x04B0)   # US English, Unicode


# ---- low-level Windows readers (mocked in tests) ---------------------------------

def _window_pids():
    """PIDs owning a visible titled top-level window (one entry per window)."""
    from monitoring.not_responding import _enumerate_windows
    return [pid for _hwnd, pid, _title, _hung in _enumerate_windows()]


def _foreground_pid():
    """PID owning the foreground window, or None."""
    import ctypes
    user32 = ctypes.windll.user32
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return None
    pid = ctypes.c_ulong()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return int(pid.value) or None


def _file_version_info(path):
    """{"FileDescription", "CompanyName"} read from an .exe's version resource."""
    import ctypes
    from ctypes import wintypes
    version = ctypes.windll.version
    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        return {}
    buffer = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, buffer):
        return {}
    pointer, length = ctypes.c_void_p(), wintypes.UINT()
    codepages = []
    if version.VerQueryValueW(buffer, "\\VarFileInfo\\Translation",
                              ctypes.byref(pointer), ctypes.byref(length)) and length.value >= 4:
        pair = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ushort))
        codepages.append((pair[0], pair[1]))
    codepages.append(_DEFAULT_CODEPAGE)
    found = {}
    for field in ("FileDescription", "CompanyName"):
        for language, codepage in codepages:
            key = f"\\StringFileInfo\\{language:04x}{codepage:04x}\\{field}"
            if version.VerQueryValueW(buffer, key, ctypes.byref(pointer),
                                      ctypes.byref(length)) and length.value:
                found[field] = ctypes.wstring_at(pointer.value, length.value)
                break
    return found


def _recent_samples(now):
    from monitoring import process_sampler
    return process_sampler.load_samples(max_age_hours=TREND_MAX_AGE_HOURS, now=now)


# ---- pure helpers ----------------------------------------------------------------

def _clean_text(value):
    if not isinstance(value, str):
        return None
    text = "".join(char for char in value if char.isprintable()).strip()
    return text[:_TEXT_LIMIT] or None


def _safe(reader, *args):
    try:
        return reader(*args)
    except Exception as error:  # read-only detail; never fail the investigation
        logger.debug("App detail reader %s failed: %s", getattr(reader, "__name__", reader), error)
        return None


def _trend_index(now):
    """({(pid, create_time)} sampled, {(pid, create_time): leak}) or None without samples."""
    from monitoring import process_sampler
    samples = _safe(_recent_samples, now)
    if not samples:
        return None
    sampled = set(process_sampler.series_by_instance(samples))
    leaks = {(leak["pid"], leak["create_time"]): leak
             for leak in process_sampler.find_memory_leaks(samples, now)}
    return sampled, leaks


def describe_apps(applications, details, *, now=None):
    """Return copies of ``applications`` with read-only identity and usage fields.

    ``details`` maps app name -> {"rss": bytes, "create_times": {pid: ct}, "exes": [paths]}
    as collected by analyze_high_ram (exe paths stay here and are not returned).
    """
    now = time.time() if now is None else now
    window_pids = _safe(_window_pids)
    foreground = _safe(_foreground_pid)
    trends = _trend_index(now)
    version_cache = {}
    described = []
    for app in applications or []:
        if not isinstance(app, dict):
            continue
        info = (details or {}).get(app.get("name")) or {}
        pids = {proc.get("pid") for proc in app.get("processes") or [] if isinstance(proc, dict)}
        item = dict(app)

        identity = {}
        for path in info.get("exes") or []:
            if path not in version_cache:
                version_cache[path] = _safe(_file_version_info, path) or {}
            if version_cache[path]:
                identity = version_cache[path]
                break
        item["description"] = _clean_text(identity.get("FileDescription"))
        item["publisher"] = _clean_text(identity.get("CompanyName"))

        item["visible_windows"] = (None if window_pids is None
                                   else sum(1 for pid in window_pids if pid in pids))
        item["in_foreground"] = None if foreground is None else foreground in pids

        rss = info.get("rss")
        item["memory_mb"] = round(rss / _MB, 1) if isinstance(rss, (int, float)) and rss > 0 else None
        starts = [ct for ct in (info.get("create_times") or {}).values()
                  if isinstance(ct, (int, float)) and 0 < ct <= now]
        item["running_minutes"] = int((now - min(starts)) / 60) if starts else None

        item["memory_trend"], item["growth_mb_per_hour"] = "unknown", None
        if trends is not None:
            sampled, leaks = trends
            instances = {(pid, ct) for pid, ct in (info.get("create_times") or {}).items()}
            growing = [leaks[key] for key in instances if key in leaks]
            if growing:
                item["memory_trend"] = "growing"
                item["growth_mb_per_hour"] = max(leak["growth_mb_per_hour"] for leak in growing)
            elif instances & sampled:
                item["memory_trend"] = "not_growing"
        described.append(item)
    return described
