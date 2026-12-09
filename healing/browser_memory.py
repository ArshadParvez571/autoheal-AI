"""Browser memory: what each browser uses, and documented settings that cut it.

What is possible WITHOUT a browser extension:
- measure each browser's processes (tabs/renderers, extensions, GPU) and RAM;
- see whether a browser keeps running in the background with no window open;
- apply documented per-user browser policies (HKCU\\Software\\Policies):
  * ``BackgroundModeEnabled`` = 0 (Chrome, Edge, Brave): the browser fully exits
    when its last window closes instead of staying in memory;
  * ``StartupBoostEnabled`` = 0 (Edge): Edge is not preloaded at sign-in;
  * ``SleepingTabsEnabled`` = 1 (Edge): inactive tabs are put to sleep.

What is NOT possible: closing or sleeping individual tabs from outside the
browser. AutoHeal says so instead of pretending.

Safety and honesty:
- a value that already exists (set by you or your organization) is never
  changed; a machine-wide (HKLM) policy is never touched;
- every value AutoHeal creates is recorded, and the undo removes only those
  (and only while they still hold AutoHeal's value);
- settings apply the next time the browser starts; while any policy is set the
  browser shows "Managed by your organization" in its menu.
"""

import json
import os

import psutil

import config


APPLY_ACTION = "apply_browser_memory_settings"
UNDO_ACTION = "undo_browser_memory_settings"
RECORD_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "logs", "browser_policy_changes.json")

BROWSERS = {
    "chrome": {"label": "Google Chrome", "process": "chrome.exe",
               "policy": r"Software\Policies\Google\Chrome",
               "settings": {"BackgroundModeEnabled": 0}},
    "edge": {"label": "Microsoft Edge", "process": "msedge.exe",
             "policy": r"Software\Policies\Microsoft\Edge",
             "settings": {"BackgroundModeEnabled": 0, "StartupBoostEnabled": 0, "SleepingTabsEnabled": 1}},
    "brave": {"label": "Brave", "process": "brave.exe",
              "policy": r"Software\Policies\BraveSoftware\Brave",
              "settings": {"BackgroundModeEnabled": 0}},
    "firefox": {"label": "Mozilla Firefox", "process": "firefox.exe", "policy": None, "settings": {}},
    "opera": {"label": "Opera", "process": "opera.exe", "policy": None, "settings": {}},
}
SETTING_TEXT = {
    "BackgroundModeEnabled": "Exit fully when the last window closes",
    "StartupBoostEnabled": "Do not preload Edge at sign-in",
    "SleepingTabsEnabled": "Put inactive tabs to sleep",
}


# ---- registry wrappers (mocked in tests) -----------------------------------------

def _get_value(scope, path, name):
    import winreg
    hive = winreg.HKEY_CURRENT_USER if scope == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    try:
        with winreg.OpenKey(hive, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _set_dword(path, name, value):
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def _delete_value(path, name):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.DeleteValue(key, name)


def _windowed_pids():
    try:
        from monitoring.not_responding import _enumerate_windows
        return {pid for _hwnd, pid, _title, _hung in _enumerate_windows()}
    except Exception:
        return set()


# ---- change record (which values AutoHeal created) ------------------------------------

def _load_record():
    try:
        with open(RECORD_PATH, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_record(record):
    os.makedirs(os.path.dirname(RECORD_PATH), exist_ok=True)
    with open(RECORD_PATH, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)


# ---- read-only inventory -------------------------------------------------------------

def _process_kind(cmdline):
    text = " ".join(cmdline or [])
    if "--extension-process" in text:
        return "extension"
    if "--type=renderer" in text:
        return "tab"
    if "--type=gpu-process" in text:
        return "gpu"
    if "--type=" in text or "-contentproc" in text:
        return "helper"
    return "main"


def settings_state(key):
    """{setting: {"current", "wanted", "machine"}} for one browser."""
    browser = BROWSERS[key]
    state = {}
    for name, wanted in browser["settings"].items():
        state[name] = {"current": _get_value("HKCU", browser["policy"], name), "wanted": wanted,
                       "machine": _get_value("HKLM", browser["policy"], name)}
    return state


def list_browser_memory():
    """Read-only: every running browser's RAM, process kinds and background state."""
    windowed = _windowed_pids()
    by_name = {browser["process"]: key for key, browser in BROWSERS.items()}
    usage = {}
    for process in psutil.process_iter(["pid", "name", "memory_info"]):
        key = by_name.get((process.info.get("name") or "").lower())
        if not key:
            continue
        try:
            kind = _process_kind(process.cmdline())
        except psutil.Error:
            kind = "helper"
        entry = usage.setdefault(key, {"pids": [], "rss": 0, "kinds": {}})
        entry["pids"].append(process.info.get("pid"))
        entry["rss"] += getattr(process.info.get("memory_info"), "rss", 0) or 0
        entry["kinds"][kind] = entry["kinds"].get(kind, 0) + 1
    rows = []
    for key, browser in BROWSERS.items():
        entry = usage.get(key)
        state = settings_state(key) if browser["settings"] else {}
        rows.append({
            "key": key, "label": browser["label"], "running": bool(entry),
            "processes": len(entry["pids"]) if entry else 0,
            "tabs": entry["kinds"].get("tab", 0) if entry else 0,
            "extensions": entry["kinds"].get("extension", 0) if entry else 0,
            "ram_mb": round(entry["rss"] / (1024 * 1024), 1) if entry else 0.0,
            "background_only": bool(entry) and not any(pid in windowed for pid in entry["pids"]),
            "settings_supported": bool(browser["settings"]),
            "settings": state,
            "settings_applied": bool(state) and all(item["current"] == item["wanted"]
                                                    or item["machine"] is not None for item in state.values()),
        })
    rows.sort(key=lambda row: row["ram_mb"], reverse=True)
    return {"status": "completed", "browsers": rows}


# ---- repairs ---------------------------------------------------------------------------

def _blocked(action, key, reason, status="blocked"):
    return {"status": status, "action": action, "browser": key, "execution_attempted": False, "reason": reason}


def _check(action, key):
    if getattr(config, "BROWSER_MEMORY_SETTINGS_ENABLED", False) is not True:
        return _blocked(action, key, "Browser memory settings are disabled in config.py.")
    if key not in BROWSERS or not BROWSERS[key]["settings"]:
        return _blocked(action, key, "AutoHeal has no documented memory settings for this browser.")
    return None


def apply_browser_memory_settings(key):
    """Create the missing memory-saving policy values for one browser (per user)."""
    problem = _check(APPLY_ACTION, key)
    if problem:
        return problem
    browser = BROWSERS[key]
    state = settings_state(key)
    to_create = [name for name, item in state.items() if item["current"] is None and item["machine"] is None]
    left_alone = {name: item for name, item in state.items()
                  if (item["current"] is not None and item["current"] != item["wanted"])
                  or item["machine"] is not None}
    base = {"action": APPLY_ACTION, "browser": key, "label": browser["label"],
            "settings_before": state, "undo_action": UNDO_ACTION,
            "left_alone": sorted(left_alone)}
    if not to_create:
        status = "already_at_target" if not left_alone else "skipped"
        return {**base, "status": status, "execution_attempted": False,
                "reason": "Nothing to change: the settings are already set"
                          + (" (some by you or your organization; those are left alone)." if left_alone else ".")}
    created, errors = [], []
    for name in to_create:
        try:
            _set_dword(browser["policy"], name, state[name]["wanted"])
            created.append(name)
        except OSError as error:
            errors.append(f"{name}: {error}")
    if created:
        record = _load_record()
        record[key] = sorted(set(record.get(key, [])) | set(created))
        try:
            _save_record(record)
        except OSError as error:
            errors.append(f"change record: {error}")
    after = settings_state(key)
    confirmed = [name for name in created if after[name]["current"] == after[name]["wanted"]]
    base.update({"execution_attempted": True, "created": created, "confirmed": confirmed,
                 "settings_after": after, "effect_measured": False, "errors": errors})
    if not confirmed:
        return {**base, "status": "failed", "reason": "No setting could be confirmed. " + "; ".join(errors)}
    names = ", ".join(SETTING_TEXT.get(name, name).lower() for name in confirmed)
    note = (f" {browser['label']} takes these settings the next time it starts; close it fully to free "
            "its memory now. Its menu will show 'Managed by your organization' while they are set.")
    if len(confirmed) < len(to_create) or left_alone or errors:
        return {**base, "status": "partial",
                "reason": f"Set: {names}. Not changed: {', '.join(sorted(set(to_create) - set(confirmed)) + sorted(left_alone)) or 'none'}."
                          + note}
    return {**base, "status": "completed", "message": f"Set and verified: {names}." + note}


def undo_browser_memory_settings(key):
    """Remove only the values AutoHeal created, and only if they still hold its value."""
    problem = _check(UNDO_ACTION, key)
    if problem:
        return problem
    browser = BROWSERS[key]
    record = _load_record()
    ours = [name for name in record.get(key, []) if name in browser["settings"]]
    if not ours:
        return _blocked(UNDO_ACTION, key, "AutoHeal has not changed any setting for this browser.", "skipped")
    removed, kept, errors = [], [], []
    for name in ours:
        if _get_value("HKCU", browser["policy"], name) != browser["settings"][name]:
            kept.append(name)                         # changed by someone else since: leave it
            continue
        try:
            _delete_value(browser["policy"], name)
            removed.append(name)
        except OSError as error:
            errors.append(f"{name}: {error}")
    still_there = [name for name in removed if _get_value("HKCU", browser["policy"], name) is not None]
    gone = [name for name in removed if name not in still_there]
    remaining = sorted(set(ours) - set(gone))
    record[key] = remaining
    if not remaining:
        record.pop(key, None)
    try:
        _save_record(record)
    except OSError as error:
        errors.append(f"change record: {error}")
    base = {"action": UNDO_ACTION, "browser": key, "label": browser["label"], "execution_attempted": True,
            "removed": gone, "left_alone": kept, "errors": errors + [f"{n}: still present" for n in still_there]}
    if not gone:
        return {**base, "status": "failed", "reason": "No setting could be removed."}
    if kept or still_there or errors:
        return {**base, "status": "partial",
                "reason": f"Removed {', '.join(gone)}; left {', '.join(kept + still_there)} unchanged."}
    return {**base, "status": "completed",
            "message": f"AutoHeal's {browser['label']} settings were removed; the browser's own defaults "
                       "apply from its next start."}
