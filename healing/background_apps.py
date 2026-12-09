"""Background apps: Windows' per-app "Background app permission" for Store apps.

Store (packaged) apps such as Phone Link, Weather or Teams may keep working in
the background. Windows stores the per-user choice under
HKCU\\...\\BackgroundAccessApplications\\<PackageFamilyName>:

- ``Disabled`` = 1 and ``DisabledByUser`` = 1  -> "Never" (this repair)
- neither value                                 -> Windows default ("Power optimized")

``disable_background_app`` sets "Never"; ``allow_background_app`` removes the
two values again, so Windows goes back to its default. Only the current user's
setting changes (no administrator rights needed); nothing is uninstalled and no
process is ended. Windows stops the app's background work when it next
suspends it, so the dashboard shows whether its processes still run.

Desktop (non-Store) tray apps are only LISTED here: they have no permission
switch, and closing a windowless app would mean force-ending it, which
AutoHeal does not do. Turn them off at sign-in with the Startup apps repair.
"""

import os
import re

import psutil

import config


DISABLE_ACTION = "disable_background_app"
ALLOW_ACTION = "allow_background_app"
KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"
_VALUES = ("Disabled", "DisabledByUser")
_PFN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,99}_[a-z0-9]{13}$")
_WINDOWSAPPS = os.sep + "windowsapps" + os.sep


# ---- registry wrappers (mocked in tests) -------------------------------------

def _registry_apps():
    """{package family name: {value: data}} under the BackgroundAccessApplications key."""
    import winreg
    apps = {}
    try:
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY_PATH)
    except FileNotFoundError:
        return apps
    with root:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            values = {}
            try:
                with winreg.OpenKey(root, name) as key:
                    position = 0
                    while True:
                        try:
                            value_name, data, _kind = winreg.EnumValue(key, position)
                        except OSError:
                            break
                        position += 1
                        values[value_name] = data
            except OSError:
                continue
            apps[name] = values
    return apps


def _read_values(family):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{KEY_PATH}\\{family}") as key:
            values = {}
            for name in _VALUES:
                try:
                    values[name] = winreg.QueryValueEx(key, name)[0]
                except FileNotFoundError:
                    pass
            return values
    except FileNotFoundError:
        return {}


def _write_never(family):
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, f"{KEY_PATH}\\{family}", 0,
                            winreg.KEY_SET_VALUE) as key:
        for name in _VALUES:
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 1)


def _remove_values(family):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{KEY_PATH}\\{family}", 0,
                            winreg.KEY_SET_VALUE) as key:
            for name in _VALUES:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
    except FileNotFoundError:
        pass


# ---- helpers -----------------------------------------------------------------------

def valid_family_name(value):
    return isinstance(value, str) and bool(_PFN.match(value))


def is_disabled(values):
    return values.get("Disabled") == 1 or values.get("DisabledByUser") == 1


def protection_reason(family):
    words = tuple(getattr(config, "BACKGROUND_APP_PROTECTED_WORDS", ()))
    lowered = family.casefold()
    for word in words:
        if word.casefold() in lowered:
            return f"Protected Windows component or framework (matches '{word}')."
    return ""


def family_from_exe(exe):
    """Package family name for a process running from ...\\WindowsApps\\<full name>\\..."""
    if not isinstance(exe, str):
        return None
    lowered = os.path.normcase(exe)
    index = lowered.find(_WINDOWSAPPS)
    if index == -1:
        return None
    folder = exe[index + len(_WINDOWSAPPS):].split(os.sep, 1)[0]
    parts = folder.split("_")
    if len(parts) < 3:
        return None
    family = f"{parts[0]}_{parts[-1]}"
    return family if valid_family_name(family) else None


def _running_by_family():
    running = {}
    for process in psutil.process_iter(["pid", "name", "exe", "memory_info"]):
        family = family_from_exe(process.info.get("exe"))
        if not family:
            continue
        entry = running.setdefault(family, {"pids": [], "names": set(), "rss": 0})
        entry["pids"].append(process.info.get("pid"))
        entry["names"].add(process.info.get("name") or "")
        entry["rss"] += getattr(process.info.get("memory_info"), "rss", 0) or 0
    return running


def _windowed_pids():
    try:
        from monitoring.not_responding import _enumerate_windows
        return {pid for _hwnd, pid, _title, _hung in _enumerate_windows()}
    except Exception:
        return set()


def list_background_apps():
    """Read-only: Store apps with their background permission and what runs now."""
    try:
        registry = _registry_apps()
    except Exception as error:
        return {"status": "failed", "apps": [], "desktop_background": [],
                "reason": f"Background app settings could not be read: {error}"}
    running = _running_by_family()
    windowed = _windowed_pids()
    apps = []
    for family in sorted(set(registry) | set(running), key=str.casefold):
        if not valid_family_name(family):
            continue
        live = running.get(family, {"pids": [], "names": set(), "rss": 0})
        reason = protection_reason(family)
        apps.append({"family": family, "name": family.split("_")[0],
                     "background_allowed": not is_disabled(registry.get(family, {})),
                     "running_pids": live["pids"], "processes": sorted(live["names"]),
                     "ram_mb": round(live["rss"] / (1024 * 1024), 1),
                     "has_window": any(pid in windowed for pid in live["pids"]),
                     "protected": bool(reason), "protected_reason": reason})
    apps.sort(key=lambda app: app["ram_mb"], reverse=True)
    return {"status": "completed", "apps": apps,
            "desktop_background": list_desktop_background_processes(windowed)}


def list_desktop_background_processes(windowed=None, limit=10):
    """Read-only: the user's non-Store apps that run without any window (tray apps)."""
    windowed = _windowed_pids() if windowed is None else windowed
    protected = {name.lower() for name in getattr(config, "PROTECTED_PROCESSES", ())}
    windows_dir = os.path.normcase(os.environ.get("SystemRoot") or r"C:\Windows")
    try:
        user = psutil.Process(os.getpid()).username()
    except psutil.Error:
        return []
    rows = []
    for process in psutil.process_iter(["pid", "name", "exe", "username", "memory_info"]):
        info = process.info
        exe, name, pid = info.get("exe"), info.get("name") or "", info.get("pid")
        if (not exe or info.get("username") != user or pid in windowed or pid == os.getpid()
                or name.lower() in protected or family_from_exe(exe)
                or os.path.normcase(exe).startswith(windows_dir + os.sep)):
            continue
        rows.append({"pid": pid, "name": name, "executable": exe,
                     "ram_mb": round((getattr(info.get("memory_info"), "rss", 0) or 0) / (1024 * 1024), 1)})
    rows.sort(key=lambda row: row["ram_mb"], reverse=True)
    return rows[:limit]


# ---- repairs ---------------------------------------------------------------------------

def _change(family, allow):
    action = ALLOW_ACTION if allow else DISABLE_ACTION
    blocked = {"status": "blocked", "action": action, "family": family, "execution_attempted": False}
    if getattr(config, "BACKGROUND_APP_MANAGEMENT_ENABLED", False) is not True:
        return {**blocked, "reason": "Background app management is disabled in config.py."}
    if not valid_family_name(family):
        return {**blocked, "reason": "Invalid app package name."}
    reason = protection_reason(family)
    if reason:
        return {**blocked, "reason": reason}
    listing = list_background_apps()
    app = next((item for item in listing.get("apps", []) if item["family"] == family), None)
    if app is None:
        return {**blocked, "status": "stale_target", "reason": "This app is no longer installed or listed."}

    before = _read_values(family)
    base = {"action": action, "family": family, "name": app["name"],
            "previous_values": before, "running_pids": app["running_pids"], "ram_mb_now": app["ram_mb"],
            "undo_action": DISABLE_ACTION if allow else ALLOW_ACTION}
    if is_disabled(before) == (not allow):
        return {**base, "status": "already_at_target", "execution_attempted": False,
                "message": "The background permission is already set that way; nothing was changed."}
    try:
        _remove_values(family) if allow else _write_never(family)
    except Exception as error:
        return {**base, "status": "failed", "execution_attempted": True,
                "reason": f"The setting could not be changed: {error}"}
    after = _read_values(family)
    if is_disabled(after) == allow:
        return {**base, "status": "failed", "execution_attempted": True, "values_after": after,
                "reason": "Windows still reports the old background permission."}
    if allow:
        message = "Background activity is allowed again (Windows default)."
    elif app["running_pids"]:
        message = (f"Background activity is off. {app['name']} has {len(app['running_pids'])} process(es) "
                   f"using {app['ram_mb']} MB now; Windows stops its background work when it next "
                   "suspends it. Re-check the list to see whether they stopped.")
    else:
        message = "Background activity is off; it will not run in the background."
    return {**base, "status": "completed", "execution_attempted": True, "values_after": after,
            "background_allowed": allow, "effect_measured": False, "message": message}


def disable_background_app(family):
    return _change(family, allow=False)


def allow_background_app(family):
    return _change(family, allow=True)
