"""Startup apps: list them, and turn one off or on again (reversible).

This uses the same switch as Task Manager's "Startup apps" page: the entry
itself (Run key value or Startup-folder shortcut) is never deleted or edited.
Windows reads a small flag under ...\\Explorer\\StartupApproved\\<source>
that says whether the entry should run at sign-in:

- first byte even (0x02) or no flag at all -> enabled
- first byte odd  (0x03) + the time it was turned off -> disabled

Safety:
- entries that run from the Windows folder, whose program location cannot be
  confirmed, or that match ``config.STARTUP_PROTECTED_WORDS`` are protected;
- machine-wide (HKLM) entries need administrator rights;
- the change is read back; a write without a confirmed read-back is not success;
- the running app is NOT closed. The RAM/CPU saving appears at the next
  sign-in, and the dashboard shows whether the app still starts.
"""

import os
import time

import psutil

import config


DISABLE_ACTION = "disable_startup_app"
ENABLE_ACTION = "enable_startup_app"

_RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN32_PATH = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
_APPROVED_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
_FOLDER_SUFFIX = os.path.join("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
_IGNORED_FOLDER_FILES = {"desktop.ini"}

ENABLED_VALUE = bytes([0x02]) + bytes(11)
_FILETIME_EPOCH_OFFSET = 11644473600            # seconds between 1601 and 1970


# ---- small OS wrappers (mocked in tests) -----------------------------------

def _hive(scope):
    import winreg
    return winreg.HKEY_CURRENT_USER if scope == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def _registry_values(scope, path):
    """Return [(name, data)] of string values in a key; [] if the key is missing."""
    import winreg
    values = []
    try:
        with winreg.OpenKey(_hive(scope), path, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            index = 0
            while True:
                try:
                    name, data, kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                if name and kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(data, str):
                    values.append((name, data))
    except FileNotFoundError:
        return []
    return values


def _registry_get_binary(scope, path, name):
    """Return the bytes of one REG_BINARY value, or None if it does not exist."""
    import winreg
    try:
        with winreg.OpenKey(_hive(scope), path, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            data, kind = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None
    return bytes(data) if kind == winreg.REG_BINARY and data is not None else None


def _registry_set_binary(scope, path, name, data):
    import winreg
    with winreg.CreateKeyEx(_hive(scope), path, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_BINARY, data)


def _folder_files(folder):
    try:
        return sorted(name for name in os.listdir(folder)
                      if os.path.isfile(os.path.join(folder, name)))
    except OSError:
        return []


def _is_admin():
    try:
        from healing.os_command import is_administrator
        return bool(is_administrator())
    except Exception:
        return False                             # fail closed


# ---- helpers ----------------------------------------------------------------

def _sources():
    """(scope, source, kind, location) for every place Windows starts apps from."""
    appdata = os.environ.get("APPDATA", "")
    programdata = os.environ.get("PROGRAMDATA", "")
    sources = [("HKCU", "Run", "registry", _RUN_PATH),
               ("HKLM", "Run", "registry", _RUN_PATH),
               ("HKLM", "Run32", "registry", _RUN32_PATH)]
    if appdata:
        sources.append(("HKCU", "StartupFolder", "folder", os.path.join(appdata, _FOLDER_SUFFIX)))
    if programdata:
        sources.append(("HKLM", "StartupFolder", "folder", os.path.join(programdata, _FOLDER_SUFFIX)))
    return sources


def executable_from_command(command):
    """Best-effort program path from a Run command line ('' if unknown)."""
    if not isinstance(command, str):
        return ""
    text = os.path.expandvars(command.strip())
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 1 else ""
    lowered = text.lower()
    index = lowered.find(".exe")
    if index != -1:
        return text[:index + 4]
    return text.split(" ", 1)[0] if text else ""


def is_enabled(flag):
    """None/missing flag -> enabled; odd first byte -> disabled."""
    if not flag:
        return True
    return flag[0] % 2 == 0


def disabled_value(now=None):
    seconds = time.time() if now is None else now
    filetime = int((seconds + _FILETIME_EPOCH_OFFSET) * 10_000_000)
    return bytes([0x03, 0, 0, 0]) + filetime.to_bytes(8, "little")


def protection_reason(name, command, executable, source_kind):
    words = tuple(getattr(config, "STARTUP_PROTECTED_WORDS", ()))
    haystack = f"{name} {command}".casefold()
    for word in words:
        if word.casefold() in haystack:
            return f"Protected startup entry (matches '{word}')."
    if source_kind == "registry":
        if not executable or not os.path.dirname(executable):
            return "The program location could not be confirmed."
        windows_dir = os.path.normcase(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or "")
        if windows_dir and os.path.normcase(os.path.abspath(executable)).startswith(windows_dir + os.sep):
            return "Runs from the Windows folder (Windows component)."
        base = os.path.basename(executable).lower()
        if base in {item.lower() for item in getattr(config, "PROTECTED_PROCESSES", ())}:
            return "Starts a protected Windows process."
    return ""


def _running_info(entry):
    """Which processes of this entry run now, and their RAM (MB)."""
    target_exe = os.path.normcase(os.path.abspath(entry["executable"])) if entry["executable"] else ""
    target_name = os.path.basename(entry["executable"]).lower() if entry["executable"] else ""
    folder_stem = os.path.splitext(entry["name"])[0].lower() if entry["source"] == "StartupFolder" else ""
    pids, rss = [], 0
    for process in psutil.process_iter(["pid", "name", "exe", "memory_info"]):
        info = process.info
        name = (info.get("name") or "").lower()
        exe = info.get("exe")
        if target_exe and exe:
            matched = os.path.normcase(os.path.abspath(exe)) == target_exe
        elif target_name:
            matched = name == target_name
        else:
            matched = bool(folder_stem) and os.path.splitext(name)[0] == folder_stem
        if matched:
            pids.append(info.get("pid"))
            memory = info.get("memory_info")
            rss += getattr(memory, "rss", 0) or 0
    return pids, round(rss / (1024 * 1024), 1)


def _entry_id(scope, source, name):
    return f"{scope}:{source}:{name}"


# ---- read-only listing --------------------------------------------------------

def list_startup_entries(include_running=True):
    """Read-only: every startup entry with its state and protection."""
    entries, errors = [], []
    for scope, source, kind, location in _sources():
        try:
            if kind == "registry":
                items = [(name, command) for name, command in _registry_values(scope, location)]
            else:
                items = [(name, os.path.join(location, name)) for name in _folder_files(location)
                         if name.lower() not in _IGNORED_FOLDER_FILES]
            for name, command in items:
                executable = executable_from_command(command) if kind == "registry" else command
                flag = _registry_get_binary(scope, f"{_APPROVED_PATH}\\{source}", name)
                entry = {
                    "entry_id": _entry_id(scope, source, name),
                    "name": name, "scope": scope, "source": source,
                    "command": command, "executable": executable,
                    "enabled": is_enabled(flag),
                    "requires_admin": scope == "HKLM",
                    "protected_reason": protection_reason(name, command, executable, kind),
                }
                entry["protected"] = bool(entry["protected_reason"])
                if include_running:
                    try:
                        entry["running_pids"], entry["ram_mb"] = _running_info(entry)
                    except Exception:
                        entry["running_pids"], entry["ram_mb"] = None, None
                entries.append(entry)
        except Exception as error:
            errors.append(f"{scope} {source}: {error}")
    return {"entries": entries, "errors": errors}


def find_entry(entry_id):
    if not isinstance(entry_id, str) or not entry_id:
        return None
    for entry in list_startup_entries()["entries"]:
        if entry["entry_id"] == entry_id:
            return entry
    return None


# ---- repairs -----------------------------------------------------------------

def _set_startup_state(entry_id, enable):
    action = ENABLE_ACTION if enable else DISABLE_ACTION
    blocked = {"status": "blocked", "action": action, "entry_id": entry_id,
               "execution_attempted": False}
    if getattr(config, "STARTUP_APP_MANAGEMENT_ENABLED", False) is not True:
        return {**blocked, "reason": "Startup app management is disabled in config.py."}
    entry = find_entry(entry_id)
    if entry is None:
        return {**blocked, "status": "stale_target",
                "reason": "This startup entry no longer exists."}
    if entry["protected"]:
        return {**blocked, "reason": entry["protected_reason"]}
    if entry["requires_admin"] and not _is_admin():
        return {**blocked, "reason": "This machine-wide startup entry needs AutoHeal to run as administrator."}

    base = {"action": action, "entry_id": entry_id, "name": entry["name"],
            "executable": entry["executable"], "running_pids": entry.get("running_pids"),
            "ram_mb_now": entry.get("ram_mb"), "was_enabled": entry["enabled"]}
    if entry["enabled"] == enable:
        return {**base, "status": "already_at_target", "execution_attempted": False,
                "message": f"Startup entry is already {'on' if enable else 'off'}; nothing was changed."}

    flag_path = f"{_APPROVED_PATH}\\{entry['source']}"
    previous = _registry_get_binary(entry["scope"], flag_path, entry["name"])
    new_value = ENABLED_VALUE if enable else disabled_value()
    base.update({"previous_value_hex": previous.hex() if previous else None,
                 "undo_action": DISABLE_ACTION if enable else ENABLE_ACTION})
    try:
        _registry_set_binary(entry["scope"], flag_path, entry["name"], new_value)
    except Exception as error:
        return {**base, "status": "failed", "execution_attempted": True,
                "reason": f"The startup setting could not be changed: {error}"}

    # Read back: the write returning is not proof.
    try:
        after = _registry_get_binary(entry["scope"], flag_path, entry["name"])
    except Exception:
        after = None
    if after is None:
        return {**base, "status": "unverified", "execution_attempted": True,
                "reason": "The new startup setting could not be read back."}
    if is_enabled(after) != enable:
        return {**base, "status": "failed", "execution_attempted": True,
                "reason": "Windows still reports the old startup setting."}

    if enable:
        effect = "The app will start again at the next sign-in."
    elif entry.get("running_pids"):
        effect = (f"It will no longer start at sign-in. It is running now "
                  f"({entry.get('ram_mb')} MB RAM) and keeps running until you close it or restart; "
                  "the saving shows at the next sign-in.")
    else:
        effect = "It will no longer start at sign-in."
    return {**base, "status": "completed", "execution_attempted": True,
            "enabled": enable, "effect_measured": False,
            "estimated_ram_mb_next_sign_in": None if enable else entry.get("ram_mb"),
            "message": f"Startup entry turned {'on' if enable else 'off'} and verified. {effect}"}


def disable_startup_app(entry_id):
    return _set_startup_state(entry_id, enable=False)


def enable_startup_app(entry_id):
    return _set_startup_state(entry_id, enable=True)
