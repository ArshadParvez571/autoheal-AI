"""Read-only detection of common Windows pending-restart indicators."""

import platform

try:
    import winreg
except ImportError:  # Non-Windows Python builds do not provide winreg.
    winreg = None


_INDICATORS = (
    ("Windows Update", winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", None),
    ("Component Based Servicing", winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", None),
    ("Pending file rename operations", winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations"),
    ("Update Orchestrator", winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Orchestrator\RebootRequired", None),
)


def _read_indicator(root, path, value_name):
    """Return the indicator's value, or None if its key/value is absent."""
    if winreg is None:
        raise OSError("The Windows registry API is unavailable.")
    with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
        if value_name is None:
            return True
        value, _ = winreg.QueryValueEx(key, value_name)
        return value if value else None


def get_restart_status():
    """Return pending restart state, evidence, and any query errors."""
    reasons = []
    details = []
    errors = []
    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        is_windows = False
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")

    if not is_windows:
        errors.append("Pending restart detection is supported only on Windows.")
        return {"restart_required": False, "reasons": reasons,
                "details": details, "errors": errors}
    if winreg is None:
        errors.append("The Windows registry API (winreg) is unavailable.")
        return {"restart_required": False, "reasons": reasons,
                "details": details, "errors": errors}

    for reason, root, path, value_name in _INDICATORS:
        try:
            value = _read_indicator(root, path, value_name)
            if value:
                reasons.append(reason)
                if value_name:
                    details.append({"reason": reason, "value_name": value_name,
                                    "value": value})
                else:
                    details.append({"reason": reason, "registry_path": path,
                                    "pending": True})
        except FileNotFoundError:
            # An absent key/value means this particular indicator is not set.
            continue
        except PermissionError:
            errors.append(f"Permission denied reading registry indicator: {reason}.")
        except OSError as error:
            if getattr(error, "winerror", None) == 2:
                continue
            errors.append(f"Could not read registry indicator {reason}: {type(error).__name__}: {error}")
        except Exception as error:
            errors.append(f"Could not read registry indicator {reason}: {type(error).__name__}: {error}")

    return {"restart_required": bool(reasons), "reasons": reasons,
            "details": details, "errors": errors}


get_pending_restart_status = get_restart_status
check_pending_restart = get_restart_status
