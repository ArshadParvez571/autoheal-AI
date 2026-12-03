"""Read-only Windows service failure-action configuration queries."""

import platform
import re
import subprocess

from monitoring.os_services import WINDOWS_SERVICES


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_ACTION_RE = re.compile(
    r"^\s*(?:FAILURE_ACTIONS\s*:\s*)?(RESTART|RUN PROCESS|REBOOT|NONE)(?:\s+--\s+Delay\s*=\s*(\d+)\s+milliseconds)?",
    re.IGNORECASE | re.MULTILINE,
)


def _parse_failure_actions(output):
    actions = []
    for match in _ACTION_RE.finditer(str(output or "")):
        kind = match.group(1).upper()
        if kind == "NONE":
            continue
        actions.append({"type": kind.lower().replace(" ", "_"),
                        "delay_ms": int(match.group(2)) if match.group(2) else None})
    reset_match = re.search(r"RESET_PERIOD\s*\(in seconds\)\s*:\s*(\d+)",
                            str(output or ""), re.IGNORECASE)
    has_section = bool(re.search(r"FAILURE_ACTIONS\s*:", str(output or ""), re.IGNORECASE))
    return {
        "actions": actions,
        "has_actions": bool(actions) if has_section else None,
        "reset_period_seconds": int(reset_match.group(1)) if reset_match else None,
    }


def get_service_recovery_configuration(service_names=None):
    """Read recovery action settings with ``sc.exe qfailure``; never changes them."""
    names = tuple(service_names or (item[0] for item in WINDOWS_SERVICES))
    configurations = {}
    errors = []
    try:
        if platform.system().lower() != "windows":
            return {"services": configurations,
                    "errors": ["Service recovery configuration is supported only on Windows."]}
    except Exception as error:
        return {"services": configurations,
                "errors": [f"Could not determine platform: {type(error).__name__}: {error}"]}

    allowed_names = {item[0] for item in WINDOWS_SERVICES}
    for name in names:
        if name not in allowed_names:
            errors.append(f"Skipped unrecognized service recovery target: {name}.")
            continue
        try:
            completed = subprocess.run(
                ["sc.exe", "qfailure", name], capture_output=True, text=True,
                errors="replace", timeout=5, creationflags=_CREATE_NO_WINDOW,
                check=False,
            )
            if completed.returncode != 0:
                detail = (completed.stderr or completed.stdout or "Service query failed.").strip()
                configurations[name] = {"status": "unavailable", "actions": [],
                                        "has_actions": None, "error": detail[:300]}
                errors.append(f"{name}: recovery configuration unavailable: {detail[:250]}")
                continue
            parsed = _parse_failure_actions(completed.stdout)
            configurations[name] = {"status": "available", **parsed}
        except subprocess.TimeoutExpired:
            configurations[name] = {"status": "unavailable", "actions": [],
                                    "has_actions": None, "error": "Query timed out."}
            errors.append(f"{name}: recovery configuration query timed out.")
        except PermissionError:
            configurations[name] = {"status": "unavailable", "actions": [],
                                    "has_actions": None, "error": "Permission denied."}
            errors.append(f"{name}: recovery configuration permission denied.")
        except Exception as error:
            configurations[name] = {"status": "unavailable", "actions": [],
                                    "has_actions": None,
                                    "error": f"{type(error).__name__}: {error}"[:300]}
            errors.append(f"{name}: recovery configuration query failed ({type(error).__name__}).")
    return {"services": configurations, "errors": errors}

