"""Read-only status checks for selected Windows services."""

import platform

import psutil


# Windows service names are stable identifiers; friendly display names come
# from the service manager where available. Most listed services are optional,
# trigger-started, or intentionally disabled on some PCs.
WINDOWS_SERVICES = (
    ("wuauserv", "Windows Update", False),
    ("WinDefend", "Microsoft Defender Antivirus Service", False),
    ("MpsSvc", "Windows Defender Firewall", False),
    ("Dhcp", "DHCP Client", False),
    ("Dnscache", "DNS Client", False),
    ("Audiosrv", "Windows Audio", False),
    ("BITS", "Background Intelligent Transfer Service", False),
    ("EventLog", "Windows Event Log", True),
    ("RpcSs", "Remote Procedure Call (RPC)", True),
    ("DcomLaunch", "DCOM Server Process Launcher", True),
    ("Winmgmt", "Windows Management Instrumentation", False),
    ("W32Time", "Windows Time", False),
)

_RECOGNIZED_STATES = {
    "running", "stopped", "paused", "start_pending", "stop_pending",
    "continue_pending", "pause_pending",
}


def _display_status(value):
    value = str(value or "unknown").strip()
    labels = {
        "start_pending": "Start Pending",
        "stop_pending": "Stop Pending",
        "continue_pending": "Continue Pending",
        "pause_pending": "Pause Pending",
    }
    return labels.get(value.lower(), value.replace("_", " ").title())


def _service_health(status, start_type, required):
    """Return True/False only when policy can judge the service state."""
    state = str(status or "").lower()
    start_mode = str(start_type or "").lower().replace("_", " ")
    if state == "running":
        return True
    if state == "stopped":
        # Demand-start services are often stopped normally. A configured
        # automatic start, or a service explicitly required by policy, should
        # normally be running unless the service is disabled.
        if "disabled" in start_mode:
            return True
        if required or start_mode in {"automatic", "delayed automatic", "boot", "system"}:
            return False
        if start_mode in {"manual", "demand", "trigger start", "manual (trigger start)"}:
            return True
        return None
    return None


def get_windows_services_status():
    """Return status for selected Windows services without changing them.

    Each service is queried independently so a missing service or a
    per-service permission error does not prevent the remaining checks.
    Unsupported platforms and unavailable psutil Windows APIs are reported in
    ``errors``. This function never invokes service control operations.
    """
    services = []
    errors = []

    try:
        current_platform = platform.system().lower()
    except Exception as error:
        errors.append(f"Could not determine the current platform: {type(error).__name__}: {error}")
        current_platform = None

    if current_platform != "windows":
        errors.append("Windows service monitoring is supported only on Windows.")
        return {
            "services": services,
            "summary": {"running": 0, "stopped": 0, "unhealthy": 0,
                        "unrecognized": 0, "missing": 0},
            "errors": errors,
        }

    query_service = getattr(psutil, "win_service_get", None)
    if query_service is None:
        errors.append("The installed psutil version does not provide Windows service queries.")
        return {
            "services": services,
            "summary": {"running": 0, "stopped": 0, "unhealthy": 0,
                        "unrecognized": 0, "missing": 0},
            "errors": errors,
        }

    for service_name, expected_display_name, required in WINDOWS_SERVICES:
        record = {
            "name": service_name,
            "display_name": expected_display_name,
            "status": "Unknown",
            "healthy": None,
            "recognized": False,
            "start_type": None,
        }
        try:
            service = query_service(service_name)
            data = service.as_dict()
            state = str(data.get("status") or "unknown").lower()
            start_type = data.get("start_type")
            record.update({
                "display_name": data.get("display_name") or expected_display_name,
                "status": _display_status(state),
                "start_type": start_type,
                "state_expectation": (
                    "should_run" if state == "running" or _service_health("stopped", start_type, required) is False
                    else "disabled_or_policy_managed" if state == "stopped" and "disabled" in str(start_type or "").lower()
                    else "may_be_stopped_when_idle" if state == "stopped" and _service_health(state, start_type, required) is True
                    else "unknown"
                ),
                "recognized": state in _RECOGNIZED_STATES,
                "healthy": _service_health(state, start_type, required)
                if state in _RECOGNIZED_STATES else None,
            })
        except psutil.NoSuchProcess:
            # A service can be absent on a Windows edition or configuration.
            record.update({"status": "Missing", "healthy": None,
                           "recognized": False})
        except psutil.AccessDenied as error:
            message = f"Could not read {service_name}: permission denied."
            record.update({"status": "Unavailable", "error": message})
            errors.append(message)
        except NotImplementedError as error:
            message = f"Windows service query is unsupported for {service_name}: {error}"
            record.update({"status": "Unavailable", "error": message})
            errors.append(message)
        except Exception as error:
            message = f"Could not read {service_name}: {type(error).__name__}: {error}"
            record.update({"status": "Unavailable", "error": message})
            errors.append(message)
        services.append(record)

    summary = {
        "running": sum(item["status"] == "Running" for item in services),
        "stopped": sum(item["status"] == "Stopped" for item in services),
        "unhealthy": sum(item["healthy"] is False for item in services),
        "unrecognized": sum(not item["recognized"] for item in services),
        "missing": sum(item["status"] == "Missing" for item in services),
    }
    return {"services": services, "summary": summary, "errors": errors}
