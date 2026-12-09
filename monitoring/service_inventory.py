"""Read-only inventory of ALL installed Windows services.

This module only reads. It never starts, stops, enables, disables or
reconfigures a service, and it is not wired into monitoring, issue detection,
repair or approval. The existing 12-service monitor (``monitoring.os_services``)
is unchanged; this inventory is structured data for later service intelligence.

Three independent read-only sources are merged by service name, so one failing
source never hides what the others found:

1. ``psutil`` (Service Control Manager): names, status, start type, PID,
   account, description and program path.
2. One fixed ``Get-CimInstance Win32_Service`` query (no user input in the
   script): delayed start, exit codes, service type, and a discovery fallback.
3. The registry, opened with ``KEY_READ`` only: dependencies, dependency
   groups, delayed start and trigger-start settings.

Missing or inaccessible information is reported as ``None`` with an error
message; it is never treated as a healthy value.
"""

import json
import platform
import subprocess
import time

import psutil

from monitoring.os_services import WINDOWS_SERVICES


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CIM_TIMEOUT_SECONDS = 30
_SERVICES_KEY = "SYSTEM\\CurrentControlSet\\Services\\"
_MONITORED = {item[0].casefold() for item in WINDOWS_SERVICES}

# Fixed script: lists services only. Nothing from outside is inserted into it.
_CIM_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "Get-CimInstance -ClassName Win32_Service | "
    "Select-Object Name, DisplayName, State, StartMode, DelayedAutoStart, ExitCode, "
    "ServiceSpecificExitCode, ProcessId, StartName, Description, PathName, ServiceType | "
    "ConvertTo-Json -Depth 2 -Compress"
)

# Well-known Win32 exit codes for services (descriptive only).
ERROR_SERVICE_SPECIFIC_ERROR = 1066
ERROR_SERVICE_NEVER_STARTED = 1077
_EXIT_MEANINGS = {
    0: "Stopped without an error (or still running).",
    ERROR_SERVICE_NEVER_STARTED: "The service has not been started since Windows last started.",
    ERROR_SERVICE_SPECIFIC_ERROR: "The service stopped with a service-specific error code.",
    1067: "The process terminated unexpectedly.",
    1053: "The service did not respond to the start or control request in time.",
    1068: "A dependency service or group failed to start.",
    1069: "The service did not start because of a logon failure.",
    1058: "The service is disabled or has no enabled devices.",
    1079: "The service account differs from other services in the same process.",
    2: "A required file was not found.",
    5: "Access was denied.",
    50: "The request is not supported (some services return this when they stop themselves).",
}
_CIM_START_MODES = {"auto": "automatic", "manual": "manual", "disabled": "disabled",
                    "boot": "boot", "system": "system"}


def _normalize_status(value):
    text = str(value or "").strip().casefold().replace(" ", "_")
    return text or None


def _normalize_start_type(value):
    text = str(value or "").strip().casefold().replace("_", " ")
    if not text:
        return None
    return _CIM_START_MODES.get(text, text)


def _int_or_none(value):
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _new_record(name):
    return {
        "name": name, "display_name": None, "description": None,
        "status": None, "start_type": None, "delayed_start": None, "trigger_start": None,
        "start_type_detail": None,
        "dependencies": None, "dependency_groups": None, "dependents": [],
        "pid": None, "service_account": None, "binary_path": None, "service_type": None,
        "win32_exit_code": None, "service_specific_exit_code": None,
        "exit_code_meaning": None, "last_exit_code_nonzero": None,
        "monitored_by_autoheal": name.casefold() in _MONITORED,
        "access_denied": False, "errors": [],
    }


def _psutil_services():
    """Return ``(records, source_status, errors)`` from the Service Control Manager."""
    iterate = getattr(psutil, "win_service_iter", None)
    if iterate is None:
        return {}, "unavailable", ["The installed psutil version cannot list Windows services."]
    records, errors = {}, []
    try:
        services = list(iterate())
    except Exception as error:
        return {}, "failed", [f"Could not list Windows services: {type(error).__name__}: {error}"]
    for service in services:
        try:
            name = service.name()
        except Exception as error:
            errors.append(f"Could not read a service name: {type(error).__name__}")
            continue
        if not isinstance(name, str) or not name:
            continue
        record = records.setdefault(name, _new_record(name))
        try:
            data = service.as_dict()
        except psutil.AccessDenied:
            record["access_denied"] = True
            record["errors"].append("Permission denied while reading service details.")
            continue
        except psutil.NoSuchProcess:
            record["errors"].append("The service disappeared while it was being read.")
            continue
        except Exception as error:
            record["errors"].append(f"Could not read service details: {type(error).__name__}")
            continue
        record.update({
            "display_name": data.get("display_name") or None,
            "description": data.get("description") or None,
            "status": _normalize_status(data.get("status")),
            "start_type": _normalize_start_type(data.get("start_type")),
            "pid": _int_or_none(data.get("pid")) or None,
            "service_account": data.get("username") or None,
            "binary_path": data.get("binpath") or None,
        })
    return records, "ok", errors


def _cim_services(runner=None):
    """Return ``(rows_by_name, source_status, errors)`` from one fixed CIM query."""
    run = runner or subprocess.run
    try:
        completed = run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _CIM_SCRIPT],
            capture_output=True, text=True, errors="replace", timeout=CIM_TIMEOUT_SECONDS,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return {}, "failed", ["The Win32_Service query timed out."]
    except (OSError, PermissionError) as error:
        return {}, "failed", [f"Could not run the Win32_Service query: {type(error).__name__}"]
    if getattr(completed, "returncode", 1) != 0:
        detail = str(getattr(completed, "stderr", "") or "Query failed.").strip()[:300]
        return {}, "failed", [f"The Win32_Service query failed: {detail}"]
    try:
        output = str(getattr(completed, "stdout", "") or "").strip()
        data = json.loads(output) if output else []
    except ValueError:
        return {}, "failed", ["The Win32_Service query returned unreadable data."]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return {}, "failed", ["The Win32_Service query returned an unexpected format."]
    rows = {}
    for item in data:
        if isinstance(item, dict) and isinstance(item.get("Name"), str) and item["Name"]:
            rows[item["Name"].casefold()] = item
    return rows, "ok", []


def _registry_details(name, registry):
    """Read dependencies, delayed start and trigger start for one service (KEY_READ only)."""
    details = {"dependencies": None, "dependency_groups": None,
               "delayed_start": None, "trigger_start": None, "errors": []}
    if not name or any(char in name for char in "\\/"):
        details["errors"].append("Service name is not usable as a registry key.")
        return details

    def read_value(key, value_name, default):
        try:
            value, _kind = registry.QueryValueEx(key, value_name)
            return value
        except FileNotFoundError:
            return default            # value absent: the setting is not configured

    try:
        with registry.OpenKey(registry.HKEY_LOCAL_MACHINE, _SERVICES_KEY + name,
                              0, registry.KEY_READ) as key:
            dependencies = read_value(key, "DependOnService", [])
            groups = read_value(key, "DependOnGroup", [])
            delayed = read_value(key, "DelayedAutostart", 0)
            details["dependencies"] = [item for item in (dependencies or []) if isinstance(item, str) and item]
            details["dependency_groups"] = [item for item in (groups or []) if isinstance(item, str) and item]
            details["delayed_start"] = bool(_int_or_none(delayed))
            try:
                with registry.OpenKey(key, "TriggerInfo", 0, registry.KEY_READ):
                    details["trigger_start"] = True
            except FileNotFoundError:
                details["trigger_start"] = False
    except FileNotFoundError:
        details["errors"].append("The service has no registry configuration key.")
    except PermissionError:
        details["errors"].append("Permission denied while reading the service registry key.")
    except OSError as error:
        details["errors"].append(f"Could not read the service registry key: {type(error).__name__}")
    return details


def _merge_cim(record, row):
    record["display_name"] = record["display_name"] or row.get("DisplayName") or None
    record["description"] = record["description"] or row.get("Description") or None
    record["status"] = record["status"] or _normalize_status(row.get("State"))
    record["start_type"] = record["start_type"] or _normalize_start_type(row.get("StartMode"))
    record["pid"] = record["pid"] or _int_or_none(row.get("ProcessId")) or None
    record["service_account"] = record["service_account"] or row.get("StartName") or None
    record["binary_path"] = record["binary_path"] or row.get("PathName") or None
    record["service_type"] = row.get("ServiceType") or None
    if isinstance(row.get("DelayedAutoStart"), bool):
        record["delayed_start"] = row["DelayedAutoStart"]
    record["win32_exit_code"] = _int_or_none(row.get("ExitCode"))
    record["service_specific_exit_code"] = _int_or_none(row.get("ServiceSpecificExitCode"))


def _describe_exit(record):
    code = record["win32_exit_code"]
    if code is None:
        return
    if code == ERROR_SERVICE_SPECIFIC_ERROR and record["service_specific_exit_code"] is not None:
        record["exit_code_meaning"] = (
            f"{_EXIT_MEANINGS[code]} (service code {record['service_specific_exit_code']})")
    else:
        record["exit_code_meaning"] = _EXIT_MEANINGS.get(code, f"Windows error code {code}.")
    # Only a stopped service's exit code describes how it last stopped. A non-zero
    # code is a fact, not a verdict: some services stop themselves with one.
    if record["status"] == "stopped":
        record["last_exit_code_nonzero"] = code not in {0, ERROR_SERVICE_NEVER_STARTED}


def _start_type_detail(record):
    start = record["start_type"]
    if start is None:
        return None
    detail = "delayed automatic" if start == "automatic" and record["delayed_start"] else start
    if record["trigger_start"]:
        detail += " (trigger start)"
    return detail


def _summary(records):
    def count(predicate):
        return sum(1 for item in records if predicate(item))
    return {
        "total": len(records),
        "running": count(lambda item: item["status"] == "running"),
        "stopped": count(lambda item: item["status"] == "stopped"),
        "other_or_unknown_status": count(lambda item: item["status"] not in {"running", "stopped"}),
        "automatic": count(lambda item: item["start_type"] == "automatic"),
        "delayed_automatic": count(lambda item: item["start_type"] == "automatic" and item["delayed_start"]),
        "manual": count(lambda item: item["start_type"] == "manual"),
        "disabled": count(lambda item: item["start_type"] == "disabled"),
        "trigger_start": count(lambda item: item["trigger_start"] is True),
        "stopped_automatic": count(lambda item: item["status"] == "stopped" and item["start_type"] == "automatic"),
        "stopped_with_nonzero_exit_code": count(lambda item: item["last_exit_code_nonzero"] is True),
        "access_denied": count(lambda item: item["access_denied"]),
        "monitored_by_autoheal": count(lambda item: item["monitored_by_autoheal"]),
    }


def get_windows_service_inventory(*, cim_runner=None, registry=None, include_registry=True):
    """Return a read-only inventory of every installed Windows service.

    Result: ``{"collected_at", "read_only": True, "services": [...], "summary",
    "sources", "errors"}``. ``cim_runner`` and ``registry`` exist for tests;
    by default the fixed CIM query and the standard ``winreg`` module are used.
    """
    result = {"collected_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "read_only": True,
              "services": [], "summary": _summary([]),
              "sources": {"service_control_manager": "not_run", "cim": "not_run", "registry": "not_run"},
              "errors": []}
    try:
        if platform.system().lower() != "windows":
            result["errors"].append("Windows service inventory is supported only on Windows.")
            return result
    except Exception as error:
        result["errors"].append(f"Could not determine the platform: {type(error).__name__}")
        return result

    records, status, errors = _psutil_services()
    result["sources"]["service_control_manager"] = status
    result["errors"].extend(errors)

    cim_rows, status, errors = _cim_services(cim_runner)
    result["sources"]["cim"] = status
    result["errors"].extend(errors)
    by_key = {name.casefold(): record for name, record in records.items()}
    for key, row in cim_rows.items():
        record = by_key.get(key)
        if record is None:            # discovery fallback: SCM listing missed it
            record = by_key[key] = records[row["Name"]] = _new_record(row["Name"])
        _merge_cim(record, row)

    if include_registry:
        if registry is None:
            try:
                import winreg as registry
            except ImportError:
                registry = None
        if registry is None:
            result["sources"]["registry"] = "unavailable"
            result["errors"].append("The Windows registry module is unavailable.")
        else:
            result["sources"]["registry"] = "ok"
            for record in records.values():
                details = _registry_details(record["name"], registry)
                record["dependencies"] = details["dependencies"]
                record["dependency_groups"] = details["dependency_groups"]
                record["trigger_start"] = details["trigger_start"]
                if record["delayed_start"] is None:
                    record["delayed_start"] = details["delayed_start"]
                record["errors"].extend(details["errors"])
    else:
        result["sources"]["registry"] = "skipped"

    # Dependents are the reverse of every service's dependencies.
    for record in records.values():
        for dependency in record["dependencies"] or []:
            target = by_key.get(dependency.casefold())
            if target is not None and record["name"] not in target["dependents"]:
                target["dependents"].append(record["name"])
    for record in records.values():
        record["dependents"].sort(key=str.casefold)
        _describe_exit(record)
        record["start_type_detail"] = _start_type_detail(record)

    result["services"] = sorted(records.values(), key=lambda item: item["name"].casefold())
    result["summary"] = _summary(result["services"])
    return result
