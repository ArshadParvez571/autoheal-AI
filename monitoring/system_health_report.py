"""Combine read-only system and Windows monitoring into one health report."""

import platform
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import psutil

from config import CPU_THRESHOLD, DISK_THRESHOLD, RAM_THRESHOLD
from monitoring.system_drive import system_drive_root
from monitoring.network_monitor import check_network
from monitoring.os_monitoring import get_os_info
from monitoring.os_services import get_windows_services_status
from monitoring.os_event_logs import get_windows_event_logs
from monitoring.os_restart_monitor import get_restart_status
from monitoring.os_update_monitor import get_windows_update_status
from monitoring.os_activation_monitor import get_windows_activation_status
from monitoring.os_disk_health import get_disk_health
from monitoring.os_hardware_info import get_hardware_info
from monitoring.os_device_health import get_device_health, get_device_inventory
from monitoring.os_tpm_bitlocker import get_tpm_bitlocker_health
from monitoring.os_service_recovery import get_service_recovery_configuration
from monitoring.os_restore_health import get_restore_health
from monitoring.service_inventory import get_windows_service_inventory
from monitoring.os_integrity_monitor import get_component_store_health


def _collect_resources():
    """Read CPU, RAM, and the system drive usage, matching existing metric keys."""
    return {
        "cpu": psutil.cpu_percent(interval=0),
        "ram": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage(system_drive_root()).percent,
    }


def _add_issue(issues, severity, source, message):
    issues.append({"severity": severity, "source": source, "message": message})


def _as_number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _assess_report(report):
    """Translate monitor findings into issues and a summary health status."""
    issues = []
    resources = report["resources"]
    for field, threshold, label in (
        ("cpu", CPU_THRESHOLD, "CPU usage"),
        ("ram", RAM_THRESHOLD, "RAM usage"),
        ("disk", DISK_THRESHOLD, "System drive usage"),
    ):
        value = _as_number(resources.get(field))
        if value is not None and value > threshold:
            _add_issue(issues, "WARNING", "resources",
                       f"{label} is {value:g}%, above the configured {threshold}% threshold.")

    network = report["network"]
    if network.get("internet_reachable") is False:
        _add_issue(issues, "CRITICAL", "network", "Internet connectivity is unavailable.")
    for problem in network.get("problems") or []:
        if "no internet connectivity" not in str(problem).lower():
            _add_issue(issues, "WARNING", "network", str(problem))

    service_summary = report["services"].get("summary") or {}
    unhealthy_services = service_summary.get("unhealthy", 0)
    if isinstance(unhealthy_services, (int, float)) and unhealthy_services > 0:
        _add_issue(issues, "CRITICAL", "services",
                   f"{int(unhealthy_services)} monitored Windows service(s) are unhealthy.")

    event_data = report["event_logs"]
    event_counts = {"Critical": 0, "Error": 0}
    for event in event_data.get("events") or []:
        if isinstance(event, dict) and event.get("severity") in event_counts:
            event_counts[event["severity"]] += 1
    historical_count = sum(event_counts.values())
    if historical_count:
        # Event log records describe past events; they do not establish that
        # the same condition is happening now, so they can raise only a warning.
        _add_issue(issues, "WARNING", "event_logs",
                   f"Event logs contain {historical_count} historical Critical/Error record(s); review the records for context.")

    if report["restart"].get("restart_required") is True:
        reasons = report["restart"].get("reasons") or []
        detail = ", ".join(str(reason) for reason in reasons) or "Windows reports a pending restart."
        _add_issue(issues, "WARNING", "restart", f"A Windows restart is pending: {detail}")

    updates = report["windows_update"]
    pending_count = updates.get("pending_updates")
    if isinstance(pending_count, int) and pending_count > 0:
        _add_issue(issues, "WARNING", "windows_update",
                   f"Windows currently lists {pending_count} pending update(s).")
    try:
        from diagnosis.os_update_diagnosis import diagnose_windows_updates
        update_findings = diagnose_windows_updates(updates).get("findings") or []
        for finding in update_findings:
            if finding.get("classification") == "unresolved":
                title = finding.get("title") or finding.get("update_id") or "Windows Update"
                _add_issue(issues, "WARNING", "windows_update",
                           f"{title}: {finding.get('explanation')}")
    except Exception as error:
        report["errors"].append(f"windows_update_diagnosis: {type(error).__name__}: {error}")

    activation = report.get("activation") or {}
    if activation.get("status") == "not_activated":
        _add_issue(issues, "WARNING", "activation",
                   f"Windows reports not activated (status reason {activation.get('error_code') or 'unavailable'}).")

    for volume in report["disk_health"].get("volumes") or []:
        if not isinstance(volume, dict):
            continue
        letter = volume.get("drive_letter") or "A volume"
        if volume.get("critical_low_space") is True:
            free = volume.get("free_percent")
            suffix = f" ({free}% free)" if free is not None else ""
            _add_issue(issues, "CRITICAL", "disk_health",
                       f"{letter} has critically low free space{suffix}.")
        elif isinstance(volume.get("free_percent"), (int, float)) and volume["free_percent"] < 15:
            _add_issue(issues, "WARNING", "disk_health",
                       f"{letter} has low free space ({volume['free_percent']}% free).")
        status = volume.get("status")
        if status and str(status).lower() not in {"ok", "healthy", "unknown"}:
            _add_issue(issues, "WARNING", "disk_health",
                       f"{letter} reports volume status {status}.")

    if any(item.get("near_limit") is True
           for item in (report.get("restore_health") or {}).get("shadow_storage") or []
           if isinstance(item, dict)):
        _add_issue(issues, "WARNING", "restore_health",
                   "Volume Shadow Copy storage is near its configured allocation limit.")

    device_summary = report["device_health"].get("summary") or {}
    device_errors = device_summary.get("error_count", 0)
    if isinstance(device_errors, (int, float)) and device_errors > 0:
        _add_issue(issues, "WARNING", "device_health",
                   f"{int(device_errors)} present Plug-and-Play device(s) report a problem.")

    security = report.get("security_health") or {}
    tpm = security.get("tpm") or {}
    tpm_status = tpm.get("status")
    volume_states = [str(item.get("status") or "") for item in security.get("volumes") or []
                     if isinstance(item, dict)]
    review_states = [state for state in volume_states if state != "Protected"]
    if (tpm_status and tpm_status != "Ready") or review_states:
        details = []
        if tpm_status and tpm_status != "Ready":
            details.append(f"TPM status is {tpm_status}")
        if review_states:
            details.append(f"{len(review_states)} BitLocker volume(s) need review")
        _add_issue(issues, "WARNING", "security_health", "; ".join(details) + ".")

    report["issues"] = issues
    if any(issue["severity"] == "CRITICAL" for issue in issues):
        report["overall_status"] = "CRITICAL"
    elif issues or report["errors"]:
        report["overall_status"] = "WARNING"
    else:
        report["overall_status"] = "HEALTHY"


def _report_section_timings(timings):
    """Map collector timings to dashboard-facing diagnostic groups."""
    return {
        "services": (timings.get("services", 0.0) + timings.get("service_recovery", 0.0)
                     + timings.get("service_inventory", 0.0)),
        "windows_update": timings.get("windows_update", 0.0),
        "disk_restore": timings.get("disk_health", 0.0) + timings.get("restore_health", 0.0),
        "hardware_devices": (timings.get("hardware", 0.0) + timings.get("device_health", 0.0)
                             + timings.get("device_inventory", 0.0)),
        "event_logs": timings.get("event_logs", 0.0),
        "network": timings.get("network", 0.0),
        "security": timings.get("security_health", 0.0),
        "system_integrity": timings.get("integrity", 0.0),
        "restart_history": timings.get("restart", 0.0),
    }


def get_system_health_report(*, precollected=None, progress=None, max_workers=2):
    """Collect each monitor independently and return a combined report.

    A failing monitor is represented by an empty section and a descriptive
    entry in ``errors``; other monitors are still queried. This function only
    invokes read-only monitoring functions. Independent collectors run in a
    bounded pool; callers can supply very recent dashboard measurements to
    avoid repeating resource, network, OS, or service reads.

    ``progress(section, state, elapsed_seconds)`` is called on the caller
    thread as each collector completes. Exceptions in UI progress callbacks
    are ignored so they cannot interrupt monitoring.
    """
    report_started = time.perf_counter()
    report = {
        "system": {},
        "resources": {},
        "network": {},
        "os": {},
        "services": {},
        "service_recovery": {},
        "service_inventory": {},
        "event_logs": {},
        "restart": {},
        "windows_update": {},
        "activation": {},
        "disk_health": {},
        "restore_health": {},
        "hardware": {},
        "device_health": {},
        "device_inventory": {},
        "security_health": {},
        "integrity": {},
        "overall_status": "HEALTHY",
        "issues": [],
        "errors": [],
    }
    timings = {}
    precollected = precollected if isinstance(precollected, dict) else {}
    precollected_errors = precollected.get("errors") or []
    if isinstance(precollected_errors, str):
        precollected_errors = [precollected_errors]
    report["errors"].extend(str(error) for error in precollected_errors)

    try:
        report["system"] = {
            "hostname": platform.node(),
            "platform": platform.system(),
            "collected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
    except Exception as error:
        report["errors"].append(
            f"system: {type(error).__name__}: {str(error)[:250]}"
        )

    monitors = (
        ("resources", _collect_resources),
        ("network", check_network),
        ("os", get_os_info),
        ("services", get_windows_services_status),
        ("service_recovery", get_service_recovery_configuration),
        # Read-only inventory of every installed service (display and diagnosis only).
        ("service_inventory", get_windows_service_inventory),
        ("event_logs", get_windows_event_logs),
        ("restart", get_restart_status),
        ("windows_update", get_windows_update_status),
        ("activation", get_windows_activation_status),
        ("disk_health", get_disk_health),
        ("restore_health", get_restore_health),
        ("hardware", get_hardware_info),
        ("device_health", get_device_health),
        # Read-only inventory of every connected device (Driver Health; no properties).
        ("device_inventory", get_device_inventory),
        ("security_health", get_tpm_bitlocker_health),
        # Read-only DISM /CheckHealth (runs only with administrator rights).
        ("integrity", get_component_store_health),
    )

    report_keys = {
        "resources": "resources", "network": "network", "os": "os",
        "services": "services", "service_recovery": "service_recovery",
        "service_inventory": "service_inventory",
        "event_logs": "event_logs", "restart": "restart",
        "windows_update": "windows_update", "activation": "activation",
        "disk_health": "disk_health", "restore_health": "restore_health",
        "hardware": "hardware", "device_health": "device_health",
        "device_inventory": "device_inventory",
        "security_health": "security_health",
        "integrity": "integrity",
    }
    pending = []
    for section, monitor in monitors:
        if section in precollected and isinstance(precollected[section], dict):
            result = precollected[section]
            report[report_keys[section]] = result
            timings[section] = 0.0
            monitor_errors = result.get("errors") or []
            if isinstance(monitor_errors, str):
                monitor_errors = [monitor_errors]
            report["errors"].extend(f"{section}: {message}" for message in monitor_errors)
        else:
            pending.append((section, monitor))

    def run_monitor(section, monitor):
        started = time.perf_counter()
        try:
            result = monitor()
            if not isinstance(result, dict):
                raise TypeError("monitor returned a non-dictionary result")
            return section, result, None, time.perf_counter() - started
        except Exception as error:
            return section, {}, error, time.perf_counter() - started

    worker_count = max(1, min(8, int(max_workers)))
    collected = {}
    if pending:
        with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="os-health") as pool:
            futures = {pool.submit(run_monitor, section, monitor): section
                       for section, monitor in pending}
            for future in as_completed(futures):
                section = futures[future]
                try:
                    _, result, error, elapsed = future.result()
                except Exception as error:
                    result, elapsed = {}, 0.0
                collected[section] = (result, error, elapsed)
                timings[section] = round(elapsed, 4)
                if progress is not None:
                    try:
                        if error:
                            state = "failed"
                        else:
                            state = "partial" if result.get("errors") else "completed"
                        progress(section, state, elapsed)
                    except Exception:
                        pass

    for section, _monitor in monitors:
        if section not in collected:
            continue
        result, error, _elapsed = collected[section]
        report[report_keys[section]] = result
        if error is not None:
            if isinstance(error, TimeoutError) or type(error).__name__ == "TimeoutExpired":
                detail = "collector timed out"
            else:
                detail = f"{type(error).__name__}: {str(error)[:250]}"
            report["errors"].append(f"{section}: {detail}")
            continue
        monitor_errors = result.get("errors") or []
        if isinstance(monitor_errors, str):
            monitor_errors = [monitor_errors]
        report["errors"].extend(f"{section}: {message}" for message in monitor_errors)

    _assess_report(report)
    report["timings"] = {
        "collector_seconds": round(sum(timings.values()), 4),
        "wall_seconds": round(time.perf_counter() - report_started, 4),
        "collectors": dict(timings),
        "groups": _report_section_timings(timings),
        "max_workers": worker_count,
    }
    return report
