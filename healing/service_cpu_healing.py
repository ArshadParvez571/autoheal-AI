"""High-CPU Windows services: find which service is behind a busy process,
and restart one allowlisted service, then measure whether CPU really dropped.

Many services share one svchost.exe, so "svchost is busy" says little. This
module maps each service process (PID) to the services it hosts and measures
that PID's CPU. A restart is offered only when ALL of these hold:

- the PID hosts exactly ONE running service (so the restart hits the culprit);
- that service is in ``config.SERVICE_RESTART_ALLOWLIST`` and not in
  ``SERVICE_START_DENYLIST`` (the denylist always wins);
- its process used at least ``config.SERVICE_RESTART_MIN_CPU_PERCENT``.

The restart re-checks everything right before acting, uses a fixed
``Restart-Service`` command (no ``-Force``, so services that others depend on
are not stopped), waits until the service is RUNNING again and then measures
the new process' CPU against the old one.
"""

import time

import psutil

import config
from healing.os_command import (
    CommandRejected, output_text, powershell_quote, run_powershell, valid_service_name,
)


ACTION = "restart_high_cpu_service"
SAMPLE_SECONDS = 2
RUNNING_WAIT_SECONDS = 20
RESTART_TIMEOUT_SECONDS = 60
_MAX_LISTED = 10


def _allowlist():
    return {str(name).casefold() for name in getattr(config, "SERVICE_RESTART_ALLOWLIST", ())}


def _denied():
    try:
        from healing.os_service_healing import denied_service_names
        return denied_service_names()
    except Exception:
        return None                                  # unknown -> nothing is restartable


def _min_cpu():
    value = getattr(config, "SERVICE_RESTART_MIN_CPU_PERCENT", 25)
    return value if isinstance(value, (int, float)) and value > 0 else 25


def _running_services():
    """{pid: [service names]} for every running service with a process."""
    by_pid = {}
    for service in psutil.win_service_iter():
        try:
            info = service.as_dict()
        except (psutil.Error, OSError):
            continue
        pid = info.get("pid")
        if info.get("status") == "running" and isinstance(pid, int) and pid > 4:
            by_pid.setdefault(pid, []).append(info.get("name"))
    return by_pid


def _sample_cpu(pids, seconds=SAMPLE_SECONDS):
    """{pid: cpu %} measured over the same window, plus system CPU."""
    processes = {}
    for pid in pids:
        try:
            process = psutil.Process(pid)
            process.cpu_percent(None)
            processes[pid] = process
        except psutil.Error:
            continue
    system_cpu = psutil.cpu_percent(interval=seconds)
    usage = {}
    for pid, process in processes.items():
        try:
            usage[pid] = (round(process.cpu_percent(None), 1), process.name())
        except psutil.Error:
            continue
    return usage, round(system_cpu, 1)


def restart_block_reason(service_name, hosted_services, cpu_percent):
    """'' when a restart may be offered; otherwise the reason it may not."""
    denied = _denied()
    if denied is None:
        return "The protected-service list could not be read."
    if not valid_service_name(service_name or ""):
        return "Invalid service name."
    if service_name.casefold() in denied:
        return "Protected Windows service (SERVICE_START_DENYLIST)."
    if service_name.casefold() not in _allowlist():
        return "Not in SERVICE_RESTART_ALLOWLIST."
    if len(hosted_services) != 1:
        return "Its process hosts several services; a restart could hit the wrong one."
    if not isinstance(cpu_percent, (int, float)) or cpu_percent < _min_cpu():
        return f"CPU is below {_min_cpu()}% for this service."
    return ""


def find_high_cpu_services(sample_seconds=SAMPLE_SECONDS):
    """Read-only: the busiest service processes and which services they host."""
    try:
        by_pid = _running_services()
    except Exception as error:
        return {"status": "failed", "services": [], "reason": f"Services could not be listed: {error}"}
    usage, system_cpu = _sample_cpu(list(by_pid), sample_seconds)
    rows = []
    for pid, (cpu, process_name) in usage.items():
        if cpu <= 0:
            continue
        names = sorted(name for name in by_pid[pid] if name)
        reason = restart_block_reason(names[0] if len(names) == 1 else "", names, cpu) \
            if len(names) == 1 else "Its process hosts several services; a restart could hit the wrong one."
        rows.append({"pid": pid, "process": process_name, "cpu_percent": cpu,
                     "services": names, "restartable": not reason,
                     "service_name": names[0] if len(names) == 1 else None,
                     "restart_block_reason": reason})
    rows.sort(key=lambda row: row["cpu_percent"], reverse=True)
    return {"status": "completed", "services": rows[:_MAX_LISTED], "system_cpu": system_cpu,
            "cpu_cores": psutil.cpu_count(), "sample_seconds": sample_seconds}


def _service_state(service_name):
    """(status, pid) of one service, or (None, None) if it cannot be read."""
    try:
        info = psutil.win_service_get(service_name).as_dict()
    except (psutil.Error, OSError):
        return None, None
    return info.get("status"), info.get("pid")


def restart_high_cpu_service(service_name):
    """Restart one approved, allowlisted, high-CPU service and verify the result."""
    from healing.auto_repair import build_cpu_verification

    base = {"action": ACTION, "service_name": service_name}
    status, old_pid = _service_state(service_name)
    if status != "running" or not isinstance(old_pid, int) or old_pid <= 4:
        return {**base, "status": "stale_target", "execution_attempted": False,
                "reason": "The service is not running now; nothing was restarted."}
    try:
        hosted = _running_services().get(old_pid, [])
    except Exception:
        hosted = []
    usage, system_before = _sample_cpu([old_pid])
    cpu_before = usage.get(old_pid, (None, None))[0]
    reason = restart_block_reason(service_name, hosted, cpu_before)
    if reason:
        status_word = "skipped" if reason.startswith("CPU is below") else "blocked"
        return {**base, "status": status_word, "execution_attempted": False,
                "pid": old_pid, "process_cpu_before": cpu_before, "reason": reason}

    script = f"Restart-Service -Name {powershell_quote(service_name)} -ErrorAction Stop"
    try:
        command = run_powershell(script, timeout=RESTART_TIMEOUT_SECONDS)
    except CommandRejected as error:
        return {**base, "status": "blocked", "execution_attempted": False, "reason": str(error)}
    except Exception as error:
        command = {"returncode": None, "stdout": "", "stderr": str(error)}

    # Command success is not recovery: wait for RUNNING with a process.
    deadline = time.monotonic() + RUNNING_WAIT_SECONDS
    new_status, new_pid = _service_state(service_name)
    while (new_status != "running" or not new_pid) and time.monotonic() < deadline:
        time.sleep(1)
        new_status, new_pid = _service_state(service_name)

    base.update({"old_pid": old_pid, "new_pid": new_pid, "service_status": new_status,
                 "command_returncode": command.get("returncode"), "execution_attempted": True,
                 "process_cpu_before": cpu_before, "system_cpu_before": system_before})
    if new_status != "running" or not new_pid:
        detail = output_text(command)
        return {**base, "status": "failed",
                "reason": "The service is not running after the restart."
                          + (f" Windows said: {detail[:300]}" if detail else "")}

    usage_after, system_after = _sample_cpu([new_pid])
    cpu_after = usage_after.get(new_pid, (None, None))[0]
    verification = build_cpu_verification(cpu_before, cpu_after, system_before, system_after)
    base.update({"process_cpu_after": cpu_after, "system_cpu_after": system_after,
                 "cpu_cores": psutil.cpu_count(), "cpu_verification": verification})
    if verification.get("status") in {"both_improved", "process_improved"}:
        return {**base, "status": "completed",
                "message": f"{service_name} restarted and its CPU use dropped "
                           f"({cpu_before}% -> {cpu_after}%)."}
    return {**base, "status": "partial",
            "reason": f"{service_name} restarted and is running, but its CPU use did not clearly drop "
                      f"({cpu_before}% -> {cpu_after}%). It may need manual review."}
