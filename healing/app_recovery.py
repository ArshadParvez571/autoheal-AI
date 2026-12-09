"""Graceful restart of ONE app that is leaking memory or stuck at high CPU.

Two separately approved actions share this healer:

- ``restart_leaking_app``: the stored samples must show a memory leak for this
  exact process instance (PID + start time), see monitoring/process_sampler.py;
- ``restart_runaway_app``: the stored samples must show a persistent CPU spike
  for this instance AND a fresh 2-second measurement must still be high.

Steps (each checked, nothing is ever force-ended):
1. Re-check the exact target: PID, name, start time, not protected, not
   Explorer, not AutoHeal or the app AutoHeal runs inside, has a visible window,
   runs from a real program file outside the Windows folder.
2. Re-check the evidence (above). No fresh evidence -> nothing happens.
3. Send the normal close request to that app's windows and wait. If the app
   does not exit (for example it asks to save), stop: it is NOT force-ended and
   NOT reopened.
4. Start the same program again (no extra arguments) and confirm a new process.
5. Measure: memory released (leak) or the new process' CPU (spike).
"""

import os
import subprocess
import time

import psutil

import config
from healing import not_responding_healing
from monitoring import not_responding, process_sampler


LEAK_ACTION = "restart_leaking_app"
SPIKE_ACTION = "restart_runaway_app"
NEW_PROCESS_WAIT_SECONDS = 10
SETTLE_SECONDS = 5
_DETACHED = 0x00000008 | 0x00000200          # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP


def _stop(action, status, reason, **extra):
    return {"status": status, "action": action, "execution_attempted": False,
            "reason": reason, **extra}


def _memory_mb(process):
    memory = process.memory_info()
    value = getattr(memory, "private", None)
    return round((value if value is not None else memory.rss) / (1024 * 1024), 1)


def _windows_folder():
    return os.path.normcase(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows")


def _check_target(action, pid, expected_name):
    """Return (process, info, None) or (None, None, result)."""
    if getattr(config, "APP_RECOVERY_RESTART_ENABLED", False) is not True:
        return None, None, _stop(action, "blocked", "App recovery restart is disabled in config.py.")
    if not isinstance(expected_name, str) or not expected_name.strip():
        return None, None, _stop(action, "blocked", "A verified process name is required.")
    reason = not_responding.exclusion_reason(pid, expected_name)
    if reason:
        return None, None, _stop(action, "blocked", f"This process is never restarted ({reason}).")
    try:
        process = psutil.Process(pid)
        name = process.name()
        create_time = process.create_time()
        executable = process.exe()
    except psutil.NoSuchProcess:
        return None, None, _stop(action, "stale_target", "The process has already exited.")
    except (psutil.Error, ValueError, OverflowError) as error:
        return None, None, _stop(action, "blocked", f"The process could not be inspected: {error}")
    if name.lower() != expected_name.strip().lower():
        return None, None, _stop(action, "blocked", "Process name does not match the approved target.")
    from healing.auto_repair import autoheal_runs_inside
    if autoheal_runs_inside(name.lower()):
        return None, None, _stop(action, "blocked", f"AutoHeal is running inside {name}; restarting it would stop AutoHeal.")
    if not executable or not os.path.isabs(executable) or not os.path.isfile(executable):
        return None, None, _stop(action, "blocked", "The program file could not be confirmed, so it could not be reopened.")
    if os.path.normcase(executable).startswith(_windows_folder() + os.sep):
        return None, None, _stop(action, "blocked", "Windows components are not restarted by AutoHeal.")
    if not not_responding_healing._windows_of(pid):
        return None, None, _stop(action, "blocked",
                                 "This process has no open window (a background or helper process), "
                                 "so it cannot be closed normally. Manual review is needed.")
    return process, {"name": name, "create_time": create_time, "executable": executable}, None


def _leak_evidence(pid, create_time):
    for leak in process_sampler.find_memory_leaks(process_sampler.load_samples()):
        if leak["pid"] == pid and process_sampler.instance_is_alive(pid, leak["create_time"]) \
                and abs((leak["create_time"] or 0) - create_time) < 1:
            return leak
    return None


def _spike_evidence(pid, create_time):
    for spike in process_sampler.find_cpu_spikes(process_sampler.load_samples()):
        if spike["pid"] == pid and abs((spike["create_time"] or 0) - create_time) < 1:
            return spike
    return None


def _find_new_instance(executable, old_pid):
    target = os.path.normcase(executable)
    deadline = time.monotonic() + NEW_PROCESS_WAIT_SECONDS
    while True:
        for process in psutil.process_iter(["pid", "exe"]):
            exe = process.info.get("exe")
            if process.info.get("pid") != old_pid and exe and os.path.normcase(exe) == target:
                return process
        if time.monotonic() >= deadline:
            return None
        time.sleep(1)


def _launch(executable):
    subprocess.Popen([executable], cwd=os.path.dirname(executable) or None,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     close_fds=True, creationflags=_DETACHED)


def _graceful_restart(action, pid, expected_name):
    from healing.auto_repair import _settled_ram_percent, measure_cpu

    process, info, problem = _check_target(action, pid, expected_name)
    if problem:
        return {**problem, "pid": pid, "process": expected_name}
    base = {"action": action, "pid": pid, "process": info["name"], "executable": info["executable"]}

    # ---- fresh evidence, right before acting ----
    spike_threshold = process_sampler._setting("CPU_SPIKE_MIN_PERCENT", 50)
    if action == LEAK_ACTION:
        evidence = _leak_evidence(pid, info["create_time"])
        if evidence is None:
            return {**base, "status": "skipped", "execution_attempted": False,
                    "reason": "The recorded samples no longer show a memory leak for this exact app instance."}
        cpu_before = None
    else:
        evidence = _spike_evidence(pid, info["create_time"])
        if evidence is None:
            return {**base, "status": "skipped", "execution_attempted": False,
                    "reason": "The recorded samples do not show a persistent CPU spike for this app instance."}
        cpu_before, _system = measure_cpu(process)
        if cpu_before is None or cpu_before < spike_threshold:
            return {**base, "status": "skipped", "execution_attempted": False, "process_cpu_now": cpu_before,
                    "reason": f"CPU use has already dropped below {spike_threshold}%; nothing was restarted."}
    base["evidence"] = evidence

    try:
        memory_before = _memory_mb(process)
    except psutil.Error:
        memory_before = None
    ram_before = psutil.virtual_memory().percent

    # ---- 1. normal close request; never forced ----
    windows = not_responding_healing._windows_of(pid)
    for hwnd in windows:
        not_responding_healing._post_close(hwnd)
    wait = process_sampler._setting("APP_RECOVERY_CLOSE_WAIT_SECONDS", 15)
    base.update({"execution_attempted": True, "close_requests": len(windows),
                 "memory_before_mb": memory_before, "ram_percent_before": ram_before,
                 "process_cpu_before": cpu_before})
    if not not_responding_healing._wait_for_exit(process, wait):
        return {**base, "status": "partial", "closed": False, "relaunched": False,
                "reason": f"{info['name']} did not close within {wait:g} s (it may be asking to save). "
                          "It was NOT force-ended and nothing else was changed."}

    # ---- 2. reopen the same program ----
    try:
        _launch(info["executable"])
    except (OSError, ValueError) as error:
        ram_after, _ = _settled_ram_percent()
        return {**base, "status": "partial", "closed": True, "relaunched": False,
                "ram_percent_after": ram_after,
                "reason": f"{info['name']} closed, but it could not be reopened ({error}). Please open it again."}
    new_process = _find_new_instance(info["executable"], pid)
    if new_process is None:
        ram_after, _ = _settled_ram_percent()
        return {**base, "status": "partial", "closed": True, "relaunched": False,
                "ram_percent_after": ram_after,
                "reason": f"{info['name']} closed and a restart was requested, but the new copy could not "
                          "be confirmed running. Please check and open it again if needed."}

    # ---- 3. measure the real effect ----
    time.sleep(SETTLE_SECONDS)
    base.update({"closed": True, "relaunched": True, "new_pid": new_process.pid})
    if action == LEAK_ACTION:
        try:
            memory_after = _memory_mb(new_process)
        except psutil.Error:
            memory_after = None
        ram_after, _ = _settled_ram_percent()
        base.update({"memory_after_mb": memory_after, "ram_percent_after": ram_after})
        if memory_before is None or memory_after is None:
            return {**base, "status": "unverified",
                    "reason": "The app restarted, but its memory could not be measured."}
        freed = round(memory_before - memory_after, 1)
        base["freed_mb"] = freed
        if freed >= max(evidence["growth_mb"] / 2, 1):
            return {**base, "status": "completed",
                    "message": f"{info['name']} restarted; it now uses {memory_after} MB instead of "
                               f"{memory_before} MB ({freed} MB released)."}
        return {**base, "status": "partial",
                "reason": f"{info['name']} restarted, but only {freed} MB was released "
                          f"({memory_before} -> {memory_after} MB)."}

    cpu_after, _system = measure_cpu(new_process)
    base["process_cpu_after"] = cpu_after
    if cpu_after is None:
        return {**base, "status": "unverified", "reason": "The app restarted, but its CPU could not be measured."}
    if cpu_after < spike_threshold:
        return {**base, "status": "completed",
                "message": f"{info['name']} restarted; CPU use fell from {cpu_before}% to {cpu_after}%."}
    return {**base, "status": "partial",
            "reason": f"{info['name']} restarted, but it is still busy ({cpu_after}% CPU). Manual review is needed."}


def restart_leaking_app(pid, expected_name):
    return _graceful_restart(LEAK_ACTION, pid, expected_name)


def restart_runaway_app(pid, expected_name):
    return _graceful_restart(SPIKE_ACTION, pid, expected_name)
