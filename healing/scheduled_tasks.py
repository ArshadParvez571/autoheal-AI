"""Scheduled tasks: list third-party tasks, and turn one off or on again.

Many apps install scheduled tasks that start helpers at sign-in, when the PC is
idle, or every hour. Turning one off (Disable-ScheduledTask) keeps the task, so
it can be turned on again here or in Task Scheduler.

Protection rules (a protected task is listed but never offered):
- every task under ``\\Microsoft\\`` is never even listed (Windows' own tasks);
- tasks whose author is Microsoft, whose program runs from the Windows folder,
  or whose program cannot be identified (COM handlers);
- tasks whose name, path or program contains a word from
  ``config.SCHEDULED_TASK_PROTECTED_WORDS`` (updates, security, backup, drivers).

Commands are fixed PowerShell templates; the task path and name are validated
and quoted. Disabling does not stop a copy that is running right now. Tasks
created for all users may need AutoHeal to run as administrator.
"""

import json
import os
import re

import psutil

import config
from healing.os_command import CommandRejected, output_text, powershell_quote, run_powershell


DISABLE_ACTION = "disable_scheduled_task"
ENABLE_ACTION = "enable_scheduled_task"
LIST_TIMEOUT_SECONDS = 60
CHANGE_TIMEOUT_SECONDS = 30
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

_LIST_SCRIPT = r"""$ErrorActionPreference = 'Stop'
$items = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  [pscustomobject]@{
    path = [string]$_.TaskPath; name = [string]$_.TaskName; state = [string]$_.State
    author = [string]$_.Author
    actions = @($_.Actions | ForEach-Object { [pscustomobject]@{ execute = [string]$_.Execute; arguments = [string]$_.Arguments } })
    triggers = @($_.Triggers | ForEach-Object { ($_.CimClass.CimClassName -replace '^MSFT_Task', '') -replace 'Trigger$', '' })
  }
})
ConvertTo-Json -InputObject $items -Depth 4 -Compress"""


def split_task_id(task_id):
    """'\\Folder\\Name' -> ('\\Folder\\', 'Name'), or (None, None) if invalid."""
    if (not isinstance(task_id, str) or not task_id.startswith("\\") or len(task_id) > 260
            or _CONTROL.search(task_id) or task_id.lower().startswith("\\microsoft\\")):
        return None, None
    index = task_id.rfind("\\")
    path, name = task_id[:index + 1], task_id[index + 1:]
    if not name.strip():
        return None, None
    return path, name


def _windows_folder():
    return os.path.normcase(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows")


def protection_reason(task):
    path = task.get("path") or ""
    if path.lower().startswith("\\microsoft\\"):
        return "Windows task (\\Microsoft\\ folder)."
    if "microsoft" in (task.get("author") or "").lower():
        return "Created by Microsoft."
    programs = [os.path.expandvars((action.get("execute") or "").strip().strip('"'))
                for action in task.get("actions") or []]
    if not programs or not all(programs):
        return "The program it runs could not be identified."
    for program in programs:
        if os.path.normcase(program).startswith(_windows_folder() + os.sep) or not os.path.dirname(program):
            return "Runs a Windows program (or one without a confirmed location)."
    text = " ".join([path, task.get("name") or "", *programs]).casefold()
    for word in getattr(config, "SCHEDULED_TASK_PROTECTED_WORDS", ()):
        if word.casefold() in text:
            return f"Protected task (matches '{word}')."
    return ""


def _running_ram(programs):
    names = {os.path.basename(program).lower() for program in programs if program}
    pids, rss = [], 0
    if not names:
        return pids, 0.0
    for process in psutil.process_iter(["pid", "name", "memory_info"]):
        if (process.info.get("name") or "").lower() in names:
            pids.append(process.info.get("pid"))
            rss += getattr(process.info.get("memory_info"), "rss", 0) or 0
    return pids, round(rss / (1024 * 1024), 1)


def _parse(stdout):
    data = json.loads(stdout or "[]")
    if isinstance(data, dict):
        data = [data]
    return [item for item in data if isinstance(item, dict)]


def list_scheduled_tasks(include_running=True):
    """Read-only: third-party scheduled tasks with state, triggers and protection."""
    try:
        result = run_powershell(_LIST_SCRIPT, timeout=LIST_TIMEOUT_SECONDS)
    except Exception as error:
        return {"status": "failed", "tasks": [], "reason": f"Scheduled tasks could not be listed: {error}"}
    if result.get("returncode") != 0:
        return {"status": "failed", "tasks": [],
                "reason": "Scheduled tasks could not be listed: "
                          f"{((result.get('stderr') or '').strip() or output_text(result))[:300]}"}
    try:
        raw = _parse(result.get("stdout"))
    except ValueError:
        return {"status": "failed", "tasks": [], "reason": "Task Scheduler returned unreadable data."}
    tasks = []
    for item in raw:
        task_id = (item.get("path") or "") + (item.get("name") or "")
        if split_task_id(task_id) == (None, None):
            continue                                     # \Microsoft\ or malformed: never listed
        actions = item.get("actions") if isinstance(item.get("actions"), list) else []
        task = {"task_id": task_id, "path": item.get("path"), "name": item.get("name"),
                "state": item.get("state") or "Unknown", "author": item.get("author") or "",
                "actions": actions,
                "triggers": [str(t) for t in item.get("triggers") or [] if t],
                "program": "; ".join(f"{a.get('execute') or ''} {a.get('arguments') or ''}".strip()
                                     for a in actions if isinstance(a, dict))}
        task["protected_reason"] = protection_reason(task)
        task["protected"] = bool(task["protected_reason"])
        task["enabled"] = task["state"] != "Disabled"
        if include_running:
            programs = [os.path.expandvars((a.get("execute") or "").strip().strip('"'))
                        for a in actions if isinstance(a, dict)]
            try:
                task["running_pids"], task["ram_mb"] = _running_ram(programs)
            except Exception:
                task["running_pids"], task["ram_mb"] = None, None
        tasks.append(task)
    tasks.sort(key=lambda task: (task["protected"], task["task_id"].lower()))
    return {"status": "completed", "tasks": tasks}


def _task_state(path, name):
    script = (f"(Get-ScheduledTask -TaskPath {powershell_quote(path)} "
              f"-TaskName {powershell_quote(name)} -ErrorAction Stop).State.ToString()")
    try:
        result = run_powershell(script, timeout=CHANGE_TIMEOUT_SECONDS)
    except Exception:
        return None
    if result.get("returncode") != 0:
        return None
    return (result.get("stdout") or "").strip() or None


def _change(task_id, enable):
    action = ENABLE_ACTION if enable else DISABLE_ACTION
    blocked = {"status": "blocked", "action": action, "task_id": task_id, "execution_attempted": False}
    if getattr(config, "SCHEDULED_TASK_MANAGEMENT_ENABLED", False) is not True:
        return {**blocked, "reason": "Scheduled task management is disabled in config.py."}
    path, name = split_task_id(task_id)
    if path is None:
        return {**blocked, "reason": "Invalid or protected scheduled task."}
    listing = list_scheduled_tasks(include_running=False)
    if listing.get("status") != "completed":
        return {**blocked, "reason": listing.get("reason") or "Scheduled tasks could not be re-checked."}
    task = next((item for item in listing["tasks"] if item["task_id"] == task_id), None)
    if task is None:
        return {**blocked, "status": "stale_target", "reason": "This scheduled task no longer exists."}
    if task["protected"]:
        return {**blocked, "reason": task["protected_reason"]}

    base = {"action": action, "task_id": task_id, "previous_state": task["state"],
            "undo_action": DISABLE_ACTION if enable else ENABLE_ACTION}
    if task["enabled"] == enable:
        return {**base, "status": "already_at_target", "execution_attempted": False,
                "message": f"The task is already {'on' if enable else 'off'}; nothing was changed."}
    verb = "Enable-ScheduledTask" if enable else "Disable-ScheduledTask"
    script = (f"{verb} -TaskPath {powershell_quote(path)} -TaskName {powershell_quote(name)} "
              "-ErrorAction Stop | Out-Null")
    try:
        result = run_powershell(script, timeout=CHANGE_TIMEOUT_SECONDS)
    except CommandRejected as error:
        return {**blocked, "reason": str(error)}
    except Exception as error:
        result = {"returncode": None, "stdout": "", "stderr": str(error)}
    state = _task_state(path, name)
    base.update({"execution_attempted": True, "state_after": state,
                 "command_returncode": result.get("returncode")})
    if state is None:
        return {**base, "status": "unverified",
                "reason": "The task's new state could not be read back."}
    if (state != "Disabled") != enable:
        detail = output_text(result)
        hint = (" This task belongs to all users; run AutoHeal as administrator to change it."
                if "denied" in detail.lower() or "0x80070005" in detail else "")
        return {**base, "status": "failed",
                "reason": f"Task Scheduler still reports '{state}'.{hint}"
                          + (f" Windows said: {detail[:200]}" if detail else "")}
    message = ("The task is on again and will run on its schedule." if enable else
               "The task is off and will not start on its schedule."
               + (" A copy that is running right now is not stopped." if task["state"] == "Running" else ""))
    return {**base, "status": "completed", "enabled": enable, "message": message}


def disable_scheduled_task(task_id):
    return _change(task_id, enable=False)


def enable_scheduled_task(task_id):
    return _change(task_id, enable=True)
