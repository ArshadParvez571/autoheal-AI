"""Scheduled task management (PowerShell and processes mocked; no real task changes)."""
import json

import pytest

from agent import agent_controller
from healing import auto_repair, scheduled_tasks as tasks
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability

HELPER = "\\Vendor\\HelperDaily"


def task(path, name, state="Ready", execute=r"C:\Program Files\Vendor\helper.exe", author="Vendor"):
    return {"path": path, "name": name, "state": state, "author": author,
            "actions": [{"execute": execute, "arguments": "--daily"}], "triggers": ["Daily"]}


class FakeScheduler:
    def __init__(self):
        self.tasks = [task("\\Vendor\\", "HelperDaily"),
                      task("\\", "Vendor Update Task"),
                      task("\\", "MSTask", author="Microsoft Corporation"),
                      task("\\", "WinTool", execute=r"C:\Windows\System32\tool.exe"),
                      task("\\", "ComTask", execute=""),
                      task("\\Microsoft\\Windows\\", "Defrag"),
                      task("\\Vendor\\", "OldJob", state="Disabled")]
        self.scripts = []
        self.change_fails = None
        self.ignore = False
        self.list_rc = 0

    def run(self, script, *, timeout):
        self.scripts.append(script)
        if script.startswith("$ErrorActionPreference"):
            return {"returncode": self.list_rc, "stdout": json.dumps(self.tasks), "stderr": "boom"}
        if script.startswith(("Disable-ScheduledTask", "Enable-ScheduledTask")):
            if self.change_fails:
                return {"returncode": 1, "stdout": "", "stderr": self.change_fails}
            if not self.ignore:
                for item in self.tasks:
                    if f"'{item['path']}'" in script and f"'{item['name']}'" in script:
                        item["state"] = "Ready" if script.startswith("Enable") else "Disabled"
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if script.startswith("(Get-ScheduledTask"):
            for item in self.tasks:
                if f"'{item['path']}'" in script and f"'{item['name']}'" in script:
                    return {"returncode": 0, "stdout": item["state"] + "\n", "stderr": ""}
            return {"returncode": 1, "stdout": "", "stderr": "not found"}
        raise AssertionError(script)

    def changes(self):
        return [s for s in self.scripts if s.startswith(("Disable-", "Enable-"))]


@pytest.fixture
def sched(monkeypatch):
    fake = FakeScheduler()
    monkeypatch.setattr(tasks, "run_powershell", fake.run)
    monkeypatch.setattr(tasks.psutil, "process_iter", lambda attrs: [])
    monkeypatch.setattr(tasks.config, "SCHEDULED_TASK_MANAGEMENT_ENABLED", True)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    return fake


def listed():
    return {item["task_id"]: item for item in tasks.list_scheduled_tasks()["tasks"]}


# ---- ids and listing ----------------------------------------------------------------

@pytest.mark.parametrize("task_id, expected", [
    (HELPER, ("\\Vendor\\", "HelperDaily")), ("\\Root Task", ("\\", "Root Task")),
    ("\\Microsoft\\Windows\\Defrag", (None, None)), ("Vendor\\Task", (None, None)),
    ("\\Vendor\\", (None, None)), ("\\Vendor\\bad\nname", (None, None)), (None, (None, None))])
def test_split_task_id(task_id, expected):
    assert tasks.split_task_id(task_id) == expected


def test_microsoft_folder_is_never_listed_and_rules_protect(sched):
    items = listed()
    assert not any(key.lower().startswith("\\microsoft\\") for key in items)
    assert items[HELPER]["protected"] is False and items[HELPER]["triggers"] == ["Daily"]
    for key in ("\\Vendor Update Task", "\\MSTask", "\\WinTool", "\\ComTask"):
        assert items[key]["protected"] is True, key
    assert items["\\Vendor\\OldJob"]["enabled"] is False


def test_single_task_json_object_is_accepted(sched):
    sched.tasks = task("\\Vendor\\", "HelperDaily")            # PowerShell returns one object
    assert list(listed()) == [HELPER]


def test_listing_failure_is_reported(sched):
    sched.list_rc = 1
    result = tasks.list_scheduled_tasks()
    assert result["status"] == "failed" and "boom" in result["reason"]


# ---- repairs -------------------------------------------------------------------------

def test_disable_uses_quoted_fixed_command_and_verifies(sched):
    result = tasks.disable_scheduled_task(HELPER)
    assert result["status"] == "completed" and result["state_after"] == "Disabled"
    assert sched.changes() == ["Disable-ScheduledTask -TaskPath '\\Vendor\\' -TaskName 'HelperDaily' "
                               "-ErrorAction Stop | Out-Null"]
    assert result["undo_action"] == "enable_scheduled_task"


def test_enable_undoes(sched):
    result = tasks.enable_scheduled_task("\\Vendor\\OldJob")
    assert result["status"] == "completed" and result["state_after"] == "Ready"


def test_already_disabled_changes_nothing(sched):
    assert tasks.disable_scheduled_task("\\Vendor\\OldJob")["status"] == "already_at_target"
    assert sched.changes() == []


@pytest.mark.parametrize("task_id", ["\\Vendor Update Task", "\\MSTask", "\\WinTool", "\\ComTask",
                                     "\\Microsoft\\Windows\\Defrag"])
def test_protected_tasks_are_blocked(sched, task_id):
    assert tasks.disable_scheduled_task(task_id)["status"] == "blocked"
    assert sched.changes() == []


def test_missing_task_is_stale(sched):
    assert tasks.disable_scheduled_task("\\Vendor\\Gone")["status"] == "stale_target"


def test_access_denied_gives_admin_hint(sched):
    sched.change_fails = "Access is denied. 0x80070005"
    result = tasks.disable_scheduled_task(HELPER)
    assert result["status"] == "failed" and "administrator" in result["reason"]


def test_command_success_without_state_change_is_failure(sched):
    sched.ignore = True
    assert tasks.disable_scheduled_task(HELPER)["status"] == "failed"


def test_switch_off_blocks(sched, monkeypatch):
    monkeypatch.setattr(tasks.config, "SCHEDULED_TASK_MANAGEMENT_ENABLED", False)
    assert tasks.disable_scheduled_task(HELPER)["status"] == "blocked" and sched.scripts == []


def test_quotes_in_task_names_are_escaped(sched):
    sched.tasks.append(task("\\Vendor\\", "It's Daily"))
    tasks.disable_scheduled_task("\\Vendor\\It's Daily")
    assert "-TaskName 'It''s Daily'" in sched.changes()[0]


# ---- router / approval / gate / AI --------------------------------------------------------

def approved(action, task_id):
    return {**build_approval_request(action, target_device=task_id), "approved": True}


def test_router_needs_exact_task_approval(sched):
    result = auto_repair.execute_auto_repair("disable_scheduled_task", {}, target_device=HELPER,
                                             approval=approved("disable_scheduled_task", "\\Vendor\\OldJob"))
    assert result["status"] == "awaiting_approval" and sched.changes() == []


def test_router_runs_approved_change(sched):
    result = auto_repair.execute_auto_repair("disable_scheduled_task", {}, target_device=HELPER,
                                             approval=approved("disable_scheduled_task", HELPER))
    assert result["status"] == "completed"


@pytest.mark.parametrize("bad", [None, "", "Vendor\\Task", "\\Microsoft\\Windows\\Defrag"])
def test_gate_rejects_bad_task_ids(sched, bad):
    result = auto_repair.execute_auto_repair("disable_scheduled_task", {}, target_device=bad,
                                             approval=approved("disable_scheduled_task", bad))
    assert result["status"] == "blocked" and sched.changes() == []


def test_registry_and_ai_validator():
    assert get_capability("disable_scheduled_task").domain == "workload"
    proposal = {"issue": "High CPU Usage", "selected_action": "disable_scheduled_task",
                "target_device": HELPER, "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"cpu": 95}, [])["selected_action"] == "manual_review"
