"""Browser memory inventory and policy settings (registry and processes mocked)."""
from types import SimpleNamespace

import psutil
import pytest

from agent import agent_controller
from healing import auto_repair, browser_memory as bm
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability

EDGE = r"Software\Policies\Microsoft\Edge"


class FakeRegistry:
    def __init__(self):
        self.values = {}            # (scope, path, name) -> value
        self.fail = set()

    def get(self, scope, path, name):
        return self.values.get((scope, path, name))

    def set(self, path, name, value):
        if name in self.fail:
            raise OSError("Access is denied")
        self.values[("HKCU", path, name)] = value

    def delete(self, path, name):
        self.values.pop(("HKCU", path, name), None)


def proc(pid, name, cmdline, mb):
    process = SimpleNamespace(info={"pid": pid, "name": name,
                                    "memory_info": SimpleNamespace(rss=mb * 1024 * 1024)})
    if isinstance(cmdline, Exception):
        def raise_it():
            raise cmdline
        process.cmdline = raise_it
    else:
        process.cmdline = lambda: cmdline
    return process


@pytest.fixture
def reg(monkeypatch):
    fake = FakeRegistry()
    monkeypatch.setattr(bm, "_get_value", fake.get)
    monkeypatch.setattr(bm, "_set_dword", fake.set)
    monkeypatch.setattr(bm, "_delete_value", fake.delete)
    monkeypatch.setattr(bm.config, "BROWSER_MEMORY_SETTINGS_ENABLED", True)
    processes = [proc(1, "msedge.exe", ["msedge.exe"], 100),
                 proc(2, "msedge.exe", ["msedge.exe", "--type=renderer"], 80),
                 proc(3, "msedge.exe", ["msedge.exe", "--type=renderer", "--extension-process"], 40),
                 proc(4, "brave.exe", ["brave.exe"], 200),
                 proc(5, "brave.exe", psutil.AccessDenied(5), 50),
                 proc(6, "notepad.exe", ["notepad.exe"], 10)]
    monkeypatch.setattr(bm.psutil, "process_iter", lambda attrs: processes)
    monkeypatch.setattr(bm, "_windowed_pids", lambda: {4})
    return fake


def rows():
    return {row["key"]: row for row in bm.list_browser_memory()["browsers"]}


# ---- inventory -----------------------------------------------------------------------

def test_inventory_counts_tabs_extensions_ram_and_background(reg):
    listed = rows()
    edge, brave = listed["edge"], listed["brave"]
    assert (edge["processes"], edge["tabs"], edge["extensions"], edge["ram_mb"]) == (3, 1, 1, 220.0)
    assert edge["background_only"] is True and brave["background_only"] is False
    assert brave["ram_mb"] == 250.0
    assert listed["firefox"]["settings_supported"] is False and listed["chrome"]["running"] is False


@pytest.mark.parametrize("cmdline, kind", [(["x"], "main"), (["x", "--type=renderer"], "tab"),
                                           (["x", "--type=renderer", "--extension-process"], "extension"),
                                           (["x", "--type=gpu-process"], "gpu"), (["x", "-contentproc"], "helper")])
def test_process_kind(cmdline, kind):
    assert bm._process_kind(cmdline) == kind


# ---- apply -----------------------------------------------------------------------------

def test_apply_creates_missing_values_verifies_and_records(reg):
    result = bm.apply_browser_memory_settings("edge")
    assert result["status"] == "completed"
    assert sorted(result["created"]) == ["BackgroundModeEnabled", "SleepingTabsEnabled", "StartupBoostEnabled"]
    assert reg.values[("HKCU", EDGE, "BackgroundModeEnabled")] == 0
    assert reg.values[("HKCU", EDGE, "SleepingTabsEnabled")] == 1
    assert "Managed by your organization" in result["message"] and result["effect_measured"] is False
    assert bm._load_record() == {"edge": ["BackgroundModeEnabled", "SleepingTabsEnabled", "StartupBoostEnabled"]}
    assert rows()["edge"]["settings_applied"] is True


def test_existing_user_value_is_never_changed(reg):
    reg.values[("HKCU", EDGE, "StartupBoostEnabled")] = 1          # the user's own choice
    result = bm.apply_browser_memory_settings("edge")
    assert result["status"] == "partial" and "StartupBoostEnabled" in result["left_alone"]
    assert reg.values[("HKCU", EDGE, "StartupBoostEnabled")] == 1


def test_machine_policy_is_never_touched(reg):
    reg.values[("HKLM", EDGE, "BackgroundModeEnabled")] = 1
    result = bm.apply_browser_memory_settings("edge")
    assert ("HKCU", EDGE, "BackgroundModeEnabled") not in reg.values
    assert "BackgroundModeEnabled" in result["left_alone"]


def test_already_applied_changes_nothing(reg):
    bm.apply_browser_memory_settings("chrome")
    assert bm.apply_browser_memory_settings("chrome")["status"] == "already_at_target"


def test_write_failure_is_reported(reg):
    reg.fail = {"BackgroundModeEnabled"}
    result = bm.apply_browser_memory_settings("chrome")
    assert result["status"] == "failed" and "Access is denied" in result["reason"]


def test_unsupported_browser_and_switch(reg, monkeypatch):
    assert bm.apply_browser_memory_settings("firefox")["status"] == "blocked"
    assert bm.apply_browser_memory_settings("unknown")["status"] == "blocked"
    monkeypatch.setattr(bm.config, "BROWSER_MEMORY_SETTINGS_ENABLED", False)
    assert bm.apply_browser_memory_settings("edge")["status"] == "blocked"
    assert reg.values == {}


# ---- undo ------------------------------------------------------------------------------

def test_undo_removes_only_values_autoheal_created(reg):
    reg.values[("HKCU", EDGE, "StartupBoostEnabled")] = 1          # user's own, pre-existing
    bm.apply_browser_memory_settings("edge")
    result = bm.undo_browser_memory_settings("edge")
    assert result["status"] == "completed"
    assert reg.values == {("HKCU", EDGE, "StartupBoostEnabled"): 1}
    assert bm._load_record() == {}


def test_undo_leaves_a_value_someone_changed_since(reg):
    bm.apply_browser_memory_settings("edge")
    reg.values[("HKCU", EDGE, "SleepingTabsEnabled")] = 0
    result = bm.undo_browser_memory_settings("edge")
    assert result["status"] == "partial" and result["left_alone"] == ["SleepingTabsEnabled"]
    assert reg.values[("HKCU", EDGE, "SleepingTabsEnabled")] == 0


def test_undo_without_changes_is_skipped(reg):
    assert bm.undo_browser_memory_settings("edge")["status"] == "skipped"


# ---- router / approval / gate / AI ---------------------------------------------------------

def approved(action, key):
    return {**build_approval_request(action, target_device=key), "approved": True}


def test_router_needs_exact_browser_approval(reg):
    result = auto_repair.execute_auto_repair("apply_browser_memory_settings", {}, target_device="edge",
                                             approval=approved("apply_browser_memory_settings", "chrome"))
    assert result["status"] == "awaiting_approval" and reg.values == {}


def test_router_runs_approved_settings(reg):
    result = auto_repair.execute_auto_repair("apply_browser_memory_settings", {}, target_device="edge",
                                             approval=approved("apply_browser_memory_settings", "edge"))
    assert result["status"] == "completed"


@pytest.mark.parametrize("bad", [None, "", "iexplore"])
def test_gate_rejects_unknown_browser(reg, bad):
    result = auto_repair.execute_auto_repair("apply_browser_memory_settings", {}, target_device=bad,
                                             approval=approved("apply_browser_memory_settings", bad))
    assert result["status"] == "blocked" and reg.values == {}


def test_registry_and_ai_validator():
    assert get_capability("apply_browser_memory_settings").domain == "ram"
    assert get_capability("undo_browser_memory_settings").domain == "workload"
    proposal = {"issue": "High RAM Usage", "selected_action": "apply_browser_memory_settings",
                "target_device": "edge", "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"ram": 95}, [])["selected_action"] == "manual_review"
