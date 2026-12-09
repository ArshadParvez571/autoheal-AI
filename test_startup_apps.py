"""Startup app management: listing, protection, disable/enable, router, approval.

The Windows registry, the Startup folders, process listing and the admin
check are replaced by an in-memory fake; nothing real is read or changed.
"""
from types import SimpleNamespace

import pytest

from agent import agent_controller
from healing import auto_repair, startup_apps
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability

APPROVED = startup_apps._APPROVED_PATH


class FakeWindows:
    def __init__(self):
        self.run = {("HKCU", startup_apps._RUN_PATH): [
            ("Discord", r'"C:\Users\me\AppData\Local\Discord\Update.exe" --processStart Discord.exe'),
            ("SecurityHealth", r"%windir%\system32\SecurityHealthSystray.exe"),
            ("Mystery", "mystery.exe /quiet"),
            ("WinTool", r"C:\Windows\System32\wintool.exe"),
        ], ("HKLM", startup_apps._RUN_PATH): [
            ("Updater", r'"C:\Program Files\Vendor\updater.exe" -bg'),
        ]}
        self.flags = {}
        self.folder = {}
        self.admin = False
        self.write_error = None
        self.ignore_writes = False
        self.writes = []
        self.processes = [SimpleNamespace(info={
            "pid": 500, "name": "Update.exe",
            "exe": r"C:\Users\me\AppData\Local\Discord\Update.exe",
            "memory_info": SimpleNamespace(rss=300 * 1024 * 1024)})]

    def values(self, scope, path):
        return list(self.run.get((scope, path), []))

    def get(self, scope, path, name):
        return self.flags.get((scope, path, name))

    def set(self, scope, path, name, data):
        if self.write_error:
            raise self.write_error
        self.writes.append((scope, path, name, data))
        if not self.ignore_writes:
            self.flags[(scope, path, name)] = data


@pytest.fixture
def fake(monkeypatch):
    windows = FakeWindows()
    monkeypatch.setattr(startup_apps, "_registry_values", windows.values)
    monkeypatch.setattr(startup_apps, "_registry_get_binary", windows.get)
    monkeypatch.setattr(startup_apps, "_registry_set_binary", windows.set)
    monkeypatch.setattr(startup_apps, "_folder_files", lambda folder: windows.folder.get(folder, []))
    monkeypatch.setattr(startup_apps, "_is_admin", lambda: windows.admin)
    monkeypatch.setattr(startup_apps.psutil, "process_iter", lambda attrs: list(windows.processes))
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("APPDATA", r"C:\Users\me\AppData\Roaming")
    monkeypatch.setenv("PROGRAMDATA", r"C:\ProgramData")
    monkeypatch.setattr(startup_apps.config, "STARTUP_APP_MANAGEMENT_ENABLED", True)
    return windows


def entries_by_id():
    return {entry["entry_id"]: entry for entry in startup_apps.list_startup_entries()["entries"]}


# ---- listing --------------------------------------------------------------------

def test_listing_shows_state_protection_and_running_ram(fake):
    entries = entries_by_id()
    discord = entries["HKCU:Run:Discord"]
    assert discord["enabled"] is True and discord["protected"] is False
    assert discord["running_pids"] == [500] and discord["ram_mb"] == 300.0
    assert entries["HKLM:Run:Updater"]["requires_admin"] is True


@pytest.mark.parametrize("entry_id", ["HKCU:Run:SecurityHealth", "HKCU:Run:Mystery", "HKCU:Run:WinTool"])
def test_windows_security_unknown_location_and_windows_folder_are_protected(fake, entry_id):
    assert entries_by_id()[entry_id]["protected"] is True


def test_startup_folder_entries_are_listed(fake):
    folder = r"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    fake.folder[folder] = ["Spotify.lnk", "desktop.ini"]
    entries = entries_by_id()
    assert "HKCU:StartupFolder:Spotify.lnk" in entries
    assert not any(key.endswith("desktop.ini") for key in entries)


@pytest.mark.parametrize("flag, enabled", [(None, True), (bytes([2]) + bytes(11), True),
                                           (bytes([6]) + bytes(11), True),
                                           (bytes([3]) + bytes(11), False)])
def test_flag_meaning(flag, enabled):
    assert startup_apps.is_enabled(flag) is enabled


@pytest.mark.parametrize("command, exe", [
    (r'"C:\A B\x.exe" --flag', r"C:\A B\x.exe"),
    (r"C:\Tools\y.exe -q", r"C:\Tools\y.exe"),
    ("", ""), (None, "")])
def test_executable_parsing(command, exe):
    assert startup_apps.executable_from_command(command) == exe


def test_disabled_value_has_odd_flag_and_timestamp():
    value = startup_apps.disabled_value(now=0)
    assert len(value) == 12 and value[0] == 3
    assert int.from_bytes(value[4:], "little") == 11644473600 * 10_000_000


# ---- disable / enable -------------------------------------------------------------

def test_disable_writes_flag_and_verifies(fake):
    result = startup_apps.disable_startup_app("HKCU:Run:Discord")
    assert result["status"] == "completed"
    assert result["enabled"] is False and result["undo_action"] == "enable_startup_app"
    assert result["estimated_ram_mb_next_sign_in"] == 300.0
    assert result["effect_measured"] is False          # honest: saving shows at next sign-in
    scope, path, name, data = fake.writes[0]
    assert (scope, path, name) == ("HKCU", APPROVED + r"\Run", "Discord") and data[0] == 3
    assert entries_by_id()["HKCU:Run:Discord"]["enabled"] is False


def test_enable_undoes_disable(fake):
    startup_apps.disable_startup_app("HKCU:Run:Discord")
    result = startup_apps.enable_startup_app("HKCU:Run:Discord")
    assert result["status"] == "completed"
    assert result["previous_value_hex"].startswith("03")
    assert entries_by_id()["HKCU:Run:Discord"]["enabled"] is True


def test_already_disabled_changes_nothing(fake):
    fake.flags[("HKCU", APPROVED + r"\Run", "Discord")] = bytes([3]) + bytes(11)
    result = startup_apps.disable_startup_app("HKCU:Run:Discord")
    assert result["status"] == "already_at_target"
    assert fake.writes == []


def test_protected_entry_is_blocked(fake):
    result = startup_apps.disable_startup_app("HKCU:Run:SecurityHealth")
    assert result["status"] == "blocked" and fake.writes == []


def test_missing_entry_is_stale(fake):
    result = startup_apps.disable_startup_app("HKCU:Run:Gone")
    assert result["status"] == "stale_target" and fake.writes == []


def test_machine_wide_entry_needs_admin(fake):
    result = startup_apps.disable_startup_app("HKLM:Run:Updater")
    assert result["status"] == "blocked" and "administrator" in result["reason"]
    fake.admin = True
    assert startup_apps.disable_startup_app("HKLM:Run:Updater")["status"] == "completed"


def test_config_switch_off_blocks(fake, monkeypatch):
    monkeypatch.setattr(startup_apps.config, "STARTUP_APP_MANAGEMENT_ENABLED", False)
    assert startup_apps.disable_startup_app("HKCU:Run:Discord")["status"] == "blocked"
    assert fake.writes == []


def test_write_failure_is_reported(fake):
    fake.write_error = PermissionError("Access is denied")
    result = startup_apps.disable_startup_app("HKCU:Run:Discord")
    assert result["status"] == "failed" and "Access is denied" in result["reason"]


def test_read_back_mismatch_is_failure(fake):
    fake.flags[("HKCU", APPROVED + r"\Run", "Discord")] = bytes([2]) + bytes(11)
    fake.ignore_writes = True
    result = startup_apps.disable_startup_app("HKCU:Run:Discord")
    assert result["status"] == "failed"


def test_missing_read_back_is_unverified(fake):
    fake.ignore_writes = True
    result = startup_apps.disable_startup_app("HKCU:Run:Discord")
    assert result["status"] == "unverified"


# ---- router, approval, gate, AI ---------------------------------------------------

def approved(action, entry_id):
    return {**build_approval_request(action, target_device=entry_id), "approved": True}


def test_router_needs_exact_entry_approval(fake):
    result = auto_repair.execute_auto_repair(
        "disable_startup_app", {}, target_device="HKCU:Run:Discord",
        approval=approved("disable_startup_app", "HKLM:Run:Updater"))
    assert result["status"] == "awaiting_approval" and fake.writes == []


def test_router_runs_approved_change(fake):
    result = auto_repair.execute_auto_repair(
        "disable_startup_app", {}, target_device="HKCU:Run:Discord",
        approval=approved("disable_startup_app", "HKCU:Run:Discord"))
    assert result["status"] == "completed"


@pytest.mark.parametrize("bad", [None, "", "Discord", "HKCU:Run:", "HKCU:Services:Discord"])
def test_gate_rejects_malformed_entry_ids(fake, bad):
    result = auto_repair.execute_auto_repair(
        "disable_startup_app", {}, target_device=bad, approval=approved("disable_startup_app", bad))
    assert result["status"] == "blocked" and fake.writes == []


def test_registry_entries_turning_off_is_ai_proposable_undo_is_dashboard_only():
    assert get_capability("disable_startup_app").domain == "ram"          # AI may propose; Python validates
    assert get_capability("enable_startup_app").domain == "workload"      # undo: never offered to the AI
    for action in ("disable_startup_app", "enable_startup_app"):
        capability = get_capability(action)
        assert capability.reversible and "STARTUP_APP_MANAGEMENT_ENABLED" in capability.config_switches


def test_ai_validator_refuses_startup_change_without_investigation_evidence():
    proposal = {"issue": "High RAM Usage", "selected_action": "disable_startup_app",
                "target_device": "HKCU:Run:Discord", "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"ram": 95}, [])["selected_action"] == "manual_review"
