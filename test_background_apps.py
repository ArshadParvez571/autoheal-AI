"""Background app permission repair (registry, processes and windows mocked)."""
from types import SimpleNamespace

import pytest

from agent import agent_controller
from healing import auto_repair, background_apps as bg
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability

PHONE = "Microsoft.YourPhone_8wekyb3d8bbwe"
XAML = "Microsoft.UI.Xaml.2.8_8wekyb3d8bbwe"
EXE = r"C:\Program Files\WindowsApps\Microsoft.YourPhone_1.24.1_x64__8wekyb3d8bbwe\PhoneExperienceHost.exe"


class FakeRegistry:
    def __init__(self):
        self.apps = {PHONE: {}, XAML: {}, "Contoso.Weather_abcdefghjkmnp": {"Disabled": 1, "DisabledByUser": 1}}
        self.writes = []
        self.fail = None
        self.ignore = False

    def read(self, family):
        return {k: v for k, v in self.apps.get(family, {}).items() if k in ("Disabled", "DisabledByUser")}

    def never(self, family):
        if self.fail:
            raise self.fail
        self.writes.append(("never", family))
        if not self.ignore:
            self.apps.setdefault(family, {}).update({"Disabled": 1, "DisabledByUser": 1})

    def remove(self, family):
        self.writes.append(("remove", family))
        if not self.ignore:
            for key in ("Disabled", "DisabledByUser"):
                self.apps.get(family, {}).pop(key, None)


@pytest.fixture
def reg(monkeypatch):
    fake = FakeRegistry()
    monkeypatch.setattr(bg, "_registry_apps", lambda: {k: dict(v) for k, v in fake.apps.items()})
    monkeypatch.setattr(bg, "_read_values", fake.read)
    monkeypatch.setattr(bg, "_write_never", fake.never)
    monkeypatch.setattr(bg, "_remove_values", fake.remove)
    monkeypatch.setattr(bg, "_windowed_pids", lambda: set())
    process = SimpleNamespace(info={"pid": 77, "name": "PhoneExperienceHost.exe", "exe": EXE,
                                    "username": "PC\\me", "memory_info": SimpleNamespace(rss=150 * 1024 * 1024)})
    monkeypatch.setattr(bg.psutil, "process_iter", lambda attrs: [process])
    monkeypatch.setattr(bg.config, "BACKGROUND_APP_MANAGEMENT_ENABLED", True)
    return fake


def apps():
    return {app["family"]: app for app in bg.list_background_apps()["apps"]}


# ---- helpers / listing ---------------------------------------------------------------

@pytest.mark.parametrize("exe, family", [
    (EXE, PHONE),
    (r"C:\Program Files\App\app.exe", None),
    (r"C:\Program Files\WindowsApps\bad\x.exe", None),
    (None, None)])
def test_family_from_exe(exe, family):
    assert bg.family_from_exe(exe) == family


@pytest.mark.parametrize("value, ok", [(PHONE, True), ("Microsoft.YourPhone", False),
                                       ("x_ABCDEFGHJKMNP", False), ("..\\evil_8wekyb3d8bbwe", False),
                                       (None, False)])
def test_family_name_validation(value, ok):
    assert bg.valid_family_name(value) is ok


def test_listing_shows_permission_running_ram_and_protection(reg):
    listed = apps()
    assert listed[PHONE]["background_allowed"] is True and listed[PHONE]["running_pids"] == [77]
    assert listed[PHONE]["ram_mb"] == 150.0
    assert listed[XAML]["protected"] is True
    assert listed["Contoso.Weather_abcdefghjkmnp"]["background_allowed"] is False


def test_listing_failure_is_reported(monkeypatch):
    monkeypatch.setattr(bg, "_registry_apps", lambda: (_ for _ in ()).throw(OSError("denied")))
    assert bg.list_background_apps()["status"] == "failed"


# ---- repairs ------------------------------------------------------------------------

def test_disable_sets_never_and_verifies(reg):
    result = bg.disable_background_app(PHONE)
    assert result["status"] == "completed" and result["background_allowed"] is False
    assert reg.writes == [("never", PHONE)]
    assert result["undo_action"] == "allow_background_app" and "150.0 MB" in result["message"]
    assert apps()[PHONE]["background_allowed"] is False


def test_allow_returns_to_windows_default(reg):
    result = bg.allow_background_app("Contoso.Weather_abcdefghjkmnp")
    assert result["status"] == "completed"
    assert reg.writes == [("remove", "Contoso.Weather_abcdefghjkmnp")]
    assert result["previous_values"] == {"Disabled": 1, "DisabledByUser": 1}


def test_already_off_changes_nothing(reg):
    result = bg.disable_background_app("Contoso.Weather_abcdefghjkmnp")
    assert result["status"] == "already_at_target" and reg.writes == []


def test_protected_framework_is_blocked(reg):
    assert bg.disable_background_app(XAML)["status"] == "blocked" and reg.writes == []


def test_invalid_or_unknown_package(reg):
    assert bg.disable_background_app("not a package")["status"] == "blocked"
    assert bg.disable_background_app("Gone.App_abcdefghjkmnp")["status"] == "stale_target"
    assert reg.writes == []


def test_switch_off_blocks(reg, monkeypatch):
    monkeypatch.setattr(bg.config, "BACKGROUND_APP_MANAGEMENT_ENABLED", False)
    assert bg.disable_background_app(PHONE)["status"] == "blocked" and reg.writes == []


def test_write_failure(reg):
    reg.fail = PermissionError("Access is denied")
    result = bg.disable_background_app(PHONE)
    assert result["status"] == "failed" and "Access is denied" in result["reason"]


def test_read_back_mismatch_is_failure(reg):
    reg.ignore = True
    assert bg.disable_background_app(PHONE)["status"] == "failed"


# ---- router / approval / gate / AI -------------------------------------------------------

def approved(action, family):
    return {**build_approval_request(action, target_device=family), "approved": True}


def test_router_needs_exact_package_approval(reg):
    result = auto_repair.execute_auto_repair("disable_background_app", {}, target_device=PHONE,
                                             approval=approved("disable_background_app", XAML))
    assert result["status"] == "awaiting_approval" and reg.writes == []


def test_router_runs_approved_change(reg):
    result = auto_repair.execute_auto_repair("disable_background_app", {}, target_device=PHONE,
                                             approval=approved("disable_background_app", PHONE))
    assert result["status"] == "completed"


@pytest.mark.parametrize("bad", [None, "", "Microsoft.YourPhone", "a;b_8wekyb3d8bbwe"])
def test_gate_rejects_malformed_package(reg, bad):
    result = auto_repair.execute_auto_repair("disable_background_app", {}, target_device=bad,
                                             approval=approved("disable_background_app", bad))
    assert result["status"] == "blocked" and reg.writes == []


def test_registry_and_ai_validator():
    assert get_capability("disable_background_app").domain == "ram"
    assert get_capability("allow_background_app").domain == "workload"
    proposal = {"issue": "High RAM Usage", "selected_action": "disable_background_app",
                "target_device": PHONE, "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"ram": 95}, [])["selected_action"] == "manual_review"
