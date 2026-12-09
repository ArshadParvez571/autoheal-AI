"""Mocked tests for driver reinstall and device enable (extended OS repairs 4 and 10).

The PnP snapshot, pnputil and PowerShell are all faked; nothing touches devices.
"""

import subprocess
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from healing import auto_repair, os_command, os_driver_healing as drivers, os_recovery_cooldown
from healing.os_extended_repairs import proposal_matches_finding
from healing.outcome_analysis import analyze_outcome
from healing.repair_approval import build_approval_request
from healing.repair_registry import TARGET_DEVICE, get_capability

REINSTALL, ENABLE = "reinstall_device_driver", "enable_windows_device"
DEVICE_ID = r"HID\VID_046D&PID_C52B&MI_00\7&2A1B&0&0000"
OTHER_ID = r"HID\VID_046D&PID_C52B&MI_01\7&2A1B&0&0001"


def device(code=28, cls="Mouse", name="Logitech USB Receiver", instance_id=DEVICE_ID, status="Error"):
    return {"instance_id": instance_id, "device_class": cls, "name": name,
            "status": "OK" if code == 0 else status, "config_manager_error_code": code}


def approved(action, instance_id=DEVICE_ID):
    return {**build_approval_request(action, target_device=instance_id), "approved": True}


class FakePnp:
    def __init__(self, states):
        self.states = list(states)      # snapshots returned in order (last one repeats)
        self.commands = []
        self.returncodes = {}
        self.timeout = False

    def snapshot(self, instance_id):
        item = self.states[0] if len(self.states) == 1 else self.states.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def run(self, argv, timeout=120):
        self.commands.append(list(argv))
        if self.timeout:
            raise subprocess.TimeoutExpired(argv, timeout)
        return {"returncode": self.returncodes.get(argv[1], 0), "stdout": "", "stderr": "err"}

    def powershell(self, script, timeout=60):
        self.commands.append(["powershell", script])
        return {"returncode": self.returncodes.get("powershell", 0), "stdout": "", "stderr": "denied"}


@pytest.fixture
def pnp(monkeypatch):
    monkeypatch.setattr(os_command, "run_fixed", lambda *a, **k: pytest.fail("real command attempted"))
    monkeypatch.setattr(drivers, "_sleep", lambda seconds: None)
    monkeypatch.setattr(config, "OS_ALLOW_DRIVER_REINSTALL", True)
    monkeypatch.setattr(config, "OS_ALLOW_DEVICE_ENABLE", True)
    # These tests cover the path without the driver store (Stage 3 has its own tests).
    monkeypatch.setattr(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", False)
    os_recovery_cooldown.clear()

    def install(*states):
        fake = FakePnp(states)
        monkeypatch.setattr(drivers, "_snapshot", fake.snapshot)
        monkeypatch.setattr(drivers, "_run", fake.run)
        monkeypatch.setattr(drivers, "_powershell", fake.powershell)
        return fake
    yield install
    os_recovery_cooldown.clear()


def reinstall(approval=None, admin=True, instance_id=DEVICE_ID):
    return drivers.reinstall_device_driver(instance_id, approval=approval, is_administrator=lambda: admin)


def enable(approval=None, admin=True, instance_id=DEVICE_ID):
    return drivers.enable_windows_device(instance_id, approval=approval, is_administrator=lambda: admin)


# ---- policy -----------------------------------------------------------------------

@pytest.mark.parametrize("dev, expected", [
    (device(18), REINSTALL), (device(28), REINSTALL), (device(22), ENABLE),
    (device(10), None), (device(43), None), (device(31), None), (device(0), None),
    (device(28, cls="Display", name="Basic Display"), None),
    (device(28, cls="Net", name="Intel Wi-Fi 6"), None),
    (device(22, cls="DiskDrive", name="Samsung SSD"), None),
    (device(28, cls="USB", name="USB Root Hub"), None),
    (device(28, cls="Mouse", name="Fingerprint sensor"), None),     # protected name term
    (device(28, cls="Unknown"), None),                                # outside safe classes
    (device(28, instance_id="bad id; Remove-Item"), None),          # invalid instance ID
    (device(28, instance_id=None), None), (None, None), ({}, None),
])
def test_driver_recovery_policy(dev, expected):
    assert drivers.driver_recovery_action(dev) == expected


# ---- reinstall healer --------------------------------------------------------------

def test_reinstall_requires_exact_device_approval(pnp):
    fake = pnp(device(28))
    assert reinstall()["status"] == "awaiting_approval"
    assert reinstall(approved(REINSTALL, OTHER_ID))["status"] == "awaiting_approval"
    assert reinstall(approved(ENABLE))["status"] == "awaiting_approval"
    assert fake.commands == []


def test_reinstall_rejects_malformed_target_before_anything(pnp):
    fake = pnp(device(28))
    result = reinstall(approved(REINSTALL), instance_id="X & del C:\\")
    assert result["status"] == "blocked" and fake.commands == []


def test_reinstall_requires_admin_and_switch(pnp, monkeypatch):
    fake = pnp(device(28))
    assert reinstall(approved(REINSTALL), admin=False)["status"] == "blocked"
    monkeypatch.setattr(config, "OS_ALLOW_DRIVER_REINSTALL", False)
    assert "OS_ALLOW_DRIVER_REINSTALL" in reinstall(approved(REINSTALL))["reason"]
    assert fake.commands == []


def test_reinstall_success_uses_exact_pnputil_commands(pnp):
    fake = pnp(device(28), device(28), device(0))
    result = reinstall(approved(REINSTALL))
    assert fake.commands == [["pnputil.exe", "/remove-device", DEVICE_ID], ["pnputil.exe", "/scan-devices"]]
    assert result["status"] == "completed" and result["verification_outcome"] == "verified"
    assert analyze_outcome(REINSTALL, result)["outcome"] == "resolved"
    assert os_recovery_cooldown.active(REINSTALL, DEVICE_ID)


def test_reinstall_never_deletes_driver_packages(pnp):
    fake = pnp(device(28), device(0))
    reinstall(approved(REINSTALL))
    flat = " ".join(" ".join(cmd) for cmd in fake.commands).lower()
    assert "/delete-driver" not in flat and "/add-driver" not in flat and "http" not in flat


@pytest.mark.parametrize("live, status", [
    (device(0), "already_healthy"),
    (device(10), "blocked"),                                  # code changed -> rescan policy, not reinstall
    (device(28, cls="Display", name="GPU"), "blocked"),
    (device(28, instance_id=OTHER_ID), "blocked"),           # identity mismatch
    (RuntimeError("Get-PnpDevice failed"), "blocked"),
])
def test_reinstall_live_precheck(pnp, live, status):
    fake = pnp(live)
    result = reinstall(approved(REINSTALL))
    assert result["status"] == status and fake.commands == []
    assert result["execution_attempted"] is False


def test_reinstall_remove_failure_reports_failed_and_rescans(pnp):
    fake = pnp(device(28))
    fake.returncodes["/remove-device"] = 5
    result = reinstall(approved(REINSTALL))
    assert result["status"] == "failed" and result["rollback_attempted"] is True
    assert fake.commands[-1] == ["pnputil.exe", "/scan-devices"]


def test_reinstall_timeout_is_failed(pnp):
    fake = pnp(device(28))
    fake.timeout = True
    result = reinstall(approved(REINSTALL))
    assert result["status"] == "failed" and "timed out" in result["reason"]


def test_reinstall_device_missing_after_rescan_fails_verification(pnp):
    pnp(device(28), RuntimeError("not found"))
    result = reinstall(approved(REINSTALL))
    assert result["status"] == "verification_failed" and "re-appeared" in result["reason"]


def test_reinstall_still_broken_fails_verification(pnp):
    pnp(device(28), device(28))
    result = reinstall(approved(REINSTALL))
    assert result["status"] == "verification_failed"
    assert result["verification"]["verified_config_manager_error_code"] == 28


def test_reinstall_cooldown_blocks_repeat(pnp):
    pnp(device(28), device(28), device(0))
    assert reinstall(approved(REINSTALL))["status"] == "completed"
    assert "cooldown" in reinstall(approved(REINSTALL))["reason"]


# ---- enable healer ----------------------------------------------------------------------

def test_enable_success_uses_quoted_fixed_script(pnp):
    fake = pnp(device(22), device(0))
    result = enable(approved(ENABLE))
    assert result["status"] == "completed"
    script = fake.commands[0][1]
    assert "Enable-PnpDevice -InstanceId '" + DEVICE_ID + "' -Confirm:$false" in script
    assert len(fake.commands) == 1


def test_enable_requires_approval_admin_and_switch(pnp, monkeypatch):
    fake = pnp(device(22))
    assert enable()["status"] == "awaiting_approval"
    assert enable(approved(REINSTALL))["status"] == "awaiting_approval"
    assert enable(approved(ENABLE), admin=False)["status"] == "blocked"
    monkeypatch.setattr(config, "OS_ALLOW_DEVICE_ENABLE", False)
    assert enable(approved(ENABLE))["status"] == "blocked"
    assert fake.commands == []


def test_enable_blocks_protected_or_non_disabled_devices(pnp):
    fake = pnp(device(22, cls="Net", name="Ethernet"))
    assert enable(approved(ENABLE))["status"] == "blocked"
    fake2 = pnp(device(28))
    assert enable(approved(ENABLE))["status"] == "blocked"
    assert fake.commands == [] and fake2.commands == []


def test_enable_failure_and_unverified(pnp):
    fake = pnp(device(22))
    fake.returncodes["powershell"] = 1
    assert enable(approved(ENABLE))["status"] == "failed"
    os_recovery_cooldown.clear()
    pnp(device(22), device(22))
    assert enable(approved(ENABLE))["status"] == "verification_failed"


# ---- registry / routing / scan / validator ----------------------------------------------

@pytest.mark.parametrize("action", [REINSTALL, ENABLE])
def test_registered_device_capabilities(action):
    capability = get_capability(action)
    assert capability.domain == "os" and capability.target_kind == TARGET_DEVICE
    assert capability.requires_admin and capability.parameters == ()
    assert action in agent_controller.OS_DECISION_ACTIONS


@pytest.mark.parametrize("action, healer", [(REINSTALL, "reinstall_device_driver"),
                                            (ENABLE, "enable_windows_device")])
@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_execute_auto_repair_routes_exact_device(action, healer):
    with patch.object(drivers, healer, return_value={"status": "completed"}) as mocked:
        assert auto_repair.execute_auto_repair(action, {}, target_device=DEVICE_ID)["status"] == "awaiting_approval"
        wrong = auto_repair.execute_auto_repair(action, {}, target_device=OTHER_ID, approval=approved(action))
        assert wrong["status"] == "awaiting_approval"
        approval = approved(action)
        assert auto_repair.execute_auto_repair(action, {}, target_device=DEVICE_ID,
                                               approval=approval) == {"status": "completed"}
    mocked.assert_called_once_with(DEVICE_ID, approval=approval)


@patch("healing.safety_gate._remote_session", new=lambda: False)
@patch("healing.safety_gate._is_admin", new=lambda: True)
def test_gate_blocks_missing_device_target():
    with patch.object(drivers, "reinstall_device_driver") as mocked:
        approval = {**build_approval_request(REINSTALL), "approved": True}
        result = auto_repair.execute_auto_repair(REINSTALL, {}, approval=approval)
    assert result["status"] == "blocked" and not mocked.called


def device_report(*devices):
    return {"device_health": {"devices": [{**item, "has_error": True} for item in devices]}}


@pytest.fixture
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


def test_scan_proposes_the_right_action_per_device(clean_cooldown):
    scan = os_repairs.collect_os_repair_scan(device_report(
        device(28), device(22, instance_id=OTHER_ID, name="Logitech USB Receiver"),
        device(28, cls="Display", name="GPU", instance_id=r"PCI\VEN_10DE&DEV_1\3&1")))
    by_device = {item["target_device"]: item["selected_action"] for item in scan["proposals"]}
    assert by_device == {DEVICE_ID: REINSTALL, OTHER_ID: ENABLE}
    assigned = os_repairs.assign_os_proposals(scan["issues"], scan["proposals"])
    for index, proposal in assigned.items():
        assert scan["issues"][index]["instance_id"] == proposal["target_device"]   # same name, exact ID
    assert {os_repairs.os_repair_action_label(item) for item in scan["proposals"]} == {
        "Reinstall Device Driver", "Enable Device"}


def test_proposal_never_matches_a_same_named_other_device(clean_cooldown):
    scan = os_repairs.collect_os_repair_scan(device_report(device(28)))
    proposal = scan["proposals"][0]
    twin = {**next(item for item in scan["issues"] if item["category"] == "Device"), "instance_id": OTHER_ID}
    assert not proposal_matches_finding(proposal, twin)


def ai_decision(issue, action, target):
    return {
        "issue_id": agent_controller._os_finding_id(issue),
        "diagnosis": "The mouse receiver has no driver (code 28).",
        "supporting_evidence": [{"tool": "investigate_hardware_devices", "path": "/devices/0/device/instance_id"}],
        "possible_causes": ["Driver missing"], "unknowns": [], "repair_required": True,
        "selected_action": action, "target": target, "parameters": {},
        "reason": "Reinstall the driver.", "confidence": "high",
        "manual_review": {"required": False, "recommendation": ""},
    }


def validate(target, action=REINSTALL):
    scan = os_repairs.collect_os_repair_scan(device_report(device(28)))
    issue = next(item for item in scan["issues"] if item["category"] == "Device")
    investigations = [{"tool": "investigate_hardware_devices",
                       "result": {"devices": [{"device": {"instance_id": DEVICE_ID}}]}}]
    chosen = ai_decision(issue, action, target)
    # The AI must name the Python-built candidate it chose (candidate_id).
    chosen["candidate_id"] = next((item["proposal_id"] for item in agent_controller.os_repair_candidates(
        issue, scan["proposals"]) if item["selected_action"] == action), None)
    return agent_controller.validate_os_decision(
        chosen, {"os_findings": [issue], "os_proposals": scan["proposals"]},
        investigations)


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_accepts_exact_device_target(clean_cooldown):
    result = validate({"device_instance_id": DEVICE_ID})
    assert result["selected_action"] == REINSTALL and result["target_device"] == DEVICE_ID


@pytest.mark.parametrize("target", [
    {}, {"device_instance_id": OTHER_ID}, {"device_instance_id": DEVICE_ID, "force": True},
    {"instance_id": DEVICE_ID},
])
@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_rejects_other_targets(clean_cooldown, target):
    assert validate(target)["selected_action"] == "manual_review"


@patch("healing.os_command.is_administrator", new=lambda: True)
def test_validator_rejects_enable_for_code_28(clean_cooldown):
    assert validate({"device_instance_id": DEVICE_ID}, action=ENABLE)["selected_action"] == "manual_review"
