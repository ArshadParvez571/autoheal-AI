"""Stage 2: enable/rescan for verified USB peripheral devices (off by default).

Every Windows call is mocked: no device is queried, enabled or rescanned.
"""

import itertools
from unittest.mock import patch

import pytest

import config
from healing import device_policy as policy
from healing import os_device_healing, os_driver_healing, os_recovery_cooldown
from healing.os_extended_repairs import finding_justifies
from healing.repair_approval import build_approval_request
from test_device_disabled_detection import USB_ID, device_entry, scan_for, usb_disabled

HWIDS = [r"USB\VID_174F&PID_243F&REV_0001", r"USB\VID_174F&PID_243F"]


def usb(code=22, name="USB Composite Device", instance_id=USB_ID, hardware_ids=HWIDS, device_class="USB",
        status="Error"):
    return {"device_class": device_class, "config_manager_error_code": code, "name": name,
            "instance_id": instance_id, "hardware_ids": hardware_ids, "status": status}


@pytest.fixture
def switch_on():
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", True):
        yield


@pytest.fixture
def switch_off():
    """Pin the switch off: config.py may have it on, but these tests check the off state."""
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False):
        yield


@pytest.fixture(autouse=True)
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


# ------------------------------------------------------------ the switch
def test_switch_off_disables_usb_peripheral_recovery(switch_off):
    assert policy.usb_peripheral_recovery_enabled() is False
    assert policy.decide(policy.ENABLE, usb())["state"] == "protected"


@pytest.mark.parametrize("value", [False, None, 1, "True", "yes"])
def test_anything_but_true_keeps_usb_blocked(value):
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", value):
        assert policy.decide(policy.ENABLE, usb())["state"] == "protected"
        assert os_driver_healing.driver_recovery_action(usb()) is None


def test_switch_off_keeps_the_usb_device_in_manual_recovery(switch_off):
    _, scan = scan_for(usb_disabled())
    assert scan["proposals"] == [] and device_entry(scan)["finding_bucket"] == "manual_recovery"


# ------------------------------------------------- allowed with the switch
def test_enable_is_allowed_for_a_verified_usb_peripheral(switch_on):
    decision = policy.decide(policy.ENABLE, usb())
    assert decision["allowed"] is True and decision["usb_peripheral"] is True
    assert decision["level"] == "user_approved"
    assert os_driver_healing.driver_recovery_action(usb()) == policy.ENABLE


@pytest.mark.parametrize("code", [10, 43])
def test_rescan_is_allowed_for_a_verified_usb_peripheral(switch_on, code):
    result = os_device_healing.classify_device(usb(code=code))
    assert result["state"] == "recoverable_candidate" and result["action"] == policy.RESCAN
    assert result["usb_peripheral"] is True


@pytest.mark.parametrize("code", [18, 28, 31, 45])
def test_driver_reinstall_and_other_codes_stay_blocked_for_usb(switch_on, code):
    assert policy.decide(policy.REINSTALL, usb(code=code))["allowed"] is False
    assert os_driver_healing.driver_recovery_action(usb(code=code)) is None
    assert os_device_healing.classify_device(usb(code=code)).get("action") is None


def test_ai_validator_eligibility_uses_the_same_rule(switch_on):
    finding = {"category": "Device", "target": "Generic USB label", "device_name": "USB Composite Device",
               "device_class": "USB", "error_code": 22, "instance_id": USB_ID, "hardware_ids": HWIDS,
               "status": "Error"}
    assert finding_justifies(policy.ENABLE, finding) is True
    assert finding_justifies(policy.REINSTALL, finding) is False


# --------------------------------------------- still blocked with switch on
BLOCKED = {
    "root hub": usb(name="USB Root Hub (USB 3.0)", instance_id=r"USB\ROOT_HUB30\4&1A2B&0&0",
                    hardware_ids=[r"USB\ROOT_HUB30&VID1022&PID15E0"]),
    "generic hub": usb(name="Generic USB Hub", instance_id=r"USB\VID_05E3&PID_0610\5&ABC&0&1",
                       hardware_ids=[r"USB\VID_05E3&PID_0610"]),
    "superspeed hub": usb(name="Generic SuperSpeed USB Hub", instance_id=r"USB\VID_05E3&PID_0626\5&1&0&2",
                          hardware_ids=[r"USB\VID_05E3&PID_0626"]),
    "hub class id": usb(hardware_ids=[r"USB\VID_174F&PID_243F", r"USB\Class_09&SubClass_00"]),
    "host controller": usb(name="USB xHCI Compliant Host Controller", instance_id=r"PCI\VEN_1022&DEV_15E0\4&1&0&0",
                           hardware_ids=[r"PCI\VEN_1022&DEV_15E0&CC_0C0330"]),
    "usb4 router": usb(name="USB4 Host Router", instance_id=r"PCI\VEN_1022&DEV_162E\4&1&0&0",
                       hardware_ids=[r"PCI\VEN_1022&DEV_162E&CC_0C0340"]),
    "mass storage": usb(name="USB Mass Storage Device", instance_id=r"USB\VID_0781&PID_5581\4C53000",
                        hardware_ids=[r"USB\VID_0781&PID_5581"]),
    "card reader": usb(name="USB Card Reader", instance_id=r"USB\VID_0BDA&PID_0129\2010",
                       hardware_ids=[r"USB\VID_0BDA&PID_0129"]),
    "bluetooth": usb(name="Bluetooth USB adapter", instance_id=r"USB\VID_0BDA&PID_C123\00E04C",
                     hardware_ids=[r"USB\VID_0BDA&PID_C123"]),
    "no hardware ids": usb(hardware_ids=[]),
    "hardware ids missing": {**usb(), "hardware_ids": None},
    "mixed bus ids": usb(hardware_ids=[r"USB\VID_174F&PID_243F", r"PCI\VEN_1&DEV_2&CC_FF00"]),
    "non usb instance": usb(instance_id=r"ACPI\PNP0A03\0"),
    "no name": usb(name=""),
    "protected name term": usb(name="USB network adapter"),
    "net class": usb(device_class="Net", name="USB LAN"),
    "diskdrive class": usb(device_class="DiskDrive", name="USB flash"),
    "bad instance id": usb(instance_id="USB\\VID_174F&PID_243F\\bad id"),
}


@pytest.mark.parametrize("case", sorted(BLOCKED))
@pytest.mark.parametrize("operation", [policy.ENABLE, policy.RESCAN])
def test_usb_infrastructure_storage_and_unverified_devices_stay_blocked(switch_on, case, operation):
    record = dict(BLOCKED[case])
    record["config_manager_error_code"] = 22 if operation == policy.ENABLE else 43
    assert policy.decide(operation, record)["allowed"] is False
    assert os_driver_healing.driver_recovery_action(record) is None
    assert os_device_healing.classify_device(record).get("action") is None


@pytest.mark.parametrize("record", [usb(device_class="Camera", name="USB Camera"),
                                    usb(device_class="Image", name="USB Scanner")])
def test_camera_and_image_classes_can_be_enabled_but_not_rescanned(switch_on, record):
    # Universal Code 22: not critical hardware, so enable is offered (approval still required).
    assert policy.decide(policy.ENABLE, {**record, "config_manager_error_code": 22})["allowed"] is True
    assert policy.decide(policy.RESCAN, {**record, "config_manager_error_code": 43})["allowed"] is False


def test_usb_peripheral_problem_list_explains_the_block():
    problems = policy.usb_peripheral_problems(policy.device_identity(BLOCKED["generic hub"]))
    assert any("hub" in item for item in problems)
    assert policy.usb_peripheral_problems(policy.device_identity(usb())) == []


# -------------------------------- switch on changes nothing outside USB
CLASSES = ["HIDClass", "Ports", "AudioEndpoint", "MTD", "Unknown", "MEDIA", "DiskDrive", "Net", "System",
           "Camera", "Image", "HDC"]


def test_switch_only_affects_usb_class_devices():
    for device_class, code, hwids in itertools.product(CLASSES, [10, 18, 22, 28, 43],
                                                         [HWIDS, [r"PCI\VEN_1&DEV_2&CC_FF00"], []]):
        record = usb(code=code, device_class=device_class, name="Some device", hardware_ids=hwids)
        off = [policy.decide(op, record)["allowed"] for op in (policy.RESCAN, policy.REINSTALL, policy.ENABLE)]
        with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", True):
            on = [policy.decide(op, record)["allowed"] for op in (policy.RESCAN, policy.REINSTALL, policy.ENABLE)]
        assert on == off, record


# ------------------------------------------------------ end-to-end (mocked)
def test_scan_offers_an_unapproved_enable_for_the_usb_device(switch_on):
    _, scan = scan_for(usb_disabled())
    proposals = [item for item in scan["proposals"] if item["target_device"] == USB_ID]
    assert [item["selected_action"] for item in proposals] == [policy.ENABLE]
    assert proposals[0]["approval_request"].get("approved") is not True
    assert device_entry(scan)["finding_bucket"] == "repairable_active"


def approved(instance_id=USB_ID):
    return {**build_approval_request(policy.ENABLE, target_device=instance_id), "approved": True}


def run_enable(snapshots, *, approval=None, admin=True, powershell_rc=0):
    calls = []
    states = iter(snapshots)

    def fake_powershell(script, timeout=60):
        calls.append(script)
        return {"returncode": powershell_rc, "stdout": "", "stderr": ""}

    with patch.object(os_driver_healing, "_snapshot", side_effect=lambda _id: next(states)), \
            patch.object(os_driver_healing, "_powershell", side_effect=fake_powershell), \
            patch.object(os_driver_healing, "_sleep", return_value=None):
        result = os_driver_healing.enable_windows_device(USB_ID, approval=approval,
                                                        is_administrator=lambda: admin)
    return result, calls


def test_approved_enable_runs_once_and_is_verified_by_a_fresh_read(switch_on):
    result, calls = run_enable([usb(), usb(code=0, status="OK")], approval=approved())
    assert result["status"] == "completed" and result["verification_outcome"] == "verified"
    assert len(calls) == 1 and "Enable-PnpDevice -InstanceId '" + USB_ID + "'" in calls[0]


def test_enable_without_approval_runs_nothing(switch_on):
    result, calls = run_enable([usb()])
    assert result["status"] == "awaiting_approval" and calls == []


def test_enable_without_admin_runs_nothing(switch_on):
    result, calls = run_enable([usb()], approval=approved(), admin=False)
    assert result["status"] == "blocked" and calls == []


def test_live_recheck_blocks_when_the_switch_was_turned_off(switch_off):
    result, calls = run_enable([usb()], approval=approved())          # switch off at execution time
    assert result["status"] == "blocked" and calls == []


def test_live_recheck_blocks_when_windows_reports_a_hub_now(switch_on):
    result, calls = run_enable([BLOCKED["generic hub"] | {"instance_id": USB_ID}], approval=approved())
    assert result["status"] == "blocked" and calls == []


def test_enable_that_does_not_fix_the_device_is_a_failure(switch_on):
    result, calls = run_enable([usb()] + [usb()] * os_driver_healing.VERIFY_ATTEMPTS, approval=approved())
    assert len(calls) == 1 and result["status"] == "verification_failed"


def test_approval_for_another_device_does_not_work(switch_on):
    other = approved(r"USB\VID_046D&PID_C52B\5&1&0&3")
    result, calls = run_enable([usb()], approval=other)
    assert result["status"] == "awaiting_approval" and calls == []
