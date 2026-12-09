"""Universal Code 22: every disabled device gets an "Enable Device" repair option.

The option is executable only for non-critical devices; critical hardware keeps
its protection and the option is shown as blocked with the policy's reason.
Every Windows command is faked: nothing is enabled, disabled or queried.
"""

from unittest.mock import patch

import pytest

import config
from dashboard import os_repairs
from dashboard.approval_dispatch import begin_approval_attempt, consume_execution_token
from diagnosis import driver_health as dh
from healing import device_policy as policy
from healing import os_driver_healing, os_recovery_cooldown
from healing.repair_approval import build_approval_request


def dev(device_class, name="Example device", instance_id=r"HID\VID_1234&PID_5678\7&1", code=22,
        hardware_ids=None, status="Error"):
    return {"device_class": device_class, "config_manager_error_code": code, "name": name,
            "instance_id": instance_id, "status": status,
            "hardware_ids": hardware_ids if hardware_ids is not None else [instance_id.rsplit("\\", 1)[0]]}


BLUETOOTH = dev("Bluetooth", "Intel(R) Wireless Bluetooth(R)", r"USB\VID_8087&PID_0029\5&1",
                hardware_ids=[r"USB\VID_8087&PID_0029&REV_0001", r"USB\VID_8087&PID_0029"])
USB_PERIPHERAL = dev("USB", "USB Composite Device", r"USB\VID_174F&PID_243F\200901010001",
                     hardware_ids=[r"USB\VID_174F&PID_243F&REV_0008", r"USB\VID_174F&PID_243F"])

# Non-critical classes that the old 7-class allowlist refused for Code 22.
NEWLY_ELIGIBLE = [
    dev("Bluetooth", "Bluetooth LE Enumerator", r"BTH\MS_BTHLE\6&1"),
    dev("Camera", "Integrated Webcam", r"USB\VID_04F2&PID_B6D9&MI_00\6&1"),
    dev("Image", "Document scanner", r"USB\VID_04A9&PID_1909\6&1"),
    dev("MEDIA", "High Definition Audio Device", r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0257\5&1"),
    dev("Sensor", "Ambient light sensor", r"ACPI\ACPI0008\1"),
    dev("Battery", "Microsoft AC Adapter", r"ACPI\ACPI0003\2&1"),
    dev("WPD", "Portable media player", r"SWD\WPDBUSENUM\1"),
    dev("USBDevice", "WinUSB gadget", r"USB\VID_1209&PID_0001\1"),
    dev("Extension", "Lenovo extension", r"SWD\DRIVERENUM\1"),
    dev("HIDClass", "Xbox Game Controller", r"HID\VID_045E&PID_0B13\7&1"),   # "controller" alone no longer blocks
]
ALREADY_ELIGIBLE = [dev(cls) for cls in ("HIDClass", "Mouse", "Keyboard", "AudioEndpoint", "Printer", "Ports",
                                          "Audio")]

CRITICAL = {
    "network adapter (routed)": dev("Net", "Realtek PCIe GbE Family Controller", r"PCI\VEN_10EC&DEV_8168\01",
                                    hardware_ids=[r"PCI\VEN_10EC&DEV_8168&CC_0200"]),
    "disk drive": dev("DiskDrive", "Samsung SSD", r"SCSI\DISK&VEN_NVME\5&1"),
    "storage controller": dev("SCSIAdapter", "Standard NVM Express Controller", r"PCI\VEN_144D&DEV_A808\4&1",
                              hardware_ids=[r"PCI\VEN_144D&DEV_A808&CC_010802"]),
    "storage by PCI code": dev("MEDIA", "Harmless name", r"PCI\VEN_1&DEV_2\4&1",
                               hardware_ids=[r"PCI\VEN_1&DEV_2&CC_0106"]),
    "usb host controller": dev("USB", "USB xHCI Compliant Host Controller", r"PCI\VEN_1022&DEV_15E0\4&1",
                               hardware_ids=[r"PCI\VEN_1022&DEV_15E0&CC_0C0330"]),
    "usb root hub": dev("USB", "USB Root Hub (USB 3.0)", r"USB\ROOT_HUB30\5&1",
                        hardware_ids=[r"USB\ROOT_HUB30&VID1022&PID15E0"]),
    "system": dev("System", "PCI Express Root Port", r"PCI\VEN_1022&DEV_1634\3&1"),
    "processor": dev("Processor", "AMD Ryzen 7", r"ACPI\AUTHENTICAMD_-_AMD64\_0"),
    "display": dev("Display", "AMD Radeon Graphics", r"PCI\VEN_1002&DEV_1638\4&1"),
    "firmware": dev("Firmware", "System Firmware", r"UEFI\RES_{A}\0"),
    "security": dev("SecurityDevices", "Trusted Platform Module 2.0", r"ACPI\MSFT0101\1"),
    "card reader (MTD)": dev("MTD", "PCI Device", r"PCI\VEN_10EC&DEV_522A\00000001004CE00000",
                             hardware_ids=[r"PCI\VEN_10EC&DEV_522A&CC_FF00"]),
    "sd host": dev("SDHost", "SD Host Controller", r"PCI\VEN_1022&DEV_7906\3&1"),
    "biometric": dev("Biometric", "Fingerprint Sensor", r"USB\VID_27C6&PID_55A4\1"),
}


@pytest.fixture(autouse=True)
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


@pytest.fixture
def usb_on():
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", True):
        yield


@pytest.fixture
def usb_off():
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False):
        yield


# ---------------------------------------------------- eligible everywhere
@pytest.mark.parametrize("record", NEWLY_ELIGIBLE + ALREADY_ELIGIBLE, ids=lambda r: r["device_class"] + ":" + r["name"])
def test_code_22_gets_an_available_enable_option_across_classes(record):
    assert policy.decide(policy.ENABLE, record)["allowed"] is True
    assert os_driver_healing.driver_recovery_action(record) == policy.ENABLE
    option = dh.enable_option(record)
    assert option["available"] is True and option["blocked_reasons"] == [] and option["label"] == "Enable Device"


def test_bluetooth_radio_is_eligible_when_not_protected():
    assert policy.decide(policy.ENABLE, BLUETOOTH)["allowed"] is True       # "wireless" no longer blocks it
    assert policy.decide(policy.RESCAN, {**BLUETOOTH, "config_manager_error_code": 43})["allowed"] is False


def test_wireless_still_blocks_a_non_bluetooth_device():
    record = dev("HIDClass", "Wireless network adapter")
    assert policy.decide(policy.ENABLE, record)["allowed"] is False


def test_usb_peripheral_is_eligible_only_when_its_policy_permits(usb_on):
    assert dh.enable_option(USB_PERIPHERAL)["available"] is True
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False):
        option = dh.enable_option(USB_PERIPHERAL)
    assert option["available"] is False and "protected" in " ".join(option["blocked_reasons"])


# -------------------------------------------------- critical stays blocked
@pytest.mark.parametrize("case", sorted(CRITICAL))
def test_critical_code_22_devices_show_a_blocked_option(usb_on, case):
    record = CRITICAL[case]
    assert policy.decide(policy.ENABLE, record)["allowed"] is False
    assert os_driver_healing.driver_recovery_action(record) is None
    option = dh.enable_option(record)
    assert option["available"] is False and option["blocked_reasons"]           # shown, with the reason


def test_network_adapters_are_pointed_to_the_network_repair():
    option = dh.enable_option(CRITICAL["network adapter (routed)"])
    assert "enable_network_adapter" in " ".join(option["blocked_reasons"])


def test_enable_switch_off_blocks_the_option():
    with patch.object(config, "OS_ALLOW_DEVICE_ENABLE", False):
        option = dh.enable_option(BLUETOOTH)
    assert option["available"] is False and "OS_ALLOW_DEVICE_ENABLE" in option["blocked_reasons"][0]


def test_cooldown_blocks_the_option():
    with patch.object(os_recovery_cooldown, "active", return_value=True):
        assert dh.enable_option(BLUETOOTH)["available"] is False


# ---------------------------------------- healthy and other faults unchanged
@pytest.mark.parametrize("record", [dev("Bluetooth", code=0, status="OK"), dev("Mouse", code=0, status="OK")])
def test_healthy_devices_get_no_enable_option(record):
    assert dh.enable_option(record) is None
    assert policy.decide(policy.ENABLE, record)["allowed"] is False
    assert os_driver_healing.driver_recovery_action(record) is None


@pytest.mark.parametrize("code, operation", [(43, policy.RESCAN), (10, policy.RESCAN), (28, policy.REINSTALL)])
def test_non_code_22_faults_keep_the_class_allowlist(code, operation):
    record = dev("Bluetooth", code=code)
    assert policy.decide(operation, record)["state"] == "class_not_allowed"
    assert dh.enable_option(record) is None


def test_suspicious_devices_get_no_enable_option():
    entry = {"instance_id": r"HID\X\1", "name": "Odd", "reasons": ["no signer"], "record": dev("Mouse", code=0)}
    assert dh.suspicious_finding(entry)["error_code"] == 0
    assert dh.enable_option(entry["record"]) is None


# ------------------------------------------------------------ scan + cards
def scan_for(*devices):
    report = {"services": {"services": []}, "event_logs": {"events": []},
              "device_health": {"devices": [{**item, "has_error": True} for item in devices],
                                "summary": {}, "errors": []}}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return os_repairs.collect_os_repair_scan(report=report)


def test_scan_offers_an_unapproved_enable_for_eligible_devices_and_shows_blocked_ones(usb_on):
    critical = CRITICAL["storage controller"]
    scan = scan_for(BLUETOOTH, NEWLY_ELIGIBLE[1], critical)
    offered = {item["target_device"]: item for item in scan["proposals"]}
    assert set(offered) == {BLUETOOTH["instance_id"], NEWLY_ELIGIBLE[1]["instance_id"]}
    assert all(item["selected_action"] == policy.ENABLE for item in offered.values())
    assert all(item["approval_request"].get("approved") is not True for item in offered.values())
    cards = {item["instance_id"]: item for item in scan["issues"] if item["category"] == "Device"}
    assert cards[BLUETOOTH["instance_id"]]["enable_option"]["available"] is True
    blocked = cards[critical["instance_id"]]
    assert blocked["enable_option"]["available"] is False
    assert blocked["manual_reason"].startswith("Enable Device is blocked:")


# --------------------------------------------------------------- execution
def approval_for(instance_id):
    return {**build_approval_request(policy.ENABLE, target_device=instance_id), "approved": True}


def run_enable(instance_id, snapshots, *, approval=None, admin=True):
    calls = []
    states = iter(snapshots)

    def fake_powershell(script, timeout=60):
        calls.append(script)
        return {"returncode": 0, "stdout": "", "stderr": ""}

    with patch.object(os_driver_healing, "_snapshot", side_effect=lambda _id: next(states)), \
            patch.object(os_driver_healing, "_powershell", side_effect=fake_powershell), \
            patch.object(os_driver_healing, "_sleep", return_value=None):
        result = os_driver_healing.enable_windows_device(instance_id, approval=approval,
                                                        is_administrator=lambda: admin)
    return result, calls


def test_newly_eligible_device_enables_after_approval_and_is_verified():
    healthy = {**BLUETOOTH, "config_manager_error_code": 0, "status": "OK"}
    result, calls = run_enable(BLUETOOTH["instance_id"], [BLUETOOTH, healthy],
                               approval=approval_for(BLUETOOTH["instance_id"]))
    assert result["status"] == "completed"
    assert len(calls) == 1 and "Enable-PnpDevice" in calls[0] and BLUETOOTH["instance_id"] in calls[0]


@pytest.mark.parametrize("case", sorted(CRITICAL))
def test_critical_device_is_blocked_at_execution_even_with_an_approval(usb_on, case):
    record = CRITICAL[case]
    result, calls = run_enable(record["instance_id"], [record] * 3, approval=approval_for(record["instance_id"]))
    assert result["status"] != "completed" and calls == []


def test_missing_approval_runs_nothing():
    result, calls = run_enable(BLUETOOTH["instance_id"], [BLUETOOTH] * 3, approval=None)
    assert result["status"] in {"awaiting_approval", "blocked"} and calls == []


def test_approval_for_another_device_is_rejected():
    other = NEWLY_ELIGIBLE[1]["instance_id"]
    result, calls = run_enable(BLUETOOTH["instance_id"], [BLUETOOTH] * 3, approval=approval_for(other))
    assert result["status"] != "completed" and calls == []


def test_live_device_with_a_different_instance_id_is_rejected():
    wrong = {**BLUETOOTH, "instance_id": r"USB\VID_8087&PID_0029\5&2"}
    result, calls = run_enable(BLUETOOTH["instance_id"], [wrong] * 3, approval=approval_for(BLUETOOTH["instance_id"]))
    assert result["status"] == "blocked" and calls == []


@pytest.mark.parametrize("bad_id", ["", "bad id with spaces", r"HID\..\x", None])
def test_invalid_instance_ids_are_rejected(bad_id):
    result, calls = run_enable(bad_id, [BLUETOOTH] * 3, approval=approval_for(BLUETOOTH["instance_id"]))
    assert result["status"] != "completed" and calls == []


def test_non_admin_execution_is_rejected():
    result, calls = run_enable(BLUETOOTH["instance_id"], [BLUETOOTH] * 3,
                               approval=approval_for(BLUETOOTH["instance_id"]), admin=False)
    assert result["status"] == "blocked" and calls == []


def test_a_used_token_cannot_be_used_again():
    executed = set()
    assert consume_execution_token("proposal-1", executed) is True
    assert consume_execution_token("proposal-1", executed) is False
    pending = {"proposal_id": "proposal-2", "attempt_token": "click-1"}
    used = set()
    assert begin_approval_attempt(pending, used, set())[0] is True
    assert begin_approval_attempt(pending, used, set())[0] is False


def test_fresh_precheck_blocks_when_the_device_is_no_longer_disabled():
    healthy = {**BLUETOOTH, "config_manager_error_code": 0, "status": "OK"}
    result, calls = run_enable(BLUETOOTH["instance_id"], [healthy] * 3, approval=approval_for(BLUETOOTH["instance_id"]))
    assert result["status"] != "completed" or calls == []
    assert calls == []
