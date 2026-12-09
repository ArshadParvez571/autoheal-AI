"""Stage 1: central, fail-closed device policy (healing/device_policy.py).

No Windows command runs: every external call is mocked or never reached.
"""

import itertools
from unittest.mock import patch

import pytest

import config

from healing import device_policy as policy
from healing import os_command, os_device_healing, os_driver_healing
from healing.repair_registry import REPAIR_CAPABILITIES

OPS = (policy.RESCAN, policy.REINSTALL, policy.ENABLE)
GOOD_ID = r"HID\VID_1234&PID_5678\7&ABC&0&0000"


def device(device_class="HIDClass", code=22, name="USB Input Device", instance_id=GOOD_ID,
           hardware_ids=None, status="Error"):
    record = {"device_class": device_class, "config_manager_error_code": code, "name": name,
              "instance_id": instance_id, "status": status}
    if hardware_ids is not None:
        record["hardware_ids"] = hardware_ids
    return record


def finding(target, device_name, device_class="HIDClass", code=22, hardware_ids=None):
    return {"category": "Device", "target": target, "device_name": device_name,
            "device_class": device_class, "error_code": code, "instance_id": GOOD_ID,
            "hardware_ids": hardware_ids or [], "status": "Error"}


# ------------------------------------------------------ R4: diagnosis labels
def test_diagnosis_label_no_longer_blocks_an_allowed_device():
    # AutoHeal's own label contains "controller"; Windows calls it "USB Input Device".
    item = finding("Example Game controller", "USB Input Device")
    assert os_driver_healing.enable_is_justified(item) is True


def test_diagnosis_label_can_never_unblock_a_protected_device():
    item = finding("Speakers", "NVMe storage controller")
    assert os_driver_healing.enable_is_justified(item) is False
    item = finding("Speakers", "Speakers", device_class="DiskDrive")
    assert os_driver_healing.enable_is_justified(item) is False


def test_realtek_label_case_is_still_blocked_in_stage_1():
    item = finding("Realtek RTS522A controller", "PCI Device", device_class="MTD", code=18,
                   hardware_ids=[r"PCI\VEN_10EC&DEV_522A&CC_FF0000"])
    assert os_driver_healing.reinstall_is_justified(item) is False
    decision = policy.decide(policy.REINSTALL, os_driver_healing._finding_device(item))
    assert decision["state"] == "class_not_allowed"                  # not the label any more
    assert decision["identity"]["name"] == "PCI Device"


def test_identity_ignores_autoheal_labels():
    identity = policy.device_identity({"name": "Windows name", "target": "controller label",
                                       "device_model": "storage label", "issue": "disk issue"})
    assert identity["name"] == "Windows name"
    assert "target" not in identity and "device_model" not in identity


# ------------------------------------------- critical PCI devices, renamed
CRITICAL_IDS = [
    r"PCI\VEN_8086&DEV_A352&CC_0106",      # SATA storage
    r"PCI\VEN_144D&DEV_A808&CC_010802",    # NVMe
    r"PCI\VEN_10EC&DEV_8168&CC_0200",      # Ethernet
    r"PCI\VEN_10DE&DEV_1F99&CC_0300",      # display
    r"PCI\VEN_1022&DEV_1483&CC_0604",      # PCI bridge
    r"PCI\VEN_1022&DEV_790B&CC_0805",      # SD host / system peripheral
    r"PCI\VEN_1022&DEV_15E0&CC_0C03",      # USB host controller
    r"PCI\VEN_1022&DEV_790B&CC_0C05",      # SMBus
    r"PCI\VEN_8086&DEV_2723&CC_0D80",      # wireless
    r"PCI\VEN_1022&DEV_1537&CC_1080",      # encryption (PSP / TPM-like)
    r"USB\ROOT_HUB30&VID1022&PID15E0",     # USB root hub
    r"USB\Class_09&SubClass_00",           # USB hub
]


@pytest.mark.parametrize("hardware_id", CRITICAL_IDS)
@pytest.mark.parametrize("operation", OPS)
def test_critical_hardware_stays_blocked_whatever_its_name_or_class(hardware_id, operation):
    code = next(iter(policy.OPERATION_CODES[operation]))
    record = device("HIDClass", code, name="Friendly Speaker", hardware_ids=[hardware_id])
    decision = policy.decide(operation, record)
    assert decision["allowed"] is False and decision["state"] == "protected"
    assert os_device_healing.classify_device(record)["state"] == "protected"
    assert os_driver_healing.driver_recovery_action(record) is None


@pytest.mark.parametrize("hardware_id", [r"PCI\VEN_1022&DEV_15E3&CC_0403", r"PCI\VEN_10EC&DEV_522A&CC_FF0000",
                                         r"HID\VID_046D&PID_C52B"])
def test_non_critical_hardware_ids_do_not_change_the_old_result(hardware_id):
    assert policy.decide(policy.ENABLE, device("HIDClass", 22, hardware_ids=[hardware_id]))["allowed"] is True


def test_pci_class_code_parsing():
    assert policy.pci_class_codes([r"PCI\VEN_1&DEV_2&CC_010802", r"PCI\VEN_1&DEV_2&CC_0108"]) == ["0108"]
    assert policy.pci_class_codes([r"USB\VID_1&PID_2", r"ACPI\PNP0501"]) == []
    assert policy.pci_class_codes([r"PCI\VEN_1&DEV_2&CC_0C03"]) == ["0C03"]


# ------------------------------------------------ every protected class
@pytest.mark.parametrize("device_class", sorted(policy.PROTECTED_DEVICE_CLASSES))
@pytest.mark.parametrize("operation", OPS)
def test_every_protected_class_is_blocked_for_every_operation(device_class, operation):
    code = next(iter(policy.OPERATION_CODES[operation]))
    # Universal Code 22: camera/imaging classes are deliberately enable-eligible.
    unlocked = operation == policy.ENABLE and device_class.casefold() in policy.ENABLE_UNLOCKED_CLASSES
    for spelled in (device_class, device_class.upper(), device_class.title()):
        record = device(spelled, code, name="Harmless name")
        assert os_device_healing.classify_device(record)["state"] == "protected"   # rescan unchanged
        if unlocked:
            assert policy.decide(operation, record)["allowed"] is True
            assert os_driver_healing.driver_recovery_action(record) == policy.ENABLE
            continue
        assert policy.decide(operation, record)["state"] == "protected"
        assert os_driver_healing.driver_recovery_action(record) is None


@pytest.mark.parametrize("term", policy.PROTECTED_NAME_TERMS)
def test_every_protected_windows_name_term_is_blocked(term):
    record = device("HIDClass", 22, name=f"Example {term.upper()} device")
    if term in policy.ENABLE_UNLOCKED_NAME_TERMS:
        # Universal Code 22: the generic word "controller" alone no longer blocks enable,
        # but it still blocks rescan.
        assert policy.decide(policy.ENABLE, record)["allowed"] is True
        assert policy.decide(policy.RESCAN, {**record, "config_manager_error_code": 43})["state"] == "protected"
        return
    assert policy.decide(policy.ENABLE, record)["state"] == "protected"
    assert os_driver_healing.driver_recovery_action(record) is None


# --------------------------------------------- unknown or incomplete data
@pytest.mark.parametrize("record", [
    None, {}, "HIDClass", [], device(instance_id=None), device(instance_id=""),
    device(instance_id="bad id with spaces"), device(instance_id=r"HID\..\x"),
    device(device_class=None), device(device_class=""), device(code=None), device(code="abc"),
    device(code=True),
])
@pytest.mark.parametrize("operation", OPS)
def test_unknown_or_incomplete_devices_fail_closed(record, operation):
    assert policy.decide(operation, record)["allowed"] is False
    assert os_driver_healing.driver_recovery_action(record) is None


def test_unknown_operation_fails_closed():
    assert policy.decide("format_disk", device())["state"] == "unknown_operation"
    assert policy.decide(None, device())["allowed"] is False


def test_policy_errors_fail_closed():
    with patch.object(policy, "criticality", side_effect=RuntimeError("boom")):
        decision = policy.decide(policy.ENABLE, device())
    assert decision["allowed"] is False and decision["state"] == "incomplete"


def test_healthy_device_is_never_repaired():
    assert policy.decide(policy.RESCAN, device(code=0, status="OK"))["state"] == "healthy"


# ------------------------------------------ Stage 1 grants nothing new
_OLD_SAFE = {"audio", "audioendpoint", "hidclass", "keyboard", "mouse", "printer", "ports"}
_OLD_PROTECTED = {"computer", "display", "diskdrive", "firmware", "hdc", "scsiadapter", "storage", "volume",
                  "system", "net", "securitydevices", "biometric", "smartcardreader", "usb", "camera", "image"}
_OLD_TERMS = ("display", "graphics", "video", "nvme", "storage", "disk", "raid", "controller", "network",
              "ethernet", "wireless", "wifi", "security", "antivirus", "trusted platform", "tpm", "smart card",
              "fingerprint", "biometric", "credential", "secure boot")


def _old_protected(record, name):
    return (str(record.get("device_class") or "").strip().casefold() in _OLD_PROTECTED
            or any(term in str(name or "").casefold() for term in _OLD_TERMS))


def _old_driver_action(record):
    """Frozen copy of the pre-Stage-1 driver_recovery_action (label included)."""
    if not os_command.valid_instance_id(record.get("instance_id")):
        return None
    if any(_old_protected(record, name) for name in (record.get("name"), record.get("device_name"))):
        return None
    if str(record.get("device_class") or "").strip().casefold() not in _OLD_SAFE:
        return None
    code = record.get("config_manager_error_code")
    return "reinstall_device_driver" if code in (18, 28) else "enable_windows_device" if code == 22 else None


def _old_rescan(record):
    code = record.get("config_manager_error_code")
    if str(record.get("status") or "").casefold() == "ok" and code in (None, 0):
        return False
    return (not _old_protected(record, record.get("name")) and bool(str(record.get("instance_id") or "").strip())
            and str(record.get("device_class") or "").casefold() in _OLD_SAFE and code in (10, 43))


CLASSES = ["HIDClass", "Ports", "AudioEndpoint", "Printer", "MTD", "USB", "Unknown", "MEDIA", "DiskDrive",
           "Net", "System", "Camera"]
CODES = [0, 10, 18, 22, 28, 31, 43, 45]
NAMES = ["USB Input Device", "PCI Device", "Storage controller", "Speakers"]
HWIDS = [None, [r"PCI\VEN_1&DEV_2&CC_FF00"], [r"PCI\VEN_1&DEV_2&CC_0106"], [r"USB\ROOT_HUB30"]]


def test_no_device_gains_a_repair_it_did_not_have_before():
    for device_class, code, name, hwids in itertools.product(CLASSES, CODES, NAMES, HWIDS):
        record = device(device_class, code, name=name, hardware_ids=hwids,
                        status="OK" if code == 0 else "Error")
        new_driver = os_driver_healing.driver_recovery_action(record)
        if code == 22 and new_driver == policy.ENABLE and _old_driver_action(record) is None:
            # Universal Code 22: a deliberate gain, only for devices that are not critical.
            assert not policy.criticality(policy.device_identity(record), operation=policy.ENABLE), record
            continue
        assert new_driver in (None, _old_driver_action(record)), record
        new_rescan = os_device_healing.classify_device(record).get("action") == policy.RESCAN
        assert not new_rescan or _old_rescan(record), record
        if not hwids:                       # without hardware IDs the result is exactly the old one
            assert new_driver == _old_driver_action(record), record
            assert new_rescan == _old_rescan(record), record


def test_the_three_real_problem_devices_stay_blocked_in_stage_1():
    realtek = device("MTD", 18, name="PCI Device", instance_id=r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA&REV_01\00000001004CE00000",
                     hardware_ids=[r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA&REV_01", r"PCI\VEN_10EC&DEV_522A&CC_FF0000"])
    usb = device("USB", 22, name="USB Composite Device", instance_id=r"USB\VID_174F&PID_243F\200901010001",
                 hardware_ids=[r"USB\VID_174F&PID_243F&REV_0001"])
    amd = device("Unknown", 28, name="Multimedia Controller",
                 instance_id=r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA&REV_01\4&20c24d55&0&0541",
                 hardware_ids=[r"PCI\VEN_1022&DEV_15E2&CC_048000"])
    # Stage 1 rules: pin the later opt-in switches off (config.py may turn them on).
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False),             patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", False):
        for record in (realtek, usb, amd):
            assert policy.allowed_operations(record) == []
            assert os_driver_healing.driver_recovery_action(record) is None
        assert os_device_healing.classify_device(record).get("action") is None


def test_lists_and_registered_device_repairs_are_unchanged():
    assert set(policy.SAFE_DEVICE_CLASSES) == _OLD_SAFE
    assert set(policy.PROTECTED_DEVICE_CLASSES) == _OLD_PROTECTED
    assert tuple(policy.PROTECTED_NAME_TERMS) == _OLD_TERMS
    assert policy.OPERATION_CODES == {policy.RESCAN: {10, 43}, policy.REINSTALL: {18, 28}, policy.ENABLE: {22}}
    device_actions = {name for name, cap in REPAIR_CAPABILITIES.items() if cap.target_kind == "device_instance_id"}
    assert device_actions == set(OPS)
    assert os_device_healing.SAFE_DEVICE_CLASSES is policy.SAFE_DEVICE_CLASSES


# --------------------------------------- live re-check uses the policy too
def test_live_precheck_blocks_when_windows_now_reports_critical_hardware():
    live = device("HIDClass", 22, hardware_ids=[r"PCI\VEN_1&DEV_2&CC_0106"])
    with patch.object(os_driver_healing, "_snapshot", return_value=live):
        check = os_driver_healing._precheck_for(policy.ENABLE, GOOD_ID)()
    assert check["state"] == "blocked"


def test_live_precheck_still_allows_the_unchanged_eligible_case():
    with patch.object(os_driver_healing, "_snapshot", return_value=device("HIDClass", 22)):
        assert os_driver_healing._precheck_for(policy.ENABLE, GOOD_ID)()["state"] == "eligible"


def test_live_snapshot_query_now_reads_hardware_ids_read_only():
    class Done:
        returncode, stdout, stderr = 0, '{"instance_id": "X"}', ""
    with patch.object(os_device_healing.subprocess, "run", return_value=Done()) as run:
        os_device_healing._get_device_snapshot(GOOD_ID)
    script = run.call_args.args[0][-1]
    assert "Get-PnpDevice" in script and "HardwareID" in script
    for verb in ("Enable-PnpDevice", "Disable-PnpDevice", "pnputil", "Remove", "Set-"):
        assert verb not in script
