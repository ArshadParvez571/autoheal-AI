"""Disabled devices (problem code 22) must be detected from PnPUtil's XML.

PnPUtil omits the <ProblemCode> element for disabled devices and reports the
code only as the DEVPKEY_Device_ProblemCode property. Every Windows command is
faked here: no device is queried, enabled, disabled or repaired.
"""

import subprocess
from unittest.mock import patch

import pytest

import config
from dashboard import os_repairs
from healing import os_recovery_cooldown
from monitoring import os_device_health

USB_ID = r"USB\VID_174F&PID_243F\200901010001"
PORT_ID = r"ACPI\PNP0501\1"


def device_xml(instance_id, name, device_class, *, problem_element=None, property_code=None,
               status="Disabled"):
    element = "" if problem_element is None else f"<ProblemCode>{problem_element}</ProblemCode>"
    prop = "" if property_code is None else (
        f'<Property Key="DEVPKEY_Device_ProblemCode" Type="UInt32"><Value>{property_code}</Value></Property>')
    escaped = instance_id.replace("&", "&amp;")
    return (f'<Device InstanceId="{escaped}"><DeviceDescription>{name}</DeviceDescription>'
            f"<ClassName>{device_class}</ClassName><Status>{status}</Status>{element}"
            f"<HardwareIds><HardwareId>{escaped}</HardwareId></HardwareIds>"
            f'<Properties>{prop}<Property Key="DEVPKEY_Device_HasProblem" Type="Boolean">'
            f"<Value>FALSE</Value></Property></Properties></Device>")


def wrap(*devices):
    return '<?xml version="1.0" encoding="utf-8"?>\n<PnpUtil>' + "".join(devices) + "</PnpUtil>"


def usb_disabled(code="0x00000016"):
    return device_xml(USB_ID, "USB Composite Device", "USB", property_code=code)


def port_disabled(code="0x00000016"):
    return device_xml(PORT_ID, "Communications Port (COM1)", "Ports", property_code=code)


def parse(*devices):
    return os_device_health.parse_pnputil_devices(wrap(*devices))


@pytest.fixture
def usb_switch_off():
    """Pin USB peripheral recovery off: these tests check the protected default policy."""
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False):
        yield


@pytest.fixture(autouse=True)
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


# -------------------------------------------------------------------- parser
@pytest.mark.parametrize("value", ["0x00000016", "0X16", "22", " 22 "])
def test_disabled_device_code_is_read_from_the_property(value):
    devices = parse(usb_disabled(value))
    assert len(devices) == 1
    record = devices[0]
    assert record["config_manager_error_code"] == 22 and record["status"] == "Disabled"
    assert record["instance_id"] == USB_ID and record["device_class"] == "USB"
    assert record["name"] == "USB Composite Device" and record["has_error"] is True


@pytest.mark.parametrize("value", ["0x00000000", "0", "", "abc", "0xZZ", "-5", "1e3"])
def test_zero_or_unreadable_property_codes_are_not_problems(value):
    assert parse(usb_disabled(value)) == []


def test_device_without_any_problem_code_is_skipped():
    assert parse(device_xml(USB_ID, "USB Composite Device", "USB", status="OK")) == []


def test_problem_code_element_still_wins_over_the_property():
    devices = parse(device_xml(PORT_ID, "Port", "Ports", problem_element="28",
                               property_code="0x00000016", status="Problem"))
    assert [item["config_manager_error_code"] for item in devices] == [28]


@pytest.mark.parametrize("element", ["0", "bad"])
def test_present_problem_code_element_is_not_overridden(element):
    # Existing behaviour: a zero or unreadable <ProblemCode> element skips the device;
    # the property fallback is only for a *missing* element.
    assert parse(device_xml(PORT_ID, "Port", "Ports", problem_element=element,
                            property_code="0x00000016", status="OK")) == []


def test_existing_problem_code_elements_parse_as_before():
    from test_os_device_health import PNPUTIL_XML
    devices = os_device_health.parse_pnputil_devices(PNPUTIL_XML)
    assert [item["config_manager_error_code"] for item in devices] == [28, 18]


# ------------------------------------------------------------- end to end
def fake_pnputil(xml):
    def run(argv, *args, **kwargs):
        if list(argv[:2]) != ["pnputil.exe", "/enum-devices"]:
            raise AssertionError(f"unexpected command in test: {argv!r}")
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout=xml, stderr="")
    return run


def scan_for(*devices):
    with patch.object(os_device_health.platform, "system", return_value="Windows"), \
            patch.object(os_device_health.subprocess, "run", side_effect=fake_pnputil(wrap(*devices))):
        health = os_device_health.get_device_health()
    report = {"services": {"services": []}, "event_logs": {"events": []}, "device_health": health}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return health, os_repairs.collect_os_repair_scan(report=report)


def device_entry(scan):
    entries = [item for item in os_repairs.build_unified_issue_register(scan) if item["category"] == "Device"]
    assert len(entries) == 1
    return entries[0]


def test_disabled_usb_device_is_detected_but_stays_protected(usb_switch_off):
    health, scan = scan_for(usb_disabled())
    assert [item["instance_id"] for item in health["devices"]] == [USB_ID]
    cards = [item for item in scan["issues"] if item["category"] == "Device"]
    assert len(cards) == 1 and cards[0]["error_code"] == 22
    assert scan["proposals"] == []                                     # USB class is protected
    assert device_entry(scan)["finding_bucket"] == "manual_recovery"


def test_disabled_safe_class_device_gets_an_unapproved_enable_proposal():
    _, scan = scan_for(port_disabled())
    proposals = [item for item in scan["proposals"] if item["target_device"] == PORT_ID]
    assert [item["selected_action"] for item in proposals] == ["enable_windows_device"]
    assert proposals[0]["approval_request"].get("approved") is not True    # never pre-approved
    assert device_entry(scan)["finding_bucket"] == "repairable_active"


def test_mixed_inventory_only_offers_the_safe_device(usb_switch_off):
    _, scan = scan_for(usb_disabled(), port_disabled())
    assert {item["target_device"] for item in scan["proposals"]} == {PORT_ID}
