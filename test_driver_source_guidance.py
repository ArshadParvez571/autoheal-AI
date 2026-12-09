"""Stage 4: read-only driver-source identification and guidance (codes 18/28 only).

Everything here is synthetic data. No Windows command, website or driver is touched.
"""

import subprocess
from unittest.mock import patch

import pytest

import config
from dashboard import os_repairs
from diagnosis import driver_source
from diagnosis.driver_source import driver_source_guidance, pci_identity
from diagnosis.os_device_diagnosis import diagnose_device
from healing import device_policy as policy

AMD_AUDIO_ID = r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA&REV_01\4&20c24d55&0&0541"
AMD_SENSOR_ID = r"PCI\VEN_1022&DEV_15E4&SUBSYS_15E41022&REV_00\4&20c24d55&0&0641"
REALTEK_ID = r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA&REV_01\00000001004CE00000"
OEM5 = {"inf_name": "oem5.inf", "original_name": "rtsperx.inf", "provider": "Realtek Semiconduct Corp.",
        "class_name": "MTD", "signer": "Microsoft Windows Hardware Compatibility Publisher",
        "matching_device_id": r"PCI\VEN_10EC&DEV_522A&CC_FF00", "status": "BestRanked"}


def amd_audio(**changes):
    record = {"name": "Multimedia Controller", "device_class": "Unknown", "config_manager_error_code": 28,
              "status": "Problem", "instance_id": AMD_AUDIO_ID, "matching_drivers": [],
              "hardware_ids": [r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA&REV_01",
                               r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA", r"PCI\VEN_1022&DEV_15E2&CC_048000",
                               r"PCI\VEN_1022&DEV_15E2&CC_0480"]}
    record.update(changes)
    return record


def amd_sensor(**changes):
    record = {"name": "PCI Data Acquisition and Signal Processing Controller", "device_class": "Unknown",
              "config_manager_error_code": 28, "status": "Problem", "instance_id": AMD_SENSOR_ID,
              "matching_drivers": [],
              "hardware_ids": [r"PCI\VEN_1022&DEV_15E4&SUBSYS_15E41022&REV_00",
                               r"PCI\VEN_1022&DEV_15E4&SUBSYS_15E41022", r"PCI\VEN_1022&DEV_15E4&CC_118000",
                               r"PCI\VEN_1022&DEV_15E4&CC_1180"]}
    record.update(changes)
    return record


def realtek(**changes):
    record = {"name": "PCI Device", "device_class": "MTD", "config_manager_error_code": 18, "status": "Problem",
              "instance_id": REALTEK_ID, "matching_drivers": [dict(OEM5)],
              "hardware_ids": [r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA&REV_01",
                               r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA", r"PCI\VEN_10EC&DEV_522A&CC_FF0000",
                               r"PCI\VEN_10EC&DEV_522A&CC_FF00"]}
    record.update(changes)
    return record


@pytest.fixture(autouse=True)
def no_commands():
    """Any attempt to run a process fails the test: Stage 4 is read-only."""
    def refuse(*args, **kwargs):
        raise AssertionError("Stage 4 guidance must not run any command")
    with patch.object(subprocess, "run", refuse), patch.object(subprocess, "Popen", refuse):
        yield


# ------------------------------------------------------------ PCI parsing
def test_pci_identity_reads_vendor_device_subsystem_and_revision():
    pci = pci_identity(amd_audio()["hardware_ids"])
    assert pci == {"vendor_id": "1022", "device_id": "15E2", "subsystem_vendor_id": "17AA",
                   "subsystem_device_id": "381B", "revision": "01"}


def test_pci_identity_falls_back_to_the_instance_id():
    assert pci_identity([], AMD_AUDIO_ID)["subsystem_vendor_id"] == "17AA"


@pytest.mark.parametrize("ids", [[], None, [r"USB\VID_174F&PID_243F"], [r"ACPI\VEN_1022&DEV_15E2"], [42, None]])
def test_non_pci_or_missing_ids_identify_nothing(ids):
    assert set(pci_identity(ids).values()) == {None}


# ------------------------------------------------------ the AMD devices
def test_amd_audio_coprocessor_is_named_as_lenovo_built_with_no_store_package():
    guide = driver_source_guidance(amd_audio(), system_manufacturer="LENOVO", system_model="82XX")
    assert guide["chip_vendor"] == "AMD" and guide["pc_vendor"] == "Lenovo"
    assert guide["system_manufacturer_matches"] is True
    assert guide["pci_class_code"] == "0480" and guide["pci_class_name"] == "multimedia controller"
    assert guide["driver_store_ready"] is False
    assert "no matching driver package" in guide["driver_store_status"]
    assert guide["search_hardware_id"] == r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA&REV_01"
    assert guide["sources"][0].startswith("Windows Update")
    assert "LENOVO's official support site for 82XX" in guide["sources"][1]
    assert "Only if the computer maker offers nothing: AMD" in guide["sources"][2]
    assert "scan again" in guide["sources"][-1]


def test_amd_sensor_hub_generic_subsystem_does_not_name_the_pc_maker():
    guide = driver_source_guidance(amd_sensor(), system_manufacturer="LENOVO")
    assert guide["pc_vendor"] is None and guide["system_manufacturer_matches"] is False
    assert any("generic" in line for line in guide["identification"])
    assert not any("Built into" in line for line in guide["identification"])
    # The system maker is still suggested, but as the platform package, not from the subsystem ID.
    assert "LENOVO's official support site" in guide["sources"][1]
    assert guide["pci_class_name"] == "signal processing controller"


def test_mismatched_maker_is_not_trusted_from_the_subsystem():
    guide = driver_source_guidance(amd_audio(), system_manufacturer="Dell Inc.")
    assert guide["system_manufacturer_matches"] is False
    assert guide["sources"][1].startswith("Lenovo's official support site for this computer model")


def test_unknown_maker_and_unlisted_vendor_get_generic_wording():
    device = amd_audio(hardware_ids=[r"PCI\VEN_ABCD&DEV_0001&SUBSYS_00019999&REV_01"], instance_id=None)
    guide = driver_source_guidance(device)
    assert guide["chip_vendor"] is None and guide["pc_vendor"] is None
    assert any("unlisted vendor" in line for line in guide["identification"])
    assert any("does not list" in line for line in guide["identification"])
    assert guide["sources"][1].startswith("The computer maker's official support site")
    assert not any(source.startswith("Only if") for source in guide["sources"])


def test_no_ids_still_gives_safe_guidance():
    guide = driver_source_guidance(amd_audio(hardware_ids=[], instance_id=None))
    assert "could not be identified" in guide["identification"][0]
    assert guide["search_hardware_id"] is None and guide["verified_source"] is False


# ------------------------------------------------------ store-ready Realtek
def test_realtek_store_package_is_reported_with_the_switch_hint_when_off():
    with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", False):
        guide = driver_source_guidance(realtek())
    assert guide["driver_store_ready"] is True
    assert "OS_ALLOW_STORE_DRIVER_RECOVERY" in guide["driver_store_status"]


def test_realtek_store_package_without_the_hint_when_the_switch_is_on():
    with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", True):
        guide = driver_source_guidance(realtek())
    assert guide["driver_store_ready"] is True
    assert "OS_ALLOW_STORE_DRIVER_RECOVERY" not in guide["driver_store_status"]


def test_unverified_store_package_is_explained_not_trusted():
    guide = driver_source_guidance(realtek(matching_drivers=[{**OEM5, "signer": "Someone Else"}]))
    assert guide["driver_store_ready"] is False
    assert "does not meet AutoHeal's verification rules" in guide["driver_store_status"]


# -------------------------------------------------------- applicability
@pytest.mark.parametrize("code", [0, 10, 22, 31, 43, None, "x", True])
def test_other_problem_codes_get_no_guidance(code):
    assert driver_source_guidance(amd_audio(config_manager_error_code=code)) is None


@pytest.mark.parametrize("device", [None, "PCI\\x", [], {}])
def test_bad_input_gets_no_guidance(device):
    assert driver_source_guidance(device) is None


@pytest.mark.parametrize("make", [amd_audio, amd_sensor, realtek])
def test_guidance_is_always_read_only_and_never_verified(make):
    guide = driver_source_guidance(make())
    assert guide["read_only"] is True and guide["verified_source"] is False
    assert "never installs" in guide["note"]


def test_guidance_does_not_change_its_input():
    device = amd_audio()
    before = repr(device)
    driver_source_guidance(device, system_manufacturer="LENOVO")
    assert repr(device) == before


# ---------------------------------------------------- diagnosis wiring
def test_diagnose_device_attaches_guidance_for_code_28_only():
    assert diagnose_device(amd_audio(), {}, system_manufacturer="LENOVO")["driver_source"]["chip_vendor"] == "AMD"
    assert diagnose_device(amd_audio(config_manager_error_code=22), {})["driver_source"] is None


def test_a_guidance_failure_never_breaks_the_diagnosis():
    with patch.object(driver_source, "pci_identity", side_effect=RuntimeError("boom")):
        result = diagnose_device(amd_audio(), {})
    assert result["driver_source"] is None and result["problem_explanation"]


# ---------------------------------------- no new repairs or permissions
def scan_with(device):
    report = {"services": {"services": []}, "event_logs": {"events": []},
              "hardware": {"manufacturer": "LENOVO", "system_model": "82XX"},
              "device_health": {"devices": [device], "summary": {}, "errors": []}}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return os_repairs.collect_os_repair_scan(report=report)


@pytest.mark.parametrize("make", [amd_audio, amd_sensor])
def test_amd_devices_get_guidance_but_no_proposal_and_stay_manual(make):
    for switch in (False, True):
        with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", switch):
            scan = scan_with({**make(), "has_error": True})
        assert scan["proposals"] == []
        finding = next(item for item in scan["issues"] if item["category"] == "Device")
        assert finding["device_diagnosis"]["driver_source"]["read_only"] is True
        entries = [item for item in os_repairs.build_unified_issue_register(scan) if item["category"] == "Device"]
        assert [item["finding_bucket"] for item in entries] == ["manual_recovery"]
        assert policy.decide(policy.REINSTALL, make())["allowed"] is False


# ------------------------------------------------------ dashboard card
def test_device_card_shows_the_guidance_read_only():
    from test_os_dashboard_accuracy import _render_card
    scan = scan_with({**amd_audio(), "has_error": True})
    issue = next(item for item in scan["issues"] if item["category"] == "Device")
    app = _render_card({"report": {}, "issues": [issue], "proposals": []}, issue, None, admin=False)
    assert not app.exception
    assert any("Where to get a driver" in item.label for item in app.expander)
    shown = " ".join(str(item.value) for item in app.markdown)
    assert "Windows Update" in shown and "AMD" in shown
    assert any("SUBSYS_381B17AA" in item.value for item in app.code)
    assert "Approve & Repair" not in [button.label for button in app.button]
