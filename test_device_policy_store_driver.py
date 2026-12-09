"""Stage 3: driver recovery from Windows' own driver store (off by default).

Every Windows command is faked: no device is removed or rescanned and no driver
package is exported. Backups go to a temporary folder.
"""

import itertools
import os
import tempfile
from unittest.mock import patch

import pytest

import config
from dashboard import os_repairs
from healing import device_policy as policy
from healing import os_driver_healing, os_recovery_cooldown
from healing.os_extended_repairs import finding_justifies
from healing.repair_approval import build_approval_request
from monitoring.os_device_health import parse_pnputil_devices

REALTEK_ID = r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA&REV_01\00000001004CE00000"
REALTEK_HWIDS = [r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA&REV_01", r"PCI\VEN_10EC&DEV_522A&SUBSYS_380E17AA",
                 r"PCI\VEN_10EC&DEV_522A&CC_FF0000", r"PCI\VEN_10EC&DEV_522A&CC_FF00"]
OEM5 = {"inf_name": "oem5.inf", "original_name": "rtsperx.inf", "provider": "Realtek Semiconduct Corp.",
        "class_name": "MTD", "version": "05/06/2015 6.3.9600.21275",
        "signer": "Microsoft Windows Hardware Compatibility Publisher",
        "matching_device_id": r"PCI\VEN_10EC&DEV_522A&CC_FF00", "rank": "00FF0003", "status": "BestRanked"}


def realtek(code=18, drivers=None, **changes):
    record = {"device_class": "MTD", "config_manager_error_code": code, "name": "PCI Device",
              "instance_id": REALTEK_ID, "hardware_ids": list(REALTEK_HWIDS), "status": "Problem",
              "matching_drivers": [dict(OEM5)] if drivers is None else drivers}
    record.update(changes)
    return record


@pytest.fixture
def switch_on():
    with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", True):
        yield


@pytest.fixture(autouse=True)
def clean_cooldown():
    os_recovery_cooldown.clear()
    yield
    os_recovery_cooldown.clear()


# ------------------------------------------------------------ the switch
@pytest.fixture
def switch_off():
    with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", False):
        yield


def test_switch_off_keeps_realtek_blocked(switch_off):
    assert policy.decide(policy.REINSTALL, realtek())["state"] == "class_not_allowed"
    assert os_driver_healing.driver_recovery_action(realtek()) is None


@pytest.mark.parametrize("value", [None, 1, "True"])
def test_anything_but_true_keeps_it_off(value):
    with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", value):
        assert policy.decide(policy.REINSTALL, realtek())["allowed"] is False


# --------------------------------------------------- allowed with the switch
def test_realtek_with_its_verified_store_package_is_eligible(switch_on):
    decision = policy.decide(policy.REINSTALL, realtek())
    assert decision["allowed"] is True and decision["store_driver"]["inf_name"] == "oem5.inf"
    assert os_driver_healing.driver_recovery_action(realtek()) == policy.REINSTALL
    assert policy.decide(policy.ENABLE, realtek(code=22))["allowed"] is False      # never widens enable
    assert policy.decide(policy.RESCAN, realtek(code=43))["allowed"] is False      # or rescan


def test_code_28_qualifies_only_with_a_store_package(switch_on):
    assert policy.decide(policy.REINSTALL, realtek(code=28))["allowed"] is True
    no_driver = realtek(code=28, drivers=[], device_class="Unknown")
    assert policy.decide(policy.REINSTALL, no_driver)["allowed"] is False


def test_the_two_amd_devices_stay_blocked(switch_on):
    for dev, cc, name in (("15E2", "CC_048000", "Multimedia Controller"),
                          ("15E4", "CC_118000", "PCI Data Acquisition and Signal Processing Controller")):
        record = {"device_class": "Unknown", "config_manager_error_code": 28, "name": name,
                  "instance_id": rf"PCI\VEN_1022&DEV_{dev}&SUBSYS_381B17AA&REV_01\4&20c24d55&0&0541",
                  "hardware_ids": [rf"PCI\VEN_1022&DEV_{dev}&{cc}"], "status": "Problem", "matching_drivers": []}
        assert policy.decide(policy.REINSTALL, record)["allowed"] is False
        assert policy.decide(policy.REINSTALL, {**record, "name": "PCI Device"})["allowed"] is False


# ------------------------------------------- every condition fails closed
def _mutate_driver(**changes):
    return realtek(drivers=[{**OEM5, **changes}])


FAILS = {
    "untrusted signer": _mutate_driver(signer="Realtek Semiconductor Corp."),
    "no signer": _mutate_driver(signer=None),
    "outranked": _mutate_driver(status="Outranked"),
    "no status": _mutate_driver(status=None),
    "inbox inf name": _mutate_driver(inf_name="rtsperx.inf"),
    "injected inf name": _mutate_driver(inf_name="oem5.inf & del"),
    "path inf name": _mutate_driver(inf_name=r"..\oem5.inf"),
    "id not of this device": _mutate_driver(matching_device_id=r"PCI\VEN_10EC&DEV_5249&CC_FF00"),
    "no matching id": _mutate_driver(matching_device_id=None),
    "other driver class": _mutate_driver(class_name="Net"),
    "no driver class": _mutate_driver(class_name=None),
    "no original inf": _mutate_driver(original_name=""),
    "two qualifying packages": realtek(drivers=[dict(OEM5), {**OEM5, "inf_name": "oem9.inf"}]),
    "no packages": realtek(drivers=[]),
    "packages not a list": realtek(drivers="oem5.inf"),
    "non pci bus": realtek(hardware_ids=[r"ACPI\VEN_10EC&DEV_522A"], instance_id=r"ACPI\RTS522A\0",
                           drivers=[{**OEM5, "matching_device_id": r"ACPI\VEN_10EC&DEV_522A"}]),
    "pci without class code": realtek(hardware_ids=[r"PCI\VEN_10EC&DEV_522A&CC_FF00".replace("&CC_FF00", "")],
                                      drivers=[{**OEM5, "matching_device_id": r"PCI\VEN_10EC&DEV_522A"}]),
    "no hardware ids": realtek(hardware_ids=[]),
    "critical storage class code": realtek(hardware_ids=REALTEK_HWIDS + [r"PCI\VEN_10EC&DEV_522A&CC_0106"]),
    "protected name": realtek(name="Realtek PCIE storage controller"),
    "protected class": realtek(device_class="SCSIAdapter", drivers=[{**OEM5, "class_name": "SCSIAdapter"}]),
    "system class": realtek(device_class="System", drivers=[{**OEM5, "class_name": "System"}]),
    "usb class": realtek(device_class="USB", drivers=[{**OEM5, "class_name": "USB"}]),
    "no class": realtek(device_class=None),
    "bad instance id": realtek(instance_id="PCI\\bad id"),
    "healthy": realtek(code=0, status="OK"),
    "unhandled code": realtek(code=31),
}


@pytest.mark.parametrize("case", sorted(FAILS))
def test_every_store_driver_condition_fails_closed(switch_on, case):
    assert policy.decide(policy.REINSTALL, FAILS[case])["allowed"] is False
    assert os_driver_healing.driver_recovery_action(FAILS[case]) is None


def test_switch_changes_nothing_for_enable_rescan_or_unverified_devices():
    classes = ["HIDClass", "MTD", "Unknown", "MEDIA", "System", "Net", "USB", "DiskDrive"]
    for device_class, code, drivers in itertools.product(classes, [10, 18, 22, 28, 43], [[], [dict(OEM5)]]):
        record = realtek(code=code, device_class=device_class, drivers=drivers)
        for operation in (policy.ENABLE, policy.RESCAN):
            off = policy.decide(operation, record)["allowed"]
            with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", True):
                assert policy.decide(operation, record)["allowed"] == off, (operation, record)
        if not drivers or device_class != "MTD":       # only a verified MTD package qualifies here
            off = policy.decide(policy.REINSTALL, record)["allowed"]
            with patch.object(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", True):
                assert policy.decide(policy.REINSTALL, record)["allowed"] == off, record


# --------------------------------------------------------------- parser
def live_xml(code=18, driver=None):
    driver = OEM5 if driver is None else driver
    esc = lambda value: str(value).replace("&", "&amp;")
    hwids = "".join(f"<HardwareId>{esc(item)}</HardwareId>" for item in REALTEK_HWIDS)
    drivers = "" if driver == {} else (
        f'<MatchingDrivers><DriverName DriverName="{driver["inf_name"]}">'
        f'<OriginalName>{driver["original_name"]}</OriginalName><ProviderName>{driver["provider"]}</ProviderName>'
        f'<ClassName>{driver["class_name"]}</ClassName><DriverVersion>{driver["version"]}</DriverVersion>'
        f'<SignerName>{driver["signer"]}</SignerName><MatchingDeviceId>{esc(driver["matching_device_id"])}'
        f'</MatchingDeviceId><Rank>{driver["rank"]}</Rank><Status>{driver["status"]}</Status>'
        f'</DriverName></MatchingDrivers>')
    return (f'<?xml version="1.0" encoding="utf-8"?><PnpUtil><Device InstanceId="{esc(REALTEK_ID)}">'
            f'<DeviceDescription>PCI Device</DeviceDescription><ClassName>MTD</ClassName>'
            f'<Status>Problem</Status><ProblemCode>{code}</ProblemCode><HardwareIds>{hwids}</HardwareIds>'
            f'{drivers}</Device></PnpUtil>')


def test_parser_keeps_the_driver_class_for_matching_packages():
    record = parse_pnputil_devices(live_xml())[0]
    assert record["matching_drivers"][0]["class_name"] == "MTD"
    assert record["matching_drivers"][0]["matching_device_id"] == OEM5["matching_device_id"]


# ------------------------------------------------- execution (all mocked)
class FakeWindows:
    """Records every command; export creates the .inf file unless told not to."""

    def __init__(self, *, xml=None, export_rc=0, export_writes=True, remove_rc=0, scan_rc=0, enum_rc=0):
        self.calls, self.xml = [], live_xml() if xml is None else xml
        self.export_rc, self.export_writes = export_rc, export_writes
        self.remove_rc, self.scan_rc, self.enum_rc = remove_rc, scan_rc, enum_rc

    def __call__(self, argv, timeout=120):
        self.calls.append(list(argv))
        assert argv[0] == "pnputil.exe"
        for forbidden in ("/delete-driver", "/add-driver", "/install", "/force", "/uninstall"):
            assert forbidden not in argv
        verb = argv[1]
        if verb == "/enum-devices":
            return {"returncode": self.enum_rc, "stdout": self.xml, "stderr": ""}
        if verb == "/export-driver":
            if self.export_rc == 0 and self.export_writes:
                with open(os.path.join(argv[3], "rtsperx.inf"), "w", encoding="utf-8") as handle:
                    handle.write("; test copy")
            return {"returncode": self.export_rc, "stdout": "", "stderr": "export failed" if self.export_rc else ""}
        if verb == "/remove-device":
            return {"returncode": self.remove_rc, "stdout": "", "stderr": ""}
        if verb == "/scan-devices":
            return {"returncode": self.scan_rc, "stdout": "", "stderr": ""}
        raise AssertionError(f"unexpected command {argv}")

    def verbs(self):
        return [call[1] for call in self.calls]


def snapshot(code=18, status="Error"):
    return {"device_class": "MTD", "config_manager_error_code": code, "name": "PCI Device",
            "instance_id": REALTEK_ID, "status": status, "hardware_ids": list(REALTEK_HWIDS)}


def approved(instance_id=REALTEK_ID):
    return {**build_approval_request(policy.REINSTALL, target_device=instance_id), "approved": True}


def run_reinstall(windows, snapshots, *, approval="exact", admin=True):
    approval = approved() if approval == "exact" else approval
    states = iter(snapshots)
    with tempfile.TemporaryDirectory(prefix="autoheal_driver_backup_") as root, \
            patch.object(os_driver_healing, "DRIVER_BACKUP_ROOT", root), \
            patch.object(os_driver_healing, "_run", side_effect=windows), \
            patch.object(os_driver_healing, "_snapshot", side_effect=lambda _id: next(states)), \
            patch.object(os_driver_healing, "_sleep", return_value=None):
        result = os_driver_healing.reinstall_device_driver(REALTEK_ID, approval=approval,
                                                          is_administrator=lambda: admin)
        backup = ((result.get("execution") or {}).get("backup") or {})
        kept = bool(backup.get("backup_path")) and os.path.isfile(os.path.join(backup["backup_path"], "rtsperx.inf"))
        inside = bool(backup.get("backup_path")) and os.path.commonpath([root, backup["backup_path"]]) == root
    return result, kept, inside


def test_backup_then_remove_then_rescan_and_real_verification(switch_on):
    windows = FakeWindows()
    result, kept, inside = run_reinstall(windows, [snapshot(), snapshot(code=0, status="OK")])
    assert windows.verbs() == ["/enum-devices", "/export-driver", "/remove-device", "/scan-devices"]
    export = windows.calls[1]
    assert export[2] == "oem5.inf" and "oem5.inf" in export[3]
    assert windows.calls[2] == ["pnputil.exe", "/remove-device", REALTEK_ID]
    assert result["status"] == "completed" and result["verification_outcome"] == "verified"
    assert kept and inside and result["execution"]["backup"]["ok"] is True
    assert result["precheck"]["store_driver"]["inf_name"] == "oem5.inf"


@pytest.mark.parametrize("windows", [FakeWindows(export_rc=1), FakeWindows(export_writes=False)])
def test_failed_backup_changes_nothing(switch_on, windows):
    result, _, _ = run_reinstall(windows, [snapshot()])
    assert windows.verbs() == ["/enum-devices", "/export-driver"]          # no remove, no rescan
    assert result["status"] == "failed" and "No change was made" in result["reason"]
    assert result["rollback"]["reason"].startswith("Nothing was changed")


def test_remove_failure_after_backup_rolls_back_with_a_rescan(switch_on):
    windows = FakeWindows(remove_rc=5)
    result, kept, _ = run_reinstall(windows, [snapshot()])
    assert windows.verbs() == ["/enum-devices", "/export-driver", "/remove-device", "/scan-devices"]
    assert result["status"] == "failed" and result["rollback_attempted"] is True and kept


def test_repair_that_does_not_fix_the_device_is_not_success(switch_on):
    windows = FakeWindows()
    result, _, _ = run_reinstall(windows, [snapshot()] + [snapshot()] * os_driver_healing.VERIFY_ATTEMPTS)
    assert result["status"] == "verification_failed" and result["verification_outcome"] == "failed"


@pytest.mark.parametrize("xml, enum_rc", [
    (live_xml(driver={**OEM5, "signer": "Unknown publisher"}), 0),       # package changed since the scan
    (live_xml(driver={}), 0),                                            # package gone
    ("", 0), ("not xml", 0), (live_xml(), 1),                            # unreadable live query
])
def test_live_recheck_blocks_when_the_package_cannot_be_verified_now(switch_on, xml, enum_rc):
    windows = FakeWindows(xml=xml, enum_rc=enum_rc)
    result, _, _ = run_reinstall(windows, [snapshot()])
    assert result["status"] == "blocked" and windows.verbs() == ["/enum-devices"]


def test_switch_turned_off_before_execution_blocks_without_any_command(switch_off):
    windows = FakeWindows()
    result, _, _ = run_reinstall(windows, [snapshot()])
    assert result["status"] == "blocked" and windows.calls == []


def test_device_already_healthy_runs_nothing(switch_on):
    windows = FakeWindows()
    result, _, _ = run_reinstall(windows, [snapshot(code=0, status="OK")])
    assert result["status"] == "already_healthy" and windows.calls == []


@pytest.mark.parametrize("approval", [None, approved(r"PCI\VEN_8086&DEV_1234\3&1&0&0"),
                                      {**approved(), "approved": False}])
def test_missing_or_wrong_approval_runs_nothing(switch_on, approval):
    windows = FakeWindows()
    result, _, _ = run_reinstall(windows, [snapshot()], approval=approval)
    assert result["status"] == "awaiting_approval" and windows.calls == []


def test_no_admin_runs_nothing(switch_on):
    windows = FakeWindows()
    result, _, _ = run_reinstall(windows, [snapshot()], admin=False)
    assert result["status"] == "blocked" and windows.calls == []


# ------------------------------------------------------ scan and AI checks
def scan_with(device):
    report = {"services": {"services": []}, "event_logs": {"events": []},
              "device_health": {"devices": [device], "summary": {}, "errors": []}}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        return os_repairs.collect_os_repair_scan(report=report)


def device_bucket(scan):
    entries = [item for item in os_repairs.build_unified_issue_register(scan) if item["category"] == "Device"]
    assert len(entries) == 1
    return entries[0]["finding_bucket"]


def test_scan_offers_an_unapproved_reinstall_that_names_the_package_and_backup(switch_on):
    scan = scan_with({**realtek(), "has_error": True})
    proposals = [item for item in scan["proposals"] if item["target_device"] == REALTEK_ID]
    assert [item["selected_action"] for item in proposals] == [policy.REINSTALL]
    assert proposals[0]["approval_request"].get("approved") is not True
    assert "oem5.inf" in proposals[0]["reason"] and "backup" in proposals[0]["reason"]
    assert device_bucket(scan) == "repairable_active"
    finding = next(item for item in scan["issues"] if item["category"] == "Device")
    assert finding_justifies(policy.REINSTALL, finding) is True          # AI validator agrees


def test_scan_without_the_switch_keeps_realtek_in_manual_recovery(switch_off):
    scan = scan_with({**realtek(), "has_error": True})
    assert scan["proposals"] == [] and device_bucket(scan) == "manual_recovery"


def test_amd_code_28_without_a_store_package_explains_the_manual_fix(switch_on):
    amd = {"device_class": "Unknown", "config_manager_error_code": 28, "name": "Multimedia Controller",
           "instance_id": r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA&REV_01\4&20c24d55&0&0541",
           "hardware_ids": [r"PCI\VEN_1022&DEV_15E2&CC_048000"], "status": "Problem",
           "matching_drivers": [], "has_error": True}
    scan = scan_with(amd)
    assert scan["proposals"] == []                                       # never a download or install
    finding = next(item for item in scan["issues"] if item["category"] == "Device")
    assert "driver store holds no matching driver package" in finding["manual_reason"]
    assert "never downloads or installs drivers" in finding["manual_reason"]


def test_code_28_with_a_store_package_does_not_get_the_no_driver_message(switch_on):
    scan = scan_with({**realtek(code=28), "has_error": True})
    finding = next(item for item in scan["issues"] if item["category"] == "Device")
    assert "no matching driver package" not in str(finding.get("manual_reason"))
