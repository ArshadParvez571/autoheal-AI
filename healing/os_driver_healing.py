"""Device driver recovery and device re-enablement (approval-gated, one device).

reinstall_device_driver  Config Manager code 18 (reinstall drivers) or 28 (no
                         driver): ``pnputil /remove-device <id>`` then
                         ``pnputil /scan-devices`` so Windows re-detects the
                         device and installs the best driver from its own
                         driver store / Windows Update (per the PC's device
                         installation settings). AutoHeal never downloads,
                         chooses or deletes driver packages.
enable_windows_device    Config Manager code 22 (disabled): ``Enable-PnpDevice``.

Both use the central device policy (healing/device_policy.py):
protected classes and names (display, storage, network, security, USB
controllers, ...) are never touched, only SAFE_DEVICE_CLASSES qualify, and the
exact instance ID is re-read live before acting and verified afterwards.
"""

import os
import time
from datetime import datetime

from healing import device_policy, os_command, os_device_healing
from healing.os_repair_runner import run_approved_os_repair


REINSTALL_ACTION = device_policy.REINSTALL
ENABLE_ACTION = device_policy.ENABLE
REINSTALL_CODES = device_policy.OPERATION_CODES[device_policy.REINSTALL]
DISABLED_CODE = 22
VERIFY_ATTEMPTS = 10
VERIFY_INTERVAL_SECONDS = 3


def _snapshot(instance_id):
    """Live read-only PnP query (existing helper, PowerShell Get-PnpDevice)."""
    return os_device_healing._get_device_snapshot(instance_id)


def _run(argv, timeout=120):
    return os_command.run_fixed(argv, timeout=timeout)


def _powershell(script, timeout=60):
    return os_command.run_powershell(script, timeout=timeout)


def _sleep(seconds):
    time.sleep(seconds)


def _code(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def driver_recovery_action(device):
    """Which driver action (if any) the central device policy allows. Fails closed.

    ``device`` must be a Windows device record (its ``name`` is the Windows
    device name). Use ``_finding_device`` to turn a scan finding into one.
    """
    if not isinstance(device, dict):
        return None
    for action in (REINSTALL_ACTION, ENABLE_ACTION):
        if device_policy.decide(action, device)["allowed"]:
            return action
    return None


def _finding_device(finding):
    """The Windows identity of a Device finding.

    The finding's ``target`` is an AutoHeal diagnosis label (for example
    "Realtek RTS522A controller"), never a Windows name, so it is not used.
    """
    if not isinstance(finding, dict) or finding.get("category") != "Device":
        return None
    return {"instance_id": finding.get("instance_id"), "device_class": finding.get("device_class"),
            "name": finding.get("device_name"), "hardware_ids": finding.get("hardware_ids") or [],
            "matching_drivers": finding.get("matching_drivers") or [],
            "status": finding.get("status"),
            "config_manager_error_code": finding.get("error_code")}


def reinstall_is_justified(finding):
    return driver_recovery_action(_finding_device(finding)) == REINSTALL_ACTION


def enable_is_justified(finding):
    return driver_recovery_action(_finding_device(finding)) == ENABLE_ACTION


def _validate_target(instance_id):
    if not os_command.valid_instance_id(instance_id):
        return "A valid device instance ID is required."
    return None


# Stage 3 driver-package backups (logs/ is local-only and not version-controlled).
DRIVER_BACKUP_ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                  "logs", "driver_backups")
LIVE_QUERY_TIMEOUT_SECONDS = 30


def _live_driver_record(instance_id):
    """Read-only: Windows' own view of one device and its matching driver-store packages."""
    from monitoring.os_device_health import parse_pnputil_devices
    result = _run(["pnputil.exe", "/enum-devices", "/instanceid", instance_id, "/deviceids", "/drivers",
                   "/format", "xml"], timeout=LIVE_QUERY_TIMEOUT_SECONDS)
    output = str(result.get("stdout") or "").strip().lstrip("\ufeff")
    if result.get("returncode") != 0 or not output.startswith("<"):
        return None
    matches = [item for item in parse_pnputil_devices(output)
               if str(item.get("instance_id") or "").casefold() == instance_id.casefold()]
    return matches[0] if len(matches) == 1 else None


def _precheck_for(action, instance_id, state=None):
    """Live re-check. ``state`` (a dict) receives the verified store driver, if any."""
    state = state if isinstance(state, dict) else {}

    def precheck():
        state.pop("store_driver", None)
        current = _snapshot(instance_id)
        if not isinstance(current, dict) or str(current.get("instance_id") or "").casefold() != instance_id.casefold():
            return {"state": "blocked", "reason": "The live device does not match the approved instance ID."}
        if os_device_healing.classify_device(current).get("state") == "healthy":
            return {"state": "healthy", "reason": "The device already reports a healthy state."}
        if driver_recovery_action(current) == action:
            return {"state": "eligible", "device_class": current.get("device_class"),
                    "config_manager_error_code": current.get("config_manager_error_code"),
                    "reason": "The live device state matches the approved repair."}
        if action == REINSTALL_ACTION and device_policy.store_driver_recovery_enabled():
            # Stage 3: re-read the device *and* its driver-store packages from Windows now.
            live = _live_driver_record(instance_id)
            decision = device_policy.decide(REINSTALL_ACTION, live) if live else None
            if decision and decision["allowed"] and decision.get("store_driver"):
                state["store_driver"] = dict(decision["store_driver"])
                return {"state": "eligible", "device_class": live.get("device_class"),
                        "config_manager_error_code": live.get("config_manager_error_code"),
                        "store_driver": dict(decision["store_driver"]),
                        "reason": "The live device state and its verified driver-store package match."}
        return {"state": "blocked", "device_class": current.get("device_class"),
                "config_manager_error_code": current.get("config_manager_error_code"),
                "reason": "The device's live class, problem code or driver package no longer allows this repair."}
    return precheck


def _contains_file(folder, file_name):
    wanted = str(file_name or "").casefold()
    for _root, _dirs, files in os.walk(folder):
        if any(name.casefold() == wanted for name in files):
            return True
    return False


def _backup_driver_package(store_driver):
    """Export the exact driver-store package (``pnputil /export-driver``) and confirm the copy."""
    inf_name = str(store_driver.get("inf_name") or "")
    if not device_policy._OEM_INF_RE.match(inf_name):
        return {"ok": False, "reason": "The driver package name is not a published oemN.inf."}
    folder = os.path.join(DRIVER_BACKUP_ROOT, f"{datetime.now():%Y%m%d-%H%M%S}-{inf_name}")
    try:
        os.makedirs(folder, exist_ok=False)
    except OSError as error:
        return {"ok": False, "reason": f"The backup folder could not be created ({type(error).__name__})."}
    exported = _run(["pnputil.exe", "/export-driver", inf_name, folder])
    if exported.get("returncode") != 0:
        return {"ok": False, "backup_path": folder,
                "reason": "pnputil could not export the driver package: " + os_command.output_text(exported)[:200]}
    if not _contains_file(folder, store_driver.get("original_name")):
        return {"ok": False, "backup_path": folder,
                "reason": "The exported backup does not contain the driver's .inf file."}
    return {"ok": True, "backup_path": folder, "inf_name": inf_name,
            "reason": f"Driver package {inf_name} was backed up."}


def _verify_for(instance_id, missing_reason):
    def verify(_check):
        last = None
        for attempt in range(VERIFY_ATTEMPTS):
            try:
                last = _snapshot(instance_id)
            except Exception:
                last = None
            if isinstance(last, dict) and os_device_healing.classify_device(last).get("state") == "healthy":
                return {"outcome": "verified", "verified_status": last.get("status"),
                        "verified_config_manager_error_code": last.get("config_manager_error_code"),
                        "reason": "The device now reports a healthy state."}
            if attempt < VERIFY_ATTEMPTS - 1:
                _sleep(VERIFY_INTERVAL_SECONDS)
        if not isinstance(last, dict):
            return {"outcome": "failed", "reason": missing_reason}
        return {"outcome": "failed", "verified_status": last.get("status"),
                "verified_config_manager_error_code": last.get("config_manager_error_code"),
                "reason": "The device still reports a problem after the repair."}
    return verify


def reinstall_device_driver(instance_id, approval=None, *, is_administrator=None):
    """Remove one problem device node and let Windows re-detect it and its driver.

    Stage 3 (driver-store path): the verified package is exported to a backup
    folder first; if that backup fails, nothing is changed.
    """
    state = {}

    def execute():
        backup = None
        store_driver = state.get("store_driver")
        if store_driver:
            backup = _backup_driver_package(store_driver)
            if not backup["ok"]:
                return {"ok": False, "backup": backup,
                        "reason": "No change was made: " + backup["reason"]}
        state["remove_attempted"] = True
        removed = _run(["pnputil.exe", "/remove-device", instance_id])
        if removed["returncode"] != 0:
            return {"ok": False, "backup": backup, "reason": "pnputil could not remove the device: "
                                                             + os_command.output_text(removed)[:200]}
        scanned = _run(["pnputil.exe", "/scan-devices"])
        if scanned["returncode"] != 0:
            return {"ok": False, "removed": True, "backup": backup,
                    "reason": "The device was removed but the hardware rescan failed."}
        return {"ok": True, "backup": backup, "reason": "Device removed and hardware rescanned."}

    def rollback():
        if not state.get("remove_attempted"):
            return {"ok": True, "reason": "Nothing was changed, so no rollback was needed."}
        # The only safe undo is another rescan so Windows re-adds the device node.
        scanned = _run(["pnputil.exe", "/scan-devices"])
        return {"ok": scanned["returncode"] == 0,
                "reason": "Hardware rescanned so Windows can re-add the device."}

    return run_approved_os_repair(
        action=REINSTALL_ACTION, approval=approval, target=instance_id,
        target_kwargs={"target_device": instance_id}, validate_target=_validate_target,
        precheck=_precheck_for(REINSTALL_ACTION, instance_id, state), execute=execute,
        verify=_verify_for(instance_id, "The device has not re-appeared yet. Reconnect it or "
                                        "restart Windows (not done automatically)."),
        rollback=rollback, is_administrator=is_administrator)


def enable_windows_device(instance_id, approval=None, *, is_administrator=None):
    """Enable one disabled, allowlisted device after exact approval."""
    def execute():
        result = _powershell("$ErrorActionPreference = 'Stop'; Enable-PnpDevice -InstanceId "
                             + os_command.powershell_quote(instance_id) + " -Confirm:$false")
        if result["returncode"] != 0:
            return {"ok": False, "reason": "Windows could not enable the device: "
                                           + os_command.output_text(result)[:200]}
        return {"ok": True, "reason": "Enable-PnpDevice completed."}

    return run_approved_os_repair(
        action=ENABLE_ACTION, approval=approval, target=instance_id,
        target_kwargs={"target_device": instance_id}, validate_target=_validate_target,
        precheck=_precheck_for(ENABLE_ACTION, instance_id), execute=execute,
        verify=_verify_for(instance_id, "The device could not be read after enabling it."),
        is_administrator=is_administrator)
