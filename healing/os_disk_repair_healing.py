"""Filesystem spot-fix repair and System Restore point creation (approval-gated).

repair_disk_volume    Repair-Volume -Scan (online, read-only) -> -SpotFix ->
                      -Scan again. Data volumes only (never the system
                      volume), NTFS, fixed disks. Results needing an offline
                      full repair are left to manual review. Never formats,
                      never runs chkdsk /r, never deletes data.
create_restore_point  Checkpoint-Computer with a fixed description, only when
                      System Protection is already on for the system drive.
                      AutoHeal never turns protection on or changes its size.
"""

import json

from diagnosis.os_volume_diagnosis import (
    RESTORE_POINT_MAX_AGE_DAYS, parse_restore_time, system_drive,
)
from healing import os_command
from healing.os_repair_runner import run_approved_os_repair


DISK_ACTION = "repair_disk_volume"
RESTORE_ACTION = "create_restore_point"
RESTORE_DESCRIPTION = "AutoHeal AI protective restore point"
SCAN_TIMEOUT_SECONDS = 900
SPOTFIX_TIMEOUT_SECONDS = 1800


def _powershell(script, timeout):
    return os_command.run_powershell(script, timeout=timeout)


def _json(result):
    if result.get("returncode") != 0:
        raise RuntimeError(os_command.output_text(result)[:200] or "PowerShell query failed.")
    data = json.loads(result.get("stdout") or "{}")
    if not isinstance(data, dict):
        raise ValueError("Unexpected PowerShell result.")
    return data


# ---- disk volume -----------------------------------------------------------------

def _letter(drive):
    return os_command.powershell_quote(drive[0])


def _scan_volume(drive):
    script = ("$ErrorActionPreference = 'Stop'; "
              f"$v = Get-Volume -DriveLetter {_letter(drive)}; "
              f"$r = Repair-Volume -DriveLetter {_letter(drive)} -Scan; "
              "[pscustomobject]@{file_system=[string]$v.FileSystemType; drive_type=[string]$v.DriveType; "
              "scan=[string]$r} | ConvertTo-Json -Compress")
    return _json(_powershell(script, SCAN_TIMEOUT_SECONDS))


def _validate_drive(drive):
    if not isinstance(drive, str) or os_command.normalize_drive(drive) != drive:
        return "A drive letter such as 'D:' is required."
    if drive == system_drive():
        return "The Windows system volume is never repaired automatically (offline repair is manual)."
    return None


def repair_disk_volume(drive, approval=None, *, is_administrator=None):
    """Spot-fix NTFS corruption on one data volume after exact approval."""
    def precheck():
        data = _scan_volume(drive)
        scan = str(data.get("scan") or "")
        details = {"file_system": data.get("file_system"), "drive_type": data.get("drive_type"),
                   "volume_scan": scan}
        if str(data.get("file_system")).upper() != "NTFS" or str(data.get("drive_type")).casefold() != "fixed":
            return {"state": "blocked", **details,
                    "reason": "Only fixed NTFS data volumes are repaired automatically."}
        if scan == "NoErrorsFound":
            return {"state": "healthy", **details, "reason": "Windows finds no filesystem errors on this volume."}
        if scan == "SpotFixNeeded":
            return {"state": "eligible", **details, "reason": "Windows reports a spot fix is needed."}
        if scan in {"FullRepairNeeded", "ScanNeeded"}:
            return {"state": "blocked", **details,
                    "reason": "This volume needs an offline full repair; back up your data and run it manually."}
        return {"state": "blocked", **details, "reason": "The volume scan result could not be read safely."}

    def execute():
        result = _powershell("$ErrorActionPreference = 'Stop'; "
                             f"[string](Repair-Volume -DriveLetter {_letter(drive)} -SpotFix)",
                             SPOTFIX_TIMEOUT_SECONDS)
        if result.get("returncode") != 0:
            return {"ok": False, "reason": "Repair-Volume -SpotFix failed: "
                                           + os_command.output_text(result)[:200]}
        return {"ok": True, "spotfix": (result.get("stdout") or "").strip()[:100],
                "reason": "Spot fix completed."}

    def verify(_check):
        scan = str(_scan_volume(drive).get("scan") or "")
        if scan == "NoErrorsFound":
            return {"outcome": "verified", "volume_scan": scan,
                    "reason": "A fresh scan finds no filesystem errors."}
        return {"outcome": "failed", "volume_scan": scan,
                "reason": "A fresh scan still reports filesystem problems; manual repair is needed."}

    return run_approved_os_repair(
        action=DISK_ACTION, approval=approval, target=drive,
        target_kwargs={"target_device": drive}, validate_target=_validate_drive,
        precheck=precheck, execute=execute, verify=verify, is_administrator=is_administrator)


# ---- restore point -----------------------------------------------------------------

_RESTORE_STATE = ("$ErrorActionPreference = 'Stop'; "
                  "$drive = $env:SystemDrive; "
                  "$volume = Get-CimInstance Win32_Volume | Where-Object { $_.DriveLetter -eq $drive }; "
                  "$protected = @(Get-CimInstance Win32_ShadowStorage | "
                  "Where-Object { $_.Volume.DeviceID -eq $volume.DeviceID }).Count -gt 0; "
                  "$points = @(Get-ComputerRestorePoint | Sort-Object SequenceNumber -Descending | "
                  "Select-Object -First 1); "
                  "[pscustomobject]@{protected=$protected; "
                  "newest_sequence=$(if ($points) { [int]$points[0].SequenceNumber } else { $null }); "
                  "newest_created=$(if ($points) { [string]$points[0].CreationTime } else { $null }); "
                  "newest_description=$(if ($points) { [string]$points[0].Description } else { $null })} "
                  "| ConvertTo-Json -Compress")


def _restore_state():
    return _json(_powershell(_RESTORE_STATE, 120))


def _age_days(created):
    from datetime import datetime, timezone
    parsed = parse_restore_time(created)
    return None if parsed is None else (datetime.now(timezone.utc) - parsed).days


def create_restore_point(target=None, approval=None, *, is_administrator=None):
    """Create one System Restore point after exact approval."""
    def precheck():
        state = _restore_state()
        if state.get("protected") is not True:
            return {"state": "blocked", "reason": "System Protection is off for the system drive. "
                                                  "AutoHeal never turns it on; enable it manually if wanted."}
        created = state.get("newest_created")
        age = _age_days(created) if created else None
        if created and age is None:
            return {"state": "blocked", "reason": "The newest restore point's date could not be read."}
        details = {"previous_sequence": state.get("newest_sequence"), "newest_age_days": age}
        if age is not None and age <= RESTORE_POINT_MAX_AGE_DAYS:
            return {"state": "healthy", **details, "reason": "A recent restore point already exists."}
        return {"state": "eligible", **details, "reason": "Protection is on and no recent restore point exists."}

    previous = {"sequence": None}

    def execute():
        before = _restore_state()
        previous["sequence"] = before.get("newest_sequence")
        result = _powershell("$ErrorActionPreference = 'Stop'; Checkpoint-Computer -Description "
                             + os_command.powershell_quote(RESTORE_DESCRIPTION)
                             + " -RestorePointType 'MODIFY_SETTINGS'", 600)
        if result.get("returncode") != 0:
            return {"ok": False, "reason": "Checkpoint-Computer failed: " + os_command.output_text(result)[:200]}
        return {"ok": True, "reason": "Checkpoint-Computer completed."}

    def verify(_check):
        state = _restore_state()
        sequence, before = state.get("newest_sequence"), previous["sequence"]
        new_point = (isinstance(sequence, int) and (before is None or sequence > before)
                     and state.get("newest_description") == RESTORE_DESCRIPTION)
        if new_point:
            return {"outcome": "verified", "restore_point_sequence": sequence,
                    "reason": "A new restore point now exists."}
        return {"outcome": "failed", "reason": "No new restore point was found (Windows may limit how often "
                                               "restore points are created)."}

    return run_approved_os_repair(
        action=RESTORE_ACTION, approval=approval, precheck=precheck, execute=execute, verify=verify,
        is_administrator=is_administrator, cooldown_target="")

