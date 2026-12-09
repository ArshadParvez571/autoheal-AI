"""Read-only findings for filesystem repair and restore-point protection.

Disk volume   NTFS reported corruption (Ntfs event 55 or 98) on a lettered,
              fixed, NTFS *data* volume while no physical disk reports a
              health warning. The system volume is never offered (its repair
              needs an offline check at boot, which is manual).
Restore points System Protection already has shadow storage that is not near
              its limit, the restore-point query worked, and no restore point
              is newer than 7 days.

Each healer re-checks the live system before acting.
"""

import os
import re
from datetime import datetime, timedelta, timezone

DISK_CATEGORY = "Disk volume"
RESTORE_CATEGORY = "Restore points"
RESTORE_TARGET = "System Restore"
NTFS_CORRUPTION_EVENTS = frozenset({55, 98})
RESTORE_POINT_MAX_AGE_DAYS = 7
_DRIVE_IN_MESSAGE = re.compile(r"\bvolume\s+([A-Za-z]):", re.IGNORECASE)
_HEALTHY_DISK = {"", "healthy", "ok", "unknown", "unavailable"}


def system_drive():
    return (os.environ.get("SystemDrive") or "C:").upper()


def _event_id(event):
    try:
        return int(event.get("event_id"))
    except (TypeError, ValueError, AttributeError):
        return None


def _physical_disk_warning(disk_health):
    for disk in (disk_health or {}).get("physical_disks") or []:
        if isinstance(disk, dict) and str(disk.get("health_status") or "").casefold() not in _HEALTHY_DISK:
            return True
    return False


def diagnose_volume_repairs(disk_health, events):
    """One finding per data volume with recorded NTFS corruption. Never runs commands."""
    disk_health = disk_health if isinstance(disk_health, dict) else {}
    volumes = {str(item.get("drive_letter") or "").upper(): item
               for item in disk_health.get("volumes") or [] if isinstance(item, dict)}
    by_drive = {}
    for event in events or []:
        if not isinstance(event, dict) or "ntfs" not in str(event.get("source") or "").casefold():
            continue
        if _event_id(event) not in NTFS_CORRUPTION_EVENTS:
            continue
        match = _DRIVE_IN_MESSAGE.search(str(event.get("message") or ""))
        if match:
            by_drive.setdefault(match.group(1).upper() + ":", []).append(event)
    findings = []
    for drive, records in sorted(by_drive.items()):
        volume = volumes.get(drive) or {}
        findings.append({
            "category": DISK_CATEGORY, "target": drive, "drive_letter": drive,
            "status": "filesystem_corruption_reported",
            "filesystem": volume.get("filesystem"),
            "is_system_volume": drive == system_drive(),
            "volume_known": bool(volume),
            "physical_disk_warning": _physical_disk_warning(disk_health),
            "event_ids": sorted({_event_id(item) for item in records}),
            "records": records[:5],
            "diagnosis": (f"Windows recorded NTFS corruption on {drive} "
                          f"(event {', '.join(str(_event_id(item)) for item in records[:3])})."),
        })
    return findings


def volume_repair_is_justified(finding):
    if not isinstance(finding, dict) or finding.get("category") != DISK_CATEGORY:
        return False
    drive = str(finding.get("drive_letter") or "")
    return (bool(re.fullmatch(r"[A-Z]:", drive)) and finding.get("target") == drive
            and finding.get("volume_known") is True
            and str(finding.get("filesystem") or "").upper() == "NTFS"
            and finding.get("is_system_volume") is False and drive != system_drive()
            and finding.get("physical_disk_warning") is False
            and bool(set(finding.get("event_ids") or []) & NTFS_CORRUPTION_EVENTS))


def parse_restore_time(value):
    """Parse WMI (yyyymmddHHMMSS...) or ISO restore-point times; None if unknown."""
    text = str(value or "").strip()
    if re.match(r"^\d{14}", text):
        try:
            return datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def diagnose_restore_point(restore_health, *, now=None):
    """A finding when protection exists but no recent restore point does."""
    restore = restore_health if isinstance(restore_health, dict) else {}
    now = now or datetime.now(timezone.utc)
    errors = [str(item) for item in restore.get("errors") or []]
    points = [item for item in restore.get("restore_points") or [] if isinstance(item, dict)]
    times = [parse_restore_time(item.get("created")) for item in points]
    if any(value is None for value in times):
        return None
    newest = max(times) if times else None
    if newest and now - newest <= timedelta(days=RESTORE_POINT_MAX_AGE_DAYS):
        return None
    age_days = None if newest is None else (now - newest).days
    return {
        "category": RESTORE_CATEGORY, "target": RESTORE_TARGET,
        "status": "no_recent_restore_point",
        "restore_point_count": len(points), "newest_age_days": age_days,
        "protection_storage_present": bool(restore.get("shadow_storage")),
        # A new point would push out older ones when shadow storage is nearly full.
        "protection_storage_near_limit": any(
            isinstance(item, dict) and item.get("near_limit") is not False
            for item in restore.get("shadow_storage") or []),
        "restore_query_failed": any("restore point" in item.lower() for item in errors),
        "diagnosis": ("No System Restore point exists." if newest is None else
                      f"The newest System Restore point is {age_days} days old."),
    }


def restore_point_is_justified(finding):
    if not isinstance(finding, dict) or finding.get("category") != RESTORE_CATEGORY:
        return False
    age = finding.get("newest_age_days")
    return (finding.get("target") == RESTORE_TARGET
            and finding.get("protection_storage_present") is True
            and finding.get("protection_storage_near_limit") is False
            and finding.get("restore_query_failed") is False
            and (age is None or (isinstance(age, int) and age > RESTORE_POINT_MAX_AGE_DAYS)))
