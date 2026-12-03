"""Read-only Volume Shadow Copy and System Restore monitoring."""

import json
import platform
import subprocess


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$shadowStorage = @()
$shadowCopies = @()
$restorePoints = @()
$queryErrors = @()
try {
    $shadowStorage = @(Get-CimInstance -ClassName Win32_ShadowStorage -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            source_volume = [string]$_.Volume
            shadow_volume = [string]$_.DiffVolume
            used_bytes = $_.UsedSpace
            allocated_bytes = $_.AllocatedSpace
            max_bytes = $_.MaxSpace
        }
    })
} catch { $queryErrors += ('Shadow storage: ' + $_.Exception.Message) }
try {
    $shadowCopies = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop |
        Sort-Object InstallDate -Descending | Select-Object -First 50 | ForEach-Object {
            [pscustomobject]@{
                volume = [string]$_.VolumeName
                created = [string]$_.InstallDate
                state = $_.State
            }
        })
} catch { $queryErrors += ('Shadow copies: ' + $_.Exception.Message) }
try {
    if (Get-Command Get-ComputerRestorePoint -ErrorAction SilentlyContinue) {
        $restorePoints = @(Get-ComputerRestorePoint -ErrorAction Stop |
            Sort-Object CreationTime -Descending | Select-Object -First 50 | ForEach-Object {
                [pscustomobject]@{
                    sequence_number = $_.SequenceNumber
                    description = $_.Description
                    created = [string]$_.CreationTime
                    restore_point_type = $_.RestorePointType
                    event_type = $_.EventType
                }
            })
    } else { $queryErrors += 'System Restore point query is unavailable.' }
} catch { $queryErrors += ('System Restore points: ' + $_.Exception.Message) }
[pscustomobject]@{shadow_storage=@($shadowStorage); shadow_copies=@($shadowCopies);
    restore_points=@($restorePoints); query_errors=@($queryErrors)} | ConvertTo-Json -Depth 4 -Compress
"""


def _number(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def _list(value):
    if isinstance(value, dict):
        return [value]
    return value if isinstance(value, list) else []


def _normalize(data):
    if not isinstance(data, dict):
        raise ValueError("Unexpected VSS response format.")
    storage = []
    for item in _list(data.get("shadow_storage")):
        if not isinstance(item, dict):
            continue
        used, maximum = _number(item.get("used_bytes")), _number(item.get("max_bytes"))
        utilization = round(used / maximum * 100, 2) if used is not None and maximum and maximum > 0 else None
        storage.append({
            "source_volume": item.get("source_volume"),
            "shadow_volume": item.get("shadow_volume"),
            "used_bytes": used,
            "allocated_bytes": _number(item.get("allocated_bytes")),
            "max_bytes": maximum,
            "utilization_percent": utilization,
            "near_limit": utilization is not None and utilization >= 90,
        })
    errors = [str(item)[:400] for item in _list(data.get("query_errors")) if item]
    return {
        "shadow_storage": storage,
        "shadow_copies": [item for item in _list(data.get("shadow_copies")) if isinstance(item, dict)],
        "restore_points": [item for item in _list(data.get("restore_points")) if isinstance(item, dict)],
        "errors": errors,
    }


def get_restore_health():
    """Read shadow-storage quotas, shadow copies and System Restore points."""
    try:
        if platform.system().lower() != "windows":
            return {"shadow_storage": [], "shadow_copies": [], "restore_points": [],
                    "errors": ["Volume Shadow Copy and System Restore monitoring is supported only on Windows."]}
    except Exception as error:
        return {"shadow_storage": [], "shadow_copies": [], "restore_points": [],
                "errors": [f"Could not determine platform: {type(error).__name__}: {error}"]}
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _POWERSHELL_SCRIPT],
            capture_output=True, text=True, errors="replace", timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "PowerShell VSS query failed.").strip()
            return {"shadow_storage": [], "shadow_copies": [], "restore_points": [],
                    "errors": [f"Could not query Volume Shadow Copy status: {detail[:400]}"]}
        output = (completed.stdout or "").strip()
        return _normalize(json.loads(output) if output else {})
    except subprocess.TimeoutExpired:
        error = "Volume Shadow Copy and System Restore query timed out."
    except PermissionError:
        error = "Permission denied while reading Volume Shadow Copy or System Restore information."
    except (OSError, json.JSONDecodeError, ValueError) as exception:
        error = f"Could not read restore health: {type(exception).__name__}: {exception}"
    except Exception as exception:
        error = f"Unexpected restore health error: {type(exception).__name__}: {exception}"
    return {"shadow_storage": [], "shadow_copies": [], "restore_points": [], "errors": [error[:400]]}

