"""Read-only logical volume and physical disk health monitoring."""

import json
import platform
import subprocess


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
DEFAULT_CRITICAL_FREE_PERCENT = 10.0


def get_disk_health(critical_free_percent=DEFAULT_CRITICAL_FREE_PERCENT):
    """Return logical volumes and physical disk health where Windows exposes it.

    No files are deleted and no disk or volume state is changed. The critical
    free-space threshold is a percentage of total volume capacity.
    """
    volumes = []
    physical_disks = []
    errors = []
    try:
        threshold = float(critical_free_percent)
        if not 0 <= threshold <= 100:
            raise ValueError
    except (TypeError, ValueError):
        threshold = DEFAULT_CRITICAL_FREE_PERCENT
        errors.append("critical_free_percent must be between 0 and 100; using 10%.")

    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        is_windows = False
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")
    if not is_windows:
        errors.append("Disk health monitoring is supported only on Windows.")
        return {"volumes": volumes, "physical_disks": physical_disks,
                "summary": {"volume_count": 0, "critical_volumes": 0,
                            "physical_health_available": False}, "errors": errors}

    script = r"""
$ErrorActionPreference = 'Stop'
$queryErrors = @()
$volumes = @()
$physical = @()
try {
    $volumes = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            drive_letter = $_.DeviceID
            volume_label = $_.VolumeName
            filesystem = $_.FileSystem
            total_bytes = $_.Size
            free_bytes = $_.FreeSpace
            status = $_.Status
        }
    })
} catch { $queryErrors += ('Logical volumes: ' + $_.Exception.Message) }
try {
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        $physical = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                name = $_.FriendlyName
                media_type = [string]$_.MediaType
                health_status = [string]$_.HealthStatus
                operational_status = (@($_.OperationalStatus) -join ', ')
                size_bytes = $_.Size
            }
        })
    } else { $queryErrors += 'Get-PhysicalDisk is unavailable.' }
} catch { $queryErrors += ('Physical disks: ' + $_.Exception.Message) }
[pscustomobject]@{volumes=@($volumes); physical_disks=@($physical); query_errors=@($queryErrors)} |
    ConvertTo-Json -Depth 4 -Compress
"""
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "PowerShell query failed.").strip()
            errors.append(f"Could not query disk health: {detail[:500]}")
        else:
            output = (completed.stdout or "").strip()
            data = json.loads(output) if output else {}
            if not isinstance(data, dict):
                raise ValueError("Unexpected disk health response format.")
            for message in data.get("query_errors") or []:
                errors.append(str(message))
            for item in data.get("volumes") or []:
                if not isinstance(item, dict):
                    continue
                total = _number(item.get("total_bytes"))
                free = _number(item.get("free_bytes"))
                free_percent = round(free / total * 100, 2) if total and free is not None else None
                volumes.append({
                    "drive_letter": item.get("drive_letter"),
                    "volume_label": item.get("volume_label"),
                    "filesystem": item.get("filesystem"),
                    "total_bytes": total,
                    "free_bytes": free,
                    "free_percent": free_percent,
                    "critical_low_space": free_percent is not None and free_percent < threshold,
                    "status": item.get("status"),
                })
            physical_disks = [item for item in (data.get("physical_disks") or [])
                              if isinstance(item, dict)]
    except subprocess.TimeoutExpired:
        errors.append("Disk health query timed out.")
    except PermissionError:
        errors.append("Permission denied while reading disk health information.")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        errors.append(f"Could not read disk health: {type(error).__name__}: {error}")
    except Exception as error:
        errors.append(f"Unexpected disk health error: {type(error).__name__}: {error}")

    health_indicators = [
        value for item in physical_disks if isinstance(item, dict)
        for value in (item.get("health_status"), item.get("operational_status"))
        if value and str(value).casefold() not in {"unknown", "unavailable", "not available"}
    ]
    return {
        "volumes": volumes,
        "physical_disks": physical_disks,
        "summary": {
            "volume_count": len(volumes),
            "critical_volumes": sum(volume["critical_low_space"] for volume in volumes),
            "physical_health_available": bool(health_indicators),
        },
        "errors": errors,
    }


def _number(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


get_windows_disk_health = get_disk_health
