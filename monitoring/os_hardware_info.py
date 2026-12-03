"""Read-only Windows hardware inventory using PowerShell and psutil."""

import json
import os
import platform
import subprocess

import psutil


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def get_hardware_info():
    """Return CPU, memory, system manufacturer/model, and BIOS information."""
    errors = []
    info = {
        "cpu_name": None,
        "cpu_core_count": None,
        "logical_processor_count": None,
        "cpu_architecture": None,
        "installed_ram_bytes": None,
        "manufacturer": None,
        "system_model": None,
        "bios": None,
    }
    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        is_windows = False
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")
    if not is_windows:
        errors.append("Hardware inventory is supported only on Windows.")
        return {**info, "errors": errors}

    try:
        info["cpu_architecture"] = platform.machine() or None
    except Exception as error:
        errors.append(f"Could not read CPU architecture: {type(error).__name__}: {error}")
    try:
        info["cpu_core_count"] = psutil.cpu_count(logical=False)
        info["logical_processor_count"] = psutil.cpu_count(logical=True) or os.cpu_count()
    except Exception as error:
        errors.append(f"Could not read processor counts: {type(error).__name__}: {error}")
    try:
        info["installed_ram_bytes"] = int(psutil.virtual_memory().total)
    except Exception as error:
        errors.append(f"Could not read installed RAM: {type(error).__name__}: {error}")

    script = r"""
$ErrorActionPreference = 'Stop'
$queryErrors = @()
$cpu = $null; $computer = $null; $bios = $null
try { $cpu = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 }
catch { $queryErrors += ('CPU: ' + $_.Exception.Message) }
try { $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop | Select-Object -First 1 }
catch { $queryErrors += ('Computer system: ' + $_.Exception.Message) }
try { $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop | Select-Object -First 1 }
catch { $queryErrors += ('BIOS: ' + $_.Exception.Message) }
$biosInfo = $null
if ($bios) {
    $releaseDate = $null
    if ($bios.ReleaseDate) { $releaseDate = $bios.ReleaseDate.ToString('o') }
    $biosInfo = [pscustomobject]@{
        manufacturer = $bios.Manufacturer
        version = $bios.SMBIOSBIOSVersion
        serial_number = $bios.SerialNumber
        release_date = $releaseDate
    }
}
[pscustomobject]@{
    cpu_name = $cpu.Name
    manufacturer = $computer.Manufacturer
    system_model = $computer.Model
    bios = $biosInfo
    query_errors = @($queryErrors)
} | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "PowerShell query failed.").strip()
            errors.append(f"Could not query hardware information: {detail[:500]}")
        else:
            output = (completed.stdout or "").strip()
            data = json.loads(output) if output else {}
            if not isinstance(data, dict):
                raise ValueError("Unexpected hardware response format.")
            for field in ("cpu_name", "manufacturer", "system_model", "bios"):
                info[field] = data.get(field)
            errors.extend(str(message) for message in (data.get("query_errors") or []))
    except subprocess.TimeoutExpired:
        errors.append("Hardware information query timed out.")
    except PermissionError:
        errors.append("Permission denied while reading hardware information.")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        errors.append(f"Could not read hardware information: {type(error).__name__}: {error}")
    except Exception as error:
        errors.append(f"Unexpected hardware information error: {type(error).__name__}: {error}")

    return {**info, "errors": errors}


get_windows_hardware_info = get_hardware_info
