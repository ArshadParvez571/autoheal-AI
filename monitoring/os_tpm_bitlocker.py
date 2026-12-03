"""Read-only TPM and BitLocker health probes for Windows."""

import json
import platform
import subprocess


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$tpm = $null
$tpmError = $null
$volumes = @()
$bitlockerError = $null
try {
    if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
        $state = Get-Tpm -ErrorAction Stop
        $tpmCim = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue | Select-Object -First 1
        $spec = if ($tpmCim) { $tpmCim.SpecVersion } else { $null }
        $tpm = [pscustomobject]@{
            present = [bool]$state.TpmPresent
            ready = [bool]$state.TpmReady
            enabled = [bool]$state.TpmEnabled
            activated = [bool]$state.TpmActivated
            specification_version = $spec
            manufacturer = $state.ManufacturerIdTxt
        }
    } else { $tpmError = 'TPM management cmdlet is unavailable.' }
} catch { $tpmError = 'TPM query failed: ' + $_.Exception.Message }
try {
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        $volumes = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                mount_point = $_.MountPoint
                volume_type = [string]$_.VolumeType
                volume_status = [string]$_.VolumeStatus
                protection_status = [string]$_.ProtectionStatus
                encryption_percentage = $_.EncryptionPercentage
                encryption_method = [string]$_.EncryptionMethod
                lock_status = [string]$_.LockStatus
            }
        })
    } else { $bitlockerError = 'BitLocker management cmdlet is unavailable.' }
} catch { $bitlockerError = 'BitLocker query failed: ' + $_.Exception.Message }
[pscustomobject]@{tpm=$tpm; tpm_error=$tpmError; volumes=@($volumes); bitlocker_error=$bitlockerError} |
    ConvertTo-Json -Depth 4 -Compress
"""


def _safe_error(message):
    """Remove recovery-key-shaped strings from any platform error text."""
    import re
    text = str(message or "Monitoring query failed.")
    return re.sub(r"\b(?:\d{6}-){7}\d{6}\b", "[redacted key material]", text)[:400]


def _normalize_payload(data):
    if not isinstance(data, dict):
        raise ValueError("Unexpected TPM/BitLocker response format.")
    raw_tpm = data.get("tpm")
    tpm = None
    if isinstance(raw_tpm, dict):
        tpm = {
            "present": raw_tpm.get("present"),
            "ready": raw_tpm.get("ready"),
            "enabled": raw_tpm.get("enabled"),
            "activated": raw_tpm.get("activated"),
            "specification_version": raw_tpm.get("specification_version"),
            "manufacturer": raw_tpm.get("manufacturer"),
        }
        if tpm["present"] is False:
            tpm["status"] = "Not present"
        elif tpm["present"] is not True:
            tpm["status"] = "Unavailable"
        elif tpm["ready"] is False:
            tpm["status"] = "Not ready"
        elif tpm["enabled"] is False or tpm["activated"] is False:
            tpm["status"] = "Disabled or not activated"
        elif all(tpm[field] is True for field in ("ready", "enabled", "activated")):
            tpm["status"] = "Ready"
        else:
            tpm["status"] = "Partially unavailable"
    raw_volumes = data.get("volumes") or []
    if isinstance(raw_volumes, dict):
        raw_volumes = [raw_volumes]
    volumes = []
    for item in raw_volumes:
        if not isinstance(item, dict):
            continue
        protection = str(item.get("protection_status") or "Unknown")
        state = str(item.get("volume_status") or "Unknown")
        normalized = state.casefold().replace(" ", "")
        if protection.casefold() == "on" and normalized == "fullyencrypted":
            status = "Protected"
        elif normalized == "fullydecrypted":
            status = "Not encrypted"
        elif protection.casefold() != "on" and normalized == "fullyencrypted":
            status = "Protection off"
        elif "encrypt" in normalized and normalized != "fullyencrypted":
            status = "Encryption incomplete"
        elif "decrypt" in normalized:
            status = "Decryption in progress"
        elif normalized == "fullydecrypted":
            status = "Not encrypted"
        else:
            status = "Status unavailable"
        volumes.append({
            "mount_point": item.get("mount_point"),
            "volume_type": item.get("volume_type"),
            "volume_status": state,
            "protection_status": protection,
            "encryption_percentage": item.get("encryption_percentage"),
            "encryption_method": item.get("encryption_method"),
            "lock_status": item.get("lock_status"),
            "status": status,
        })
    tpm_errors = [_safe_error(data["tpm_error"])] if data.get("tpm_error") else []
    bitlocker_errors = [_safe_error(data["bitlocker_error"])] if data.get("bitlocker_error") else []
    return {"tpm": tpm, "volumes": volumes,
            "tpm_errors": tpm_errors, "bitlocker_errors": bitlocker_errors,
            "errors": tpm_errors + bitlocker_errors}


def get_tpm_bitlocker_health():
    """Query TPM state and BitLocker volume metadata without reading key material."""
    try:
        if platform.system().lower() != "windows":
            error = "TPM and BitLocker monitoring is supported only on Windows."
            return {"tpm": None, "volumes": [], "tpm_errors": [error],
                    "bitlocker_errors": [error], "errors": [error]}
    except Exception as error:
        safe = _safe_error(f"Could not determine platform: {type(error).__name__}: {error}")
        return {"tpm": None, "volumes": [], "tpm_errors": [safe],
                "bitlocker_errors": [safe], "errors": [safe]}
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _POWERSHELL_SCRIPT],
            capture_output=True, text=True, errors="replace", timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = completed.stderr or completed.stdout or "PowerShell health query failed."
            safe = _safe_error(detail)
            return {"tpm": None, "volumes": [], "tpm_errors": [safe],
                    "bitlocker_errors": [safe], "errors": [safe]}
        output = (completed.stdout or "").strip()
        return _normalize_payload(json.loads(output) if output else {})
    except subprocess.TimeoutExpired:
        error = "TPM and BitLocker health query timed out."
        return {"tpm": None, "volumes": [], "tpm_errors": [error], "bitlocker_errors": [error], "errors": [error]}
    except PermissionError:
        error = "Permission denied while reading TPM or BitLocker health."
        return {"tpm": None, "volumes": [], "tpm_errors": [error], "bitlocker_errors": [error], "errors": [error]}
    except (OSError, json.JSONDecodeError, ValueError) as error:
        safe = _safe_error(f"Could not read TPM or BitLocker health: {type(error).__name__}: {error}")
        return {"tpm": None, "volumes": [], "tpm_errors": [safe],
                "bitlocker_errors": [safe], "errors": [safe]}
    except Exception as error:
        safe = _safe_error(f"Unexpected TPM or BitLocker monitoring error: {type(error).__name__}: {error}")
        return {"tpm": None, "volumes": [], "tpm_errors": [safe],
                "bitlocker_errors": [safe], "errors": [safe]}

