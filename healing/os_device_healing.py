"""Conservative, approval-gated Plug-and-Play device rescanning."""

import json
import logging
import platform
import subprocess

from healing import device_policy, os_recovery_cooldown
from healing.repair_approval import approval_matches, approval_status, build_approval_request


ACTION = device_policy.RESCAN
# The device lists live in healing/device_policy.py (one central, fail-closed policy).
RECOVERABLE_CONFIG_MANAGER_CODES = device_policy.OPERATION_CODES[device_policy.RESCAN]
SAFE_DEVICE_CLASSES = device_policy.SAFE_DEVICE_CLASSES
PROTECTED_DEVICE_CLASSES = device_policy.PROTECTED_DEVICE_CLASSES
PROTECTED_NAME_TERMS = device_policy.PROTECTED_NAME_TERMS

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_LOGGER = logging.getLogger(__name__)


def build_device_approval(instance_id):
    """Build approval bound to the exact device instance and rescan action."""
    return build_approval_request(ACTION, target_device=instance_id)


def _is_protected(device):
    """Windows identity only (class, Windows name, hardware IDs / PCI class code)."""
    return device_policy.is_protected(device)


def classify_device(device):
    """Return a conservative rescan eligibility decision from monitor data."""
    device = device if isinstance(device, dict) else {}
    status = str(device.get("status") or "").strip().casefold()
    try:
        code = int(device.get("config_manager_error_code"))
    except (TypeError, ValueError):
        code = None
    instance_id = str(device.get("instance_id") or "").strip()
    device_class = str(device.get("device_class") or "").strip()
    result = {
        "action": None,
        "instance_id": instance_id or None,
        "diagnosis": "Device state is not eligible for automated recovery; manual investigation is recommended.",
    }
    if status == "ok" and (code is None or code == 0):
        result["state"] = "healthy"
        result["diagnosis"] = "Device is reporting a healthy state."
        return result
    # The central policy decides; the messages below only explain its answer.
    decision = device_policy.decide(ACTION, device)
    state = decision.get("state")
    if decision["allowed"]:
        result.update(
            action=ACTION,
            state="recoverable_candidate",
            diagnosis=f"Device reports Configuration Manager code {code}; an approved instance-scoped rescan may allow PnP to re-detect it.",
        )
        if decision.get("usb_peripheral"):
            result["usb_peripheral"] = True
        return result
    result["policy_reasons"] = decision.get("reasons") or []
    if state == "protected":
        result["state"] = "protected"
        result["diagnosis"] = (
            "Device belongs to a protected or critical class; automated recovery is blocked. "
            "Use Device Manager or the device vendor for manual intervention."
        )
        return result
    result["state"] = "manual_review"
    if not instance_id:
        result["diagnosis"] = "Device instance ID is missing; safe instance-scoped recovery is unavailable."
    elif state == "class_not_allowed":
        result["diagnosis"] = f"Device class {device_class or 'unknown'} is outside the safe rescan allowlist. Manual investigation is recommended."
    elif state == "code_not_allowed":
        descriptions = {
            22: "Windows reports that the device is disabled; a rescan does not enable it. Review it in Device Manager.",
            18: "Windows reports that the device driver configuration is incomplete and requires reinstallation. Driver changes are manual only.",
            28: "No driver is installed; AutoHeal will not install or modify drivers. Use the device vendor or Device Manager for manual intervention.",
            31: "Windows cannot load the driver; manual driver investigation in Device Manager or with the device vendor is required.",
        }
        result["diagnosis"] = descriptions.get(
            code, f"Configuration Manager code {code!r} is not allowlisted for rescan recovery."
        )
    else:
        result["diagnosis"] = " ".join(result["policy_reasons"]) or result["diagnosis"]
    return result


def _is_administrator():
    if platform.system().casefold() != "windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _powershell_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def _get_device_snapshot(instance_id):
    script = f"""
$ErrorActionPreference = 'Stop'
$device = Get-PnpDevice -InstanceId {_powershell_quote(instance_id)} -ErrorAction Stop
[pscustomobject]@{{
    name = $device.FriendlyName
    device_class = $device.Class
    status = $device.Status
    config_manager_error_code = $device.ConfigManagerErrorCode
    instance_id = $device.InstanceId
    hardware_ids = @($device.HardwareID)
}} | ConvertTo-Json -Compress
"""
    completed = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, errors="replace", timeout=20,
        creationflags=_CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "PnP device query failed.").strip()
        raise RuntimeError(detail[:300])
    data = json.loads((completed.stdout or "{}").strip() or "{}")
    if not isinstance(data, dict):
        raise ValueError("Unexpected PnP device query result.")
    return data


def _rescan_device(instance_id):
    """Ask PnP to rescan one exact instance; never restart/disable the device."""
    completed = subprocess.run(
        ["pnputil.exe", "/scan-devices", "/instanceid", instance_id],
        capture_output=True, text=True, errors="replace", timeout=60,
        creationflags=_CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "PnP device rescan failed.").strip()
        raise RuntimeError(detail[:300])
    return {"returncode": completed.returncode, "output": (completed.stdout or "").strip()[:300]}


def _is_healthy(device):
    result = classify_device(device)
    return result.get("state") == "healthy"


def _record(result):
    try:
        _LOGGER.info("Windows device healing result", extra={"device_healing": dict(result)})
    except Exception:
        pass
    return result


def rescan_approved_device(
    instance_id,
    approval=None,
    *,
    device_get=None,
    rescan=None,
    is_administrator=None,
):
    """Rescan one allowlisted peripheral after exact approval and rechecks."""
    approval_valid = approval_matches(approval, ACTION, target_device=instance_id)
    result = {
        "action": ACTION,
        "target_device": instance_id,
        "approval_result": approval_status(approval, ACTION, target_device=instance_id),
        "execution_attempted": False,
        "verification_outcome": "not_run",
    }

    def finish(status, reason, **extra):
        result.update(status=status, reason=reason, **extra)
        if status == "completed":
            result["verification_outcome"] = "verified"
        elif status == "verification_failed":
            result["verification_outcome"] = "failed"
        return _record(result)

    if not isinstance(instance_id, str) or not instance_id.strip():
        return finish("blocked", "Device instance ID is required.")
    if not approval_valid:
        result["approval_request"] = build_device_approval(instance_id)
        return finish("awaiting_approval", "Exact device rescan approval is required.")
    admin_check = is_administrator or _is_administrator
    try:
        if not admin_check():
            return finish("blocked", "Administrator privileges are unavailable.")
    except Exception as error:
        return finish("blocked", f"Administrator check failed: {type(error).__name__}: {error}")

    get_device = device_get or _get_device_snapshot
    scan = rescan or _rescan_device
    try:
        current = get_device(instance_id)
    except Exception as error:
        return finish("blocked", f"Could not inspect device before rescan: {type(error).__name__}: {error}")
    if not isinstance(current, dict):
        return finish("blocked", "Device query returned an invalid record.")
    if str(current.get("instance_id") or "").casefold() != instance_id.casefold():
        return finish("blocked", "Queried device identity does not match the approved instance ID.")
    eligibility = classify_device(current)
    if eligibility["state"] == "healthy":
        return finish("already_healthy", eligibility["diagnosis"])
    if eligibility["state"] != "recoverable_candidate":
        return finish("blocked", eligibility["diagnosis"], device_class=current.get("device_class"),
                      config_manager_error_code=current.get("config_manager_error_code"))

    # Re-read immediately before the operation. Never act on a changed device.
    try:
        current = get_device(instance_id)
    except Exception as error:
        return finish("blocked", f"Could not recheck device before rescan: {type(error).__name__}: {error}")
    if not isinstance(current, dict) or str(current.get("instance_id") or "").casefold() != instance_id.casefold():
        return finish("blocked", "Device identity changed before the rescan.")
    eligibility = classify_device(current)
    if eligibility["state"] == "healthy":
        return finish("already_healthy", "Device became healthy before the rescan.")
    if eligibility["state"] != "recoverable_candidate":
        return finish("blocked", "Device state or class changed before the rescan; no action was taken.")

    # Cooldown starts at the real attempt (success or failure), every caller alike.
    os_recovery_cooldown.record(ACTION, instance_id)
    try:
        result["execution_attempted"] = True
        scan(instance_id)
    except subprocess.TimeoutExpired:
        return finish("start_failed", "Device rescan timed out.")
    except Exception as error:
        return finish("start_failed", f"Device rescan failed: {type(error).__name__}: {error}")

    try:
        verified = get_device(instance_id)
    except Exception as error:
        return finish("verification_failed", f"Could not verify device after rescan: {type(error).__name__}: {error}")
    if not isinstance(verified, dict) or str(verified.get("instance_id") or "").casefold() != instance_id.casefold():
        return finish("verification_failed", "Device could not be identified after rescan.")
    if _is_healthy(verified):
        return finish("completed", "Device reports a healthy state after rescan.", verified_status=verified.get("status"),
                      verified_config_manager_error_code=verified.get("config_manager_error_code"))
    return finish("verification_failed", "Device remains in an error state after rescan.",
                  verified_status=verified.get("status"),
                  verified_config_manager_error_code=verified.get("config_manager_error_code"))
