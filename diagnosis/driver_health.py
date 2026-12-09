"""Driver Health Intelligence: sort every connected device into health states.

Read-only. This module only classifies records Windows already reported; it
runs no command and changes nothing.

States
  faulty      Windows reports a problem code (or a Problem/Disabled status).
              Only faulty devices can ever get a repair candidate, and only
              through the central device policy (healing/device_policy.py).
  suspicious  No problem code, but a reliable signal is odd (a started device
              with no driver, an installed driver package with no signer, or a
              status word AutoHeal does not recognise). Suspicious devices are
              never repaired automatically: manual review only.
  healthy     No problem code and nothing suspicious. "Stopped" is normal for
              resource-only system devices (timers, motherboard resources...).
  excluded    Virtual/bookkeeping devices (config.DRIVER_HEALTH_EXCLUDED_*).
              A device with a problem code is never excluded.

Nothing here claims corruption: every reason quotes what Windows reported.
"""

import hashlib
import json

import config
from healing import device_policy

FAULTY = "faulty"
SUSPICIOUS = "suspicious"
HEALTHY = "healthy"
EXCLUDED = "excluded"

_NORMAL_STATUSES = frozenset({"started", "stopped"})
_FAULT_STATUSES = frozenset({"problem", "disabled"})


def _code(value):
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _key(instance_id):
    return str(instance_id or "").strip().casefold()


def is_excluded(device):
    device = device if isinstance(device, dict) else {}
    classes = {str(item).casefold() for item in getattr(config, "DRIVER_HEALTH_EXCLUDED_CLASSES", ())}
    prefixes = tuple(str(item).casefold() for item in
                     getattr(config, "DRIVER_HEALTH_EXCLUDED_INSTANCE_PREFIXES", ()))
    if str(device.get("device_class") or "").casefold() in classes:
        return True
    instance = _key(device.get("instance_id"))
    return bool(prefixes) and instance.startswith(prefixes)


def classify_device_health(device, fault_record=None):
    """Return {"state", "problem_code", "reasons"} for one inventory record."""
    device = device if isinstance(device, dict) else {}
    source = fault_record if isinstance(fault_record, dict) else device
    code = _code(source.get("config_manager_error_code"))
    status = str(device.get("pnputil_status") or "").strip()
    if (code not in (None, 0)) or status.casefold() in _FAULT_STATUSES or isinstance(fault_record, dict):
        reasons = []
        if code not in (None, 0):
            reasons.append(f"Windows reports problem code {code}.")
        if status.casefold() in _FAULT_STATUSES:
            reasons.append(f"PnPUtil reports the status '{status}'.")
        return {"state": FAULTY, "problem_code": code if code not in (None, 0) else None,
                "reasons": reasons or ["Windows lists this device among its problem devices."]}
    if is_excluded(device):
        return {"state": EXCLUDED, "problem_code": 0,
                "reasons": ["Virtual or bookkeeping device excluded by config.py."]}
    reasons = []
    if status and status.casefold() not in _NORMAL_STATUSES:
        reasons.append(f"PnPUtil reports an unrecognised status '{status}'.")
    elif not status:
        reasons.append("PnPUtil reported no status for this device.")
    if status.casefold() == "started" and not str(device.get("driver_name") or "").strip():
        reasons.append("The device is started but Windows reports no installed driver.")
    package = device.get("installed_driver_package")
    if isinstance(package, dict) and not str(package.get("signer") or "").strip():
        reasons.append(f"The installed driver package ({package.get('inf_name') or 'unnamed'}) "
                       "has no signer name.")
    if reasons:
        return {"state": SUSPICIOUS, "problem_code": 0, "reasons": reasons}
    return {"state": HEALTHY, "problem_code": 0, "reasons": []}


def enable_option(record):
    """The "Enable Device" repair option for a Code 22 (disabled) device, or None.

    Every Code 22 device gets one, so the dashboard always shows it. It is only
    ``available`` when the central policy allows it, the existing
    OS_ALLOW_DEVICE_ENABLE switch is on and no cooldown is active; otherwise
    ``blocked_reasons`` says why. Execution still needs exact approval, a
    single-use token, administrator rights and a live re-check.
    """
    record = record if isinstance(record, dict) else {}
    if _code(record.get("config_manager_error_code", record.get("error_code"))) != 22:
        return None
    decision = device_policy.decide(device_policy.ENABLE, record)
    blocked = [] if decision["allowed"] else list(decision.get("reasons") or ["The device policy refused it."])
    if decision["allowed"]:
        if getattr(config, "OS_ALLOW_DEVICE_ENABLE", False) is not True:
            blocked.append("Enabling devices is switched off in config.py (OS_ALLOW_DEVICE_ENABLE).")
        from healing import os_recovery_cooldown
        if os_recovery_cooldown.active(device_policy.ENABLE, str(record.get("instance_id") or "")):
            blocked.append("This device was enabled recently; its cooldown is still active.")
    return {"action": device_policy.ENABLE, "label": "Enable Device", "available": not blocked,
            "policy_state": decision.get("state"), "policy_reasons": list(decision.get("reasons") or []),
            "blocked_reasons": blocked,
            "requires": "your exact approval, administrator rights and a live re-check of the device"}


def _policy_view(record):
    """Criticality and allowed operations from the central policy (never widened here)."""
    identity = device_policy.device_identity(record)
    return {"critical_reasons": device_policy.criticality(identity),
            "allowed_operations": device_policy.allowed_operations(record),
            "enable_option": enable_option(record)}


def _compact(device, health):
    package = device.get("installed_driver_package") if isinstance(device.get("installed_driver_package"), dict) else {}
    return {
        "instance_id": device.get("instance_id"),
        "name": device.get("name"),
        "device_class": device.get("device_class"),
        "pnputil_status": device.get("pnputil_status") or device.get("status"),
        "problem_code": health["problem_code"],
        "driver": device.get("driver_name") or package.get("inf_name"),
        "driver_signer": package.get("signer"),
        "state": health["state"],
        "reasons": list(health["reasons"]),
    }


def build_driver_health(inventory, device_health=None):
    """Combine the full inventory with the problem-device scan. Never raises.

    ``inventory`` is ``get_device_inventory()``; ``device_health`` is the
    existing ``get_device_health()`` result, whose problem codes are
    authoritative (it also reads code 22 from device properties).
    """
    inventory = inventory if isinstance(inventory, dict) else {}
    device_health = device_health if isinstance(device_health, dict) else {}
    errors = [str(item) for item in (inventory.get("errors") or [])]
    faults = {}
    for record in device_health.get("devices") or []:
        if isinstance(record, dict) and _key(record.get("instance_id")):
            faults[_key(record.get("instance_id"))] = record
    groups = {FAULTY: [], SUSPICIOUS: [], HEALTHY: [], EXCLUDED: []}
    seen = set()
    for device in inventory.get("devices") or []:
        if not isinstance(device, dict) or not _key(device.get("instance_id")):
            continue
        key = _key(device.get("instance_id"))
        if key in seen:
            continue
        seen.add(key)
        fault = faults.get(key)
        try:
            health = classify_device_health(device, fault)
        except Exception as error:      # never hide a device: unreadable means suspicious
            health = {"state": SUSPICIOUS, "problem_code": None,
                      "reasons": [f"AutoHeal could not classify this record ({type(error).__name__})."]}
        entry = _compact(device, health)
        if health["state"] in (FAULTY, SUSPICIOUS):
            # Policy and evidence use the problem-scan record when there is one.
            record = {**device, **(fault or {})}
            entry.update(_policy_view(record))
            entry["record"] = record
        groups[health["state"]].append(entry)
    # A problem device the inventory missed (for example it appeared between the two reads).
    for key, record in faults.items():
        if key in seen:
            continue
        health = {"state": FAULTY, "problem_code": _code(record.get("config_manager_error_code")),
                  "reasons": ["Windows lists this device among its problem devices."]}
        entry = _compact(record, health)
        entry.update(_policy_view(record))
        entry["record"] = record
        groups[FAULTY].append(entry)
    available = bool(inventory.get("devices"))
    if not available and not errors:
        errors.append("The device inventory has not been collected yet.")
    total = sum(len(items) for items in groups.values())
    return {
        "read_only": True,
        "available": available,
        "collected_at": inventory.get("collected_at"),
        "summary": {"present": total, "monitored": total - len(groups[EXCLUDED]),
                    "healthy": len(groups[HEALTHY]), "faulty": len(groups[FAULTY]),
                    "suspicious": len(groups[SUSPICIOUS]), "excluded": len(groups[EXCLUDED])},
        "faulty": groups[FAULTY],
        "suspicious": groups[SUSPICIOUS],
        "healthy": groups[HEALTHY],
        "excluded": groups[EXCLUDED],
        "errors": errors,
    }


def devices_for_ai(health):
    """Only faulty and suspicious devices; healthy and excluded ones are never sent."""
    health = health if isinstance(health, dict) else {}
    return [item for item in list(health.get("faulty") or []) + list(health.get("suspicious") or [])
            if isinstance(item, dict)]


def suspicious_finding(entry):
    """An OS finding for a suspicious device: manual review only (no problem code)."""
    record = entry.get("record") if isinstance(entry.get("record"), dict) else {}
    name = entry.get("name") or entry.get("instance_id") or "Unknown device"
    reasons = " ".join(entry.get("reasons") or [])
    return {
        "category": "Device", "target": name,
        "issue": f"{name}: suspicious driver signal ({reasons})",
        "severity": None, "status": entry.get("pnputil_status") or "Unknown",
        "error_code": 0, "instance_id": entry.get("instance_id"),
        "device_name": record.get("name"), "device_class": entry.get("device_class"),
        "hardware_ids": list(record.get("hardware_ids") or [])[:3],
        "driver": entry.get("driver"), "driver_signer": entry.get("driver_signer"),
        "driver_health_state": SUSPICIOUS, "suspicious_reasons": list(entry.get("reasons") or []),
        "rule_based_explanation": ("No problem code is reported. This is a suspicious signal only, "
                                   "so AutoHeal offers no automated repair: " + reasons),
    }


def fingerprint(findings, candidates=None, evidence_ids=None):
    """Stable hash of what the AI would be asked, so an unchanged batch is not re-sent."""
    keys = ("category", "instance_id", "error_code", "status", "device_class", "driver",
            "driver_signer", "suspicious_reasons", "driver_health_state")
    material = {
        "findings": sorted((json.dumps({key: item.get(key) for key in keys}, sort_keys=True, default=str)
                            for item in findings or [] if isinstance(item, dict))),
        "candidates": sorted(str(item) for item in candidates or []),
        "evidence": list(evidence_ids or []),
    }
    encoded = json.dumps(material, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8", errors="replace")).hexdigest()[:24]
