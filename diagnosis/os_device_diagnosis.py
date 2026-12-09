"""Evidence-bound diagnosis for Windows Plug-and-Play device problems."""

import re


_PCI_VENDOR_NAMES = {
    "1022": "Advanced Micro Devices (AMD)",
    "10ec": "Realtek Semiconductor",
}

# Exact IDs with a well-known device name. Unmapped IDs remain explicitly
# unidentified instead of being guessed from a generic Device Manager label.
_PCI_DEVICE_NAMES = {
    ("1022", "15e2"): "AMD Audio CoProcessor",
    ("1022", "15e4"): "AMD Sensor Fusion Hub",
    ("10ec", "522a"): "Realtek RTS522A controller",
}

_PROBLEM_CODE_TEXT = {
    10: "Windows cannot start this device.",
    18: "Windows says the device driver setup is incomplete and needs to be reinstalled.",
    22: "The device is disabled in Windows.",
    28: "Windows has no compatible driver installed for this device.",
    31: "Windows cannot load the driver required by this device.",
    43: "Windows stopped this device after it reported a problem.",
}

_PLACEHOLDER_MODELS = {
    "invalid", "unknown", "unavailable", "default string", "system product name",
    "to be filled by o.e.m.", "to be filled by oem", "not specified",
}


def _usable_hardware_value(value):
    value = str(value or "").strip()
    folded = value.casefold()
    if (not value or folded in _PLACEHOLDER_MODELS
            or "invalid" in folded or "to be filled" in folded
            or "not specified" in folded):
        return None
    return value


def _hardware_identity(device):
    hardware_ids = device.get("hardware_ids") or []
    if isinstance(hardware_ids, str):
        hardware_ids = [hardware_ids]
    for hardware_id in hardware_ids:
        match = re.search(r"(?:^|\\)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})", str(hardware_id), re.I)
        if match:
            return match.group(1).lower(), match.group(2).lower()
    instance_id = str(device.get("instance_id") or "")
    match = re.search(r"(?:^|\\)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})", instance_id, re.I)
    return (match.group(1).lower(), match.group(2).lower()) if match else (None, None)


def _driver_details(device):
    details = []
    installed = device.get("installed_driver")
    if isinstance(installed, dict):
        values = [
            installed.get("description"), installed.get("provider"),
            installed.get("version"), installed.get("inf_path"),
        ]
        detail = " · ".join(str(value) for value in values if value)
        if detail:
            details.append(f"Windows reports an installed driver: {detail}.")
    for driver in device.get("matching_drivers") or []:
        if not isinstance(driver, dict):
            continue
        values = [driver.get("provider"), driver.get("original_name") or driver.get("inf_name"),
                  driver.get("version"), driver.get("status")]
        detail = " · ".join(str(value) for value in values if value)
        if detail:
            details.append(f"A matching driver package is available: {detail}.")
    return details


def diagnose_device(device, recovery=None, *, system_manufacturer=None, system_model=None):
    """Describe a non-zero device problem and its safe recovery readiness."""
    device = device if isinstance(device, dict) else {}
    recovery = recovery if isinstance(recovery, dict) else {}
    try:
        code = int(device.get("config_manager_error_code"))
    except (TypeError, ValueError):
        code = None

    vendor_id, device_id = _hardware_identity(device)
    vendor_metadata = str(device.get("manufacturer") or "").strip()
    vendor = (vendor_metadata if vendor_metadata.casefold() not in {"unknown", "unavailable"}
              else None) or _PCI_VENDOR_NAMES.get(vendor_id)
    model = _PCI_DEVICE_NAMES.get((vendor_id, device_id))
    reported_name = _usable_hardware_value(device.get("name")) or ""
    generic_names = {"", "pci device", "unknown device", "device",
                     "unidentified pci device", "unknown pci device"}
    if not model and reported_name.casefold() not in generic_names:
        model = reported_name
    model = model or "Not identified from the available device metadata"

    problem = _PROBLEM_CODE_TEXT.get(
        code, f"Windows reports device problem code {code}." if code is not None
        else "Windows reported a device problem, but the problem code is unavailable."
    )
    driver_details = _driver_details(device)
    if code == 28:
        driver_state = "missing"
        driver_summary = "No compatible driver is installed."
    elif code == 18:
        driver_state = "incomplete"
        driver_summary = "The driver configuration is incomplete and Windows requires reinstallation."
    elif device.get("installed_driver"):
        driver_state = "available"
        driver_summary = "Windows reports driver details for this device."
    elif device.get("matching_drivers"):
        driver_state = "available"
        driver_summary = "Windows has a matching driver package available; its active installation state is not confirmed."
    else:
        driver_state = "unknown"
        driver_summary = "Installed driver details are unavailable."

    action = recovery.get("action")
    if recovery.get("state") == "recoverable_candidate" and action:
        repairability = "Eligible for an explicitly approved device rescan"
        next_step = (
            "Review the exact device instance and, if appropriate, approve the existing rescan. "
            "AutoHeal will verify the device status and problem code afterward."
        )
    elif code in {18, 28}:
        repairability = "Manual driver recovery"
        reliable_manufacturer = _usable_hardware_value(system_manufacturer)
        reliable_model = _usable_hardware_value(system_model)
        hardware_ids = device.get("hardware_ids") or []
        if isinstance(hardware_ids, str):
            hardware_ids = [hardware_ids]
        hardware_id = next((str(item).strip() for item in hardware_ids if str(item).strip()), None)
        device_class = _usable_hardware_value(device.get("device_class"))
        if reliable_manufacturer and reliable_model:
            source = f"{reliable_manufacturer}'s official support page for {reliable_model}"
        elif reliable_manufacturer:
            source = f"{reliable_manufacturer}'s official support information"
        else:
            source = "the computer or device manufacturer's official support information"
        identity_details = []
        if hardware_id:
            identity_details.append(f"hardware ID {hardware_id}")
        if device_class:
            identity_details.append(f"device class {device_class}")
        identity_text = (" The available identification is " + " and ".join(identity_details) + ".") if identity_details else ""
        next_step = (
            f"Manually check {source} for a driver matching the exact device and Windows version.{identity_text} "
            "Verify the package applies to this exact model before installing it; AutoHeal will not install or change drivers."
        )
    else:
        repairability = "Manual investigation"
        next_step = (
            "Review the device and its problem code in Device Manager, then follow the computer or device manufacturer's "
            "official guidance. AutoHeal will not install, remove, disable, or update drivers."
        )

    # Stage 4: read-only identification and driver-source guidance (codes 18/28 only).
    from diagnosis.driver_source import driver_source_guidance
    try:
        driver_source = driver_source_guidance(
            device, system_manufacturer=_usable_hardware_value(system_manufacturer),
            system_model=_usable_hardware_value(system_model),
            model_name=_PCI_DEVICE_NAMES.get((vendor_id, device_id)))
    except Exception:
        driver_source = None

    return {
        "driver_source": driver_source,
        "hardware_vendor": vendor or "Not identified from the available hardware IDs",
        "vendor_id": vendor_id,
        "device_id": device_id,
        "device_model": model,
        "problem_code": code,
        "problem_explanation": problem,
        "driver_state": driver_state,
        "driver_summary": driver_summary,
        "driver_details": driver_details,
        "repairability": repairability,
        "next_step": next_step,
    }
