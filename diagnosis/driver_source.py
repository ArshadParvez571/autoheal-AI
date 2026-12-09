"""Stage 4: read-only driver-source identification for devices without a usable driver.

For a device with problem code 28 (no driver) or 18 (driver needs reinstalling)
this explains *what the hardware is* and *where a trustworthy driver can come
from*. It only reads the record Windows already reported: it runs no command,
contacts no website, downloads nothing and installs nothing.

A driver source named here is guidance, never a verified package. AutoHeal can
only verify a driver once Windows itself lists it as a matching, signed package
in its driver store (the Stage 3 rule in healing/device_policy.py).
"""

import re

from healing import device_policy

# PCI vendor IDs (chip makers) AutoHeal can name. Unknown IDs stay unnamed.
PCI_VENDORS = {
    "1022": "AMD", "1002": "AMD (ATI graphics)", "8086": "Intel", "10EC": "Realtek",
    "10DE": "NVIDIA", "14E4": "Broadcom", "168C": "Qualcomm Atheros", "17CB": "Qualcomm",
    "1B21": "ASMedia", "1217": "O2 Micro", "1180": "Ricoh",
}
# PCI subsystem vendor IDs (usually the PC maker) AutoHeal can name.
SUBSYSTEM_VENDORS = {
    "17AA": "Lenovo", "103C": "HP", "1028": "Dell", "1043": "ASUS", "1025": "Acer",
    "1462": "MSI", "144D": "Samsung", "1414": "Microsoft", "1179": "Toshiba",
}
# PCI base classes (CC_xx).
PCI_BASE_CLASSES = {
    "00": "unclassified device", "01": "mass storage controller", "02": "network controller",
    "03": "display controller", "04": "multimedia controller", "05": "memory controller",
    "06": "bridge", "07": "communication controller", "08": "system peripheral",
    "09": "input device controller", "0A": "docking station", "0B": "processor",
    "0C": "serial bus controller", "0D": "wireless controller", "0E": "intelligent controller",
    "0F": "satellite communication controller", "10": "encryption controller",
    "11": "signal processing controller", "12": "processing accelerator",
    "13": "non-essential instrumentation", "FF": "vendor-specific device",
}

_PCI_RE = re.compile(r"VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&SUBSYS_([0-9A-F]{4})([0-9A-F]{4}))?"
                     r"(?:&REV_([0-9A-F]{2}))?", re.IGNORECASE)
_DRIVER_CODES = frozenset({18, 28})


def _code(value):
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def pci_identity(hardware_ids, instance_id=None):
    """Vendor, device, subsystem and revision from Windows' PCI IDs (most specific first)."""
    identity = {"vendor_id": None, "device_id": None, "subsystem_vendor_id": None,
                "subsystem_device_id": None, "revision": None}
    candidates = [value for value in (hardware_ids or []) if isinstance(value, str)]
    if isinstance(instance_id, str):
        candidates.append(instance_id)
    for value in candidates:
        if not value.upper().startswith("PCI\\"):
            continue
        match = _PCI_RE.search(value)
        if not match:
            continue
        identity["vendor_id"] = identity["vendor_id"] or match.group(1).upper()
        identity["device_id"] = identity["device_id"] or match.group(2).upper()
        if match.group(3) and not identity["subsystem_vendor_id"]:
            # SUBSYS_ddddvvvv: device ID first, subsystem vendor ID last.
            identity["subsystem_device_id"] = match.group(3).upper()
            identity["subsystem_vendor_id"] = match.group(4).upper()
        if match.group(5) and not identity["revision"]:
            identity["revision"] = match.group(5).upper()
    return identity


def _class_description(hardware_ids):
    codes = device_policy.pci_class_codes(hardware_ids)
    if not codes:
        return None, None
    code = max(codes, key=len)
    return code, PCI_BASE_CLASSES.get(code[:2], "unlisted PCI class")


def driver_source_guidance(device, *, system_manufacturer=None, system_model=None, model_name=None):
    """Read-only identification and driver-source guidance, or None when not applicable.

    Applies to problem codes 18 and 28 only. Never claims a source is verified.
    """
    device = device if isinstance(device, dict) else {}
    code = _code(device.get("config_manager_error_code", device.get("error_code")))
    if code not in _DRIVER_CODES:
        return None
    hardware_ids = [value for value in (device.get("hardware_ids") or []) if isinstance(value, str)]
    pci = pci_identity(hardware_ids, device.get("instance_id"))
    class_code, class_name = _class_description(hardware_ids)
    identity = device_policy.device_identity(device)
    store_problems = device_policy.store_driver_problems(identity)
    store_ready = not store_problems
    has_packages = bool(identity.get("matching_drivers"))

    chip_vendor = PCI_VENDORS.get(pci["vendor_id"] or "")
    pc_vendor = SUBSYSTEM_VENDORS.get(pci["subsystem_vendor_id"] or "")
    maker = str(system_manufacturer or "").strip() or None
    model = str(system_model or "").strip() or None
    # The PC maker is trusted as the source only when the subsystem vendor agrees with it.
    maker_matches = bool(pc_vendor and maker and pc_vendor.casefold() in maker.casefold())

    identification = []
    if pci["vendor_id"]:
        identification.append(f"Chip maker: {chip_vendor or 'unlisted vendor'} (PCI vendor ID {pci['vendor_id']}), "
                              f"device ID {pci['device_id']}"
                              + (f", revision {pci['revision']}" if pci["revision"] else "") + ".")
    if model_name:
        identification.append(f"Likely device: {model_name}.")
    generic_subsystem = bool(pci["subsystem_vendor_id"]) and pci["subsystem_vendor_id"] == pci["vendor_id"]
    if generic_subsystem:
        identification.append(f"The subsystem ID ({pci['subsystem_vendor_id']}) is the chip maker's own generic "
                              "ID, so it does not name the computer maker.")
    elif pci["subsystem_vendor_id"]:
        maker_text = f"a {pc_vendor} system" if pc_vendor else "a system whose maker AutoHeal does not list"
        identification.append(f"Built into {maker_text} (PCI subsystem vendor ID {pci['subsystem_vendor_id']}).")
    if class_code:
        identification.append(f"PCI class {class_code}: {class_name}.")
    if not identification:
        identification.append("Windows did not report PCI IDs, so the hardware could not be identified precisely.")

    if store_ready:
        store_status = ("Windows' driver store already holds a verified matching package; the driver-store "
                        "recovery can use it after your approval"
                        + ("." if device_policy.store_driver_recovery_enabled() else
                           " once OS_ALLOW_STORE_DRIVER_RECOVERY is set to True in config.py."))
    elif has_packages:
        store_status = ("Windows lists a matching package, but it does not meet AutoHeal's verification rules "
                        "(" + store_problems[0] + ")")
    else:
        store_status = "Windows' driver store has no matching driver package for this device."

    sources = ["Windows Update: Settings > Windows Update > Advanced options > Optional updates > "
               "Driver updates. Drivers offered there are signed and matched by Windows."]
    if maker_matches:
        sources.append(f"{maker}'s official support site"
                       + (f" for {model}" if model else "")
                       + f": search the driver downloads for the hardware ID below (for example the "
                         f"{chip_vendor or 'chipset'} chipset, audio or sensor package).")
    elif pc_vendor:
        sources.append(f"{pc_vendor}'s official support site for this computer model: search for the hardware ID below.")
    elif maker:
        sources.append(f"{maker}'s official support site"
                       + (f" for {model}" if model else "")
                       + ": this device is built into the computer, so its driver usually comes in the "
                         "maker's chipset or platform package. Search for the hardware ID below.")
    else:
        sources.append("The computer maker's official support site for this exact model: search for the hardware ID below.")
    if chip_vendor:
        sources.append(f"Only if the computer maker offers nothing: {chip_vendor}'s official driver site "
                       "(generic drivers may lack the maker's customisations).")
    sources.append("After installing a driver package, scan again: AutoHeal can then verify it from "
                   "Windows' driver store and, if needed, offer the approved driver-store recovery.")

    search_id = next((value for value in hardware_ids if "SUBSYS_" in value.upper()),
                     hardware_ids[0] if hardware_ids else None)
    return {
        "read_only": True,
        "verified_source": False,
        "problem_code": code,
        "pci": pci,
        "pci_class_code": class_code,
        "pci_class_name": class_name,
        "chip_vendor": chip_vendor,
        "pc_vendor": pc_vendor,
        "system_manufacturer_matches": maker_matches,
        "identification": identification,
        "driver_store_status": store_status,
        "driver_store_ready": store_ready,
        "search_hardware_id": search_id,
        "sources": sources,
        "note": ("Guidance only: AutoHeal has not checked or downloaded any package, and never installs "
                 "drivers from the internet."),
    }
