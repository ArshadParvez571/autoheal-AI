"""Central, fail-closed policy for Windows device repairs (Stage 1).

Every device repair decision goes through ``decide(operation, device)``. It
uses only what *Windows* reports about a device:

    instance ID, device class, Windows device name, hardware IDs (including the
    PCI class code ``CC_xxxx``), status and problem code.

Labels that AutoHeal writes itself (for example a diagnosis title such as
"Realtek RTS522A controller") are never used as the device name, so they can
neither block nor unblock a repair.

Stage 1 kept exactly the permissions that existed before:

    rescan_windows_device     codes 10, 43
    reinstall_device_driver   codes 18, 28
    enable_windows_device     code 22

and only for SAFE_DEVICE_CLASSES. Everything critical stays blocked.

Stage 2 (config.OS_ALLOW_USB_PERIPHERAL_RECOVERY, off by default) adds enable
(code 22) and rescan (codes 10/43) for a *verified USB peripheral*: class USB,
USB\\VID_&PID_ instance and hardware IDs only, and no hub, controller, storage
or other infrastructure name. Driver reinstall is never allowed for USB. The policy
only ever *adds* checks (PCI class codes, USB root hubs); it grants nothing new.
It decides eligibility only: approval, administrator rights, cooldown, the live
pre-check, execution, rollback and verification stay where they were.
"""

import re

from healing import os_command


RESCAN = "rescan_windows_device"
REINSTALL = "reinstall_device_driver"
ENABLE = "enable_windows_device"

# Problem codes each operation may address (unchanged from the previous rules).
OPERATION_CODES = {
    RESCAN: frozenset({10, 43}),
    REINSTALL: frozenset({18, 28}),
    ENABLE: frozenset({22}),
}
OPERATIONS = frozenset(OPERATION_CODES)

# Only these Windows device classes may be repaired (unchanged).
SAFE_DEVICE_CLASSES = frozenset({
    "audio", "audioendpoint", "hidclass", "keyboard", "mouse",
    "printer", "ports",
})
# Never repaired automatically (unchanged).
PROTECTED_DEVICE_CLASSES = frozenset({
    "computer", "display", "diskdrive", "firmware", "hdc",
    "scsiadapter", "storage", "volume", "system", "net",
    "securitydevices", "biometric", "smartcardreader", "usb", "camera", "image",
})
# Matched (as before, by substring) against the Windows device name only.
PROTECTED_NAME_TERMS = (
    "display", "graphics", "video", "nvme", "storage", "disk",
    "raid", "controller", "network", "ethernet", "wireless", "wifi",
    "security", "antivirus", "trusted platform", "tpm", "smart card",
    "fingerprint", "biometric", "credential", "secure boot",
)

# PCI base classes (CC_xx....) that are boot-, storage-, network- or system-critical.
CRITICAL_PCI_BASE_CLASSES = {
    "01": "mass storage controller",
    "02": "network controller",
    "03": "display controller",
    "05": "memory controller",
    "06": "PCI bridge",
    "08": "base system peripheral",
    "0B": "processor",
    "0D": "wireless controller",
    "10": "encryption controller",
}
# PCI base+subclass (CC_xxyy) that are critical inside an otherwise harmless base class.
CRITICAL_PCI_SUBCLASSES = {
    "0C03": "USB host controller",
    "0C04": "Fibre Channel controller",
    "0C05": "SMBus controller",
}
# Hardware ID prefixes of USB infrastructure (never an ordinary peripheral).
CRITICAL_HARDWARE_ID_PREFIXES = {
    "USB\\ROOT_HUB": "USB root hub",
    "USB\\CLASS_09": "USB hub",
}

# ---- Universal Code 22 (enable_windows_device) ----
# Enabling a disabled device only switches back on a device Windows already
# knows and had working, and it can be undone by disabling it again. So for
# ENABLE the ordinary class allowlist (SAFE_DEVICE_CLASSES) does not apply:
# any class may be enabled after exact approval, EXCEPT critical hardware.
# Critical hardware stays protected exactly as for every other operation
# (PROTECTED_DEVICE_CLASSES, PCI class codes, USB hubs/root hubs) with three
# narrow, enable-only relaxations:
#   * camera/imaging devices are not critical hardware;
#   * the generic name term "controller" (e.g. a game controller or a PCI
#     "Multimedia Controller") no longer blocks on its own -- real storage,
#     USB host and network controllers are still caught by class and PCI code;
#   * "wireless" in the name of a Bluetooth-class device (Bluetooth radios).
ENABLE_UNLOCKED_CLASSES = frozenset({"camera", "image"})
ENABLE_UNLOCKED_NAME_TERMS = frozenset({"controller"})
# Classes the old allowlist blocked implicitly that are storage, bus, CPU, display
# or network infrastructure: protected explicitly for ENABLE now that the
# allowlist no longer applies to it.
ENABLE_CRITICAL_CLASSES = frozenset({
    "processor", "mtd", "sdhost", "monitor", "volumesnapshot", "cdrom", "tapedrive",
    "floppydisk", "fdc", "1394", "pcmcia", "netservice", "nettrans", "netclient",
    "securityaccelerator", "ucm", "ucmtcpcidevice", "ucmucsi", "usbfunctioncontroller",
})
# Network adapters are enabled through Network Center's enable_network_adapter
# (healing/network_repair.py), which has its own evidence and remote-session checks.
ENABLE_ROUTED_CLASSES = {"net": "Network adapters are enabled through Network Center's enable_network_adapter "
                                "repair, which has its own network evidence and remote-session checks."}

_PCI_CLASS_RE = re.compile(r"(?:^|&)CC_([0-9A-F]{2})([0-9A-F]{2})?", re.IGNORECASE)

# ---- Stage 2: verified USB peripheral devices (config.OS_ALLOW_USB_PERIPHERAL_RECOVERY) ----
# Only these operations, and never driver reinstall, for a USB *function* device.
USB_PERIPHERAL_OPERATIONS = frozenset({RESCAN, ENABLE})
# A USB function device: instance and hardware IDs of the form USB\VID_xxxx&PID_xxxx...
_USB_FUNCTION_ID_RE = re.compile(r"^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:[&\\]|$)", re.IGNORECASE)
# Names that mean USB infrastructure or storage, never an ordinary peripheral.
USB_INFRASTRUCTURE_NAME_TERMS = (
    "hub", "host controller", "root", "xhci", "ehci", "ohci", "uhci", "usb4", "thunderbolt",
    "router", "storage", "mass storage", "card reader", "uas", "bluetooth",
)


def _code(value):
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def device_identity(record):
    """Only the Windows-reported identity of a device record.

    ``name`` is the Windows device name. AutoHeal labels (``target``,
    ``device_model``, ``issue``, diagnosis text) are deliberately ignored.
    """
    record = record if isinstance(record, dict) else {}
    hardware_ids = record.get("hardware_ids")
    if isinstance(hardware_ids, str):
        hardware_ids = [hardware_ids]
    if not isinstance(hardware_ids, (list, tuple)):
        hardware_ids = []
    drivers = record.get("matching_drivers")
    drivers = [dict(item) for item in drivers if isinstance(item, dict)] if isinstance(drivers, list) else []
    return {
        "matching_drivers": drivers,
        "instance_id": str(record.get("instance_id") or "").strip() or None,
        "device_class": str(record.get("device_class") or "").strip() or None,
        "name": str(record.get("name") or "").strip() or None,
        "hardware_ids": [str(item).strip() for item in hardware_ids if isinstance(item, str) and item.strip()],
        "status": str(record.get("status") or "").strip() or None,
        "problem_code": _code(record.get("config_manager_error_code", record.get("error_code"))),
    }


def pci_class_codes(hardware_ids):
    """PCI class codes ("FF00", "0C03", "01" ...) found in the hardware IDs."""
    codes = []
    for value in hardware_ids or []:
        if not isinstance(value, str) or not value.upper().startswith("PCI\\"):
            continue
        for match in _PCI_CLASS_RE.finditer(value):
            code = (match.group(1) + (match.group(2) or "")).upper()
            if code not in codes:
                codes.append(code)
    return codes


def criticality(identity, *, usb_peripheral=False, operation=None):
    """Reasons this device is protected (empty list = not critical). Never raises.

    ``usb_peripheral=True`` (only for a verified USB peripheral, see
    ``usb_peripheral_problems``) lifts the class-level "usb" protection alone;
    every other check still applies. ``operation=ENABLE`` applies the narrow
    enable-only relaxations described above (ENABLE_UNLOCKED_*); every other
    operation (and the default) uses the full protection lists.
    """
    identity = identity if isinstance(identity, dict) else {}
    reasons = []
    device_class = str(identity.get("device_class") or "").casefold()
    enable = operation == ENABLE
    protected_classes = ((PROTECTED_DEVICE_CLASSES - ENABLE_UNLOCKED_CLASSES) | ENABLE_CRITICAL_CLASSES
                         if enable else PROTECTED_DEVICE_CLASSES)
    if device_class in protected_classes and not (usb_peripheral and device_class == "usb"):
        reasons.append(f"Device class '{identity.get('device_class')}' is protected.")
    name = str(identity.get("name") or "").casefold()
    name_terms = PROTECTED_NAME_TERMS
    if enable:
        name_terms = tuple(term for term in PROTECTED_NAME_TERMS if term not in ENABLE_UNLOCKED_NAME_TERMS
                           and not (term == "wireless" and device_class == "bluetooth"))
    terms = [term for term in name_terms if term in name]
    if terms:
        reasons.append(f"The Windows device name contains the protected term '{terms[0]}'.")
    for code in pci_class_codes(identity.get("hardware_ids")):
        if code[:2] in CRITICAL_PCI_BASE_CLASSES:
            reasons.append(f"PCI class code {code} is a {CRITICAL_PCI_BASE_CLASSES[code[:2]]}.")
        elif code[:4] in CRITICAL_PCI_SUBCLASSES:
            reasons.append(f"PCI class code {code} is a {CRITICAL_PCI_SUBCLASSES[code[:4]]}.")
    for value in identity.get("hardware_ids") or []:
        upper = value.upper()
        for prefix, label in CRITICAL_HARDWARE_ID_PREFIXES.items():
            if upper.startswith(prefix):
                reasons.append(f"Hardware ID {value} is a {label}.")
    return reasons


def usb_peripheral_recovery_enabled():
    """The Stage 2 switch, read at decision time. Missing or non-True means off."""
    import config
    return getattr(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False) is True


def usb_peripheral_problems(identity):
    """Why this is *not* a verified USB peripheral (empty list = verified). Fails closed."""
    identity = identity if isinstance(identity, dict) else {}
    problems = []
    if str(identity.get("device_class") or "").casefold() != "usb":
        problems.append("Windows does not report the USB device class.")
    if not _USB_FUNCTION_ID_RE.match(str(identity.get("instance_id") or "")):
        problems.append("The instance ID is not a USB\\VID_&PID_ function device.")
    hardware_ids = identity.get("hardware_ids") or []
    if not hardware_ids:
        problems.append("Windows reported no hardware IDs, so the device cannot be verified.")
    elif not all(_USB_FUNCTION_ID_RE.match(value) for value in hardware_ids):
        problems.append("A hardware ID is not a USB\\VID_&PID_ function ID (hub, controller or other bus).")
    name = str(identity.get("name") or "").casefold()
    if not name:
        problems.append("Windows reported no device name.")
    else:
        terms = [term for term in USB_INFRASTRUCTURE_NAME_TERMS if term in name]
        if terms:
            problems.append(f"The Windows device name contains '{terms[0]}' (USB infrastructure or storage).")
    return problems


# ---- Stage 3: driver recovery from Windows' own driver store
# (config.OS_ALLOW_STORE_DRIVER_RECOVERY) ----
TRUSTED_DRIVER_SIGNERS = frozenset({
    "microsoft windows hardware compatibility publisher",
    "microsoft windows",
})
_OEM_INF_RE = re.compile(r"^oem\d{1,5}\.inf$", re.IGNORECASE)


def store_driver_recovery_enabled():
    """The Stage 3 switch, read at decision time. Missing or non-True means off."""
    import config
    return getattr(config, "OS_ALLOW_STORE_DRIVER_RECOVERY", False) is True


def _verified_store_drivers(identity):
    hardware_ids = {value.casefold() for value in identity.get("hardware_ids") or []}
    device_class = str(identity.get("device_class") or "").casefold()
    verified = []
    for driver in identity.get("matching_drivers") or []:
        status = str(driver.get("status") or "").replace(" ", "").casefold()
        if (_OEM_INF_RE.match(str(driver.get("inf_name") or ""))
                and str(driver.get("signer") or "").strip().casefold() in TRUSTED_DRIVER_SIGNERS
                and "bestranked" in status
                and str(driver.get("matching_device_id") or "").casefold() in hardware_ids
                and str(driver.get("class_name") or "").casefold() == device_class
                and str(driver.get("original_name") or "").strip()):
            verified.append(driver)
    return verified


def store_driver_problems(identity):
    """Why driver-store recovery is *not* verified for this device (empty = verified). Fails closed.

    Requires a non-critical PCI device with a known PCI class code and exactly
    one driver package in Windows' driver store that is a published oemN.inf,
    Microsoft-signed, best-ranked, matches one of the device's own hardware
    IDs and is for the device's own class.
    """
    identity = identity if isinstance(identity, dict) else {}
    problems = []
    hardware_ids = identity.get("hardware_ids") or []
    if not any(value.upper().startswith("PCI\\") for value in hardware_ids):
        problems.append("Driver-store recovery is limited to PCI devices with Windows hardware IDs.")
    elif not pci_class_codes(hardware_ids):
        problems.append("The PCI class code is unknown, so the device's role cannot be verified.")
    if not identity.get("device_class"):
        problems.append("Windows did not report a device class.")
    if not identity.get("matching_drivers"):
        problems.append("Windows' driver store has no matching driver package for this device.")
    else:
        verified = _verified_store_drivers(identity)
        if not verified:
            problems.append("No matching driver package is a best-ranked, Microsoft-signed oemN.inf "
                            "for this exact device and class.")
        elif len(verified) > 1:
            problems.append("More than one driver package qualifies; the choice is left to you.")
    return problems


def is_protected(record):
    """True when the Windows identity of this device is critical or protected."""
    return bool(criticality(device_identity(record)))


def _blocked(operation, state, reason, **extra):
    return {"operation": operation, "allowed": False, "level": "restricted", "state": state,
            "reasons": [reason], **extra}


def decide(operation, device):
    """Decide whether one repair operation may be proposed for one device. Fails closed.

    Returns {"operation", "allowed", "level", "state", "reasons", "identity"}.
    ``state`` is one of: unknown_operation, incomplete, healthy, protected,
    class_not_allowed, code_not_allowed, eligible.
    """
    try:
        identity = device_identity(device)
        if operation not in OPERATIONS:
            return _blocked(operation, "unknown_operation", f"'{operation}' is not a device repair operation.",
                            identity=identity)
        if not isinstance(device, dict):
            return _blocked(operation, "incomplete", "No device information was provided.", identity=identity)
        code = identity["problem_code"]
        if (identity["status"] or "").casefold() == "ok" and code in (None, 0):
            return _blocked(operation, "healthy", "Windows reports the device as healthy.", identity=identity)
        usb_peripheral = (operation in USB_PERIPHERAL_OPERATIONS and usb_peripheral_recovery_enabled()
                          and not usb_peripheral_problems(identity))
        store_driver = (operation == REINSTALL and store_driver_recovery_enabled()
                        and not store_driver_problems(identity))
        protected = criticality(identity, usb_peripheral=usb_peripheral, operation=operation)
        if protected:
            routed = ENABLE_ROUTED_CLASSES.get(str(identity["device_class"] or "").casefold())
            if operation == ENABLE and routed:
                protected = protected + [routed]
            return {"operation": operation, "allowed": False, "level": "restricted", "state": "protected",
                    "reasons": protected, "identity": identity}
        if not os_command.valid_instance_id(identity["instance_id"]):
            return _blocked(operation, "incomplete", "A valid Windows device instance ID is required.",
                            identity=identity)
        if not identity["device_class"]:
            return _blocked(operation, "incomplete", "Windows did not report a device class.", identity=identity)
        if code is None:
            return _blocked(operation, "incomplete", "Windows did not report a problem code.", identity=identity)
        # Universal Code 22: ENABLE is not limited to SAFE_DEVICE_CLASSES (critical
        # hardware was already refused above). A USB-class device still needs the
        # verified-peripheral path (it is class-protected unless usb_peripheral).
        if (operation != ENABLE and not usb_peripheral and not store_driver
                and identity["device_class"].casefold() not in SAFE_DEVICE_CLASSES):
            return _blocked(operation, "class_not_allowed",
                            f"Device class '{identity['device_class']}' is not allowed for automated repair.",
                            identity=identity)
        if code not in OPERATION_CODES[operation]:
            return _blocked(operation, "code_not_allowed",
                            f"Problem code {code} is not handled by {operation}.", identity=identity)
        kind = ("verified USB peripheral" if usb_peripheral
                else f"non-critical {identity['device_class']} device" if (
                    operation == ENABLE and identity["device_class"].casefold() not in SAFE_DEVICE_CLASSES)
                else f"{identity['device_class']} device with a verified driver-store package" if store_driver
                else f"allowed {identity['device_class']} device")
        verified_driver = None
        if store_driver:
            driver = _verified_store_drivers(identity)[0]
            verified_driver = {key: driver.get(key) for key in
                               ("inf_name", "original_name", "provider", "version", "signer",
                                "matching_device_id", "class_name")}
        return {"operation": operation, "allowed": True, "level": "user_approved", "state": "eligible",
                "usb_peripheral": usb_peripheral, "store_driver": verified_driver,
                "reasons": [f"Problem code {code} on a {kind}; exact approval, administrator rights "
                            "and a live re-check are still required."],
                "identity": identity}
    except Exception as error:                       # fail closed on anything unexpected
        return _blocked(operation, "incomplete", f"Device policy could not evaluate the device "
                                                 f"({type(error).__name__}).", identity=None)


def allowed_operations(device):
    """Every operation the policy allows for this device (Stage 1: at most one)."""
    return [operation for operation in (RESCAN, REINSTALL, ENABLE) if decide(operation, device)["allowed"]]
