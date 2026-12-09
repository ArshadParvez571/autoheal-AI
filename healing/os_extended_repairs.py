"""Single table for the extended Windows OS repairs (routing, AI targets, findings).

Used by ``execute_auto_repair`` (routing), ``validate_os_decision`` (AI target
shape and finding category) and the OS scan (finding categories). Healers are
referenced by dotted name and imported only when an approved repair runs.
"""

import importlib
from dataclasses import dataclass
from types import MappingProxyType

from healing.repair_registry import (
    TARGET_DEVICE, TARGET_NONE, TARGET_SERVICE, TARGET_VOLUME, get_capability,
)


# Shape of the "target" object the AI must return for each target kind.
AI_TARGET_KEYS = {
    TARGET_NONE: None,
    TARGET_SERVICE: "service_name",
    TARGET_DEVICE: "device_instance_id",
    TARGET_VOLUME: "drive_letter",
}


@dataclass(frozen=True)
class ExtendedOSRepair:
    action: str
    healer: str                 # "module.function"; signature (target, approval=None)
    categories: tuple           # OS finding categories this repair may address
    target_source: str          # "target_process" | "target_device" | "none"
    finding_check: str = ""     # "module.function(finding) -> bool": shared eligibility policy


_REPAIRS = (
    ExtendedOSRepair("reset_windows_update_components",
                     "healing.os_update_healing.reset_windows_update_components",
                     ("Windows Update",), "none",
                     "healing.os_update_healing.update_reset_is_justified"),
    ExtendedOSRepair("repair_component_store",
                     "healing.os_integrity_healing.repair_component_store",
                     ("System Integrity",), "none",
                     "diagnosis.os_integrity_diagnosis.component_store_repair_is_justified"),
    ExtendedOSRepair("repair_system_files",
                     "healing.os_integrity_healing.repair_system_files",
                     ("System Integrity",), "none",
                     "diagnosis.os_integrity_diagnosis.system_file_repair_is_justified"),
    ExtendedOSRepair("reinstall_device_driver",
                     "healing.os_driver_healing.reinstall_device_driver",
                     ("Device",), "target_device",
                     "healing.os_driver_healing.reinstall_is_justified"),
    ExtendedOSRepair("repair_disk_volume",
                     "healing.os_disk_repair_healing.repair_disk_volume",
                     ("Disk volume",), "target_device",
                     "diagnosis.os_volume_diagnosis.volume_repair_is_justified"),
    ExtendedOSRepair("create_restore_point",
                     "healing.os_disk_repair_healing.create_restore_point",
                     ("Restore points",), "none",
                     "diagnosis.os_volume_diagnosis.restore_point_is_justified"),
    ExtendedOSRepair("restore_service_startup_type",
                     "healing.os_service_config_healing.restore_service_startup_type",
                     ("Windows service", "Windows service inventory"), "target_process",
                     "healing.os_service_config_healing.startup_restore_is_justified"),
    ExtendedOSRepair("reset_winsock",
                     "healing.os_network_stack_healing.reset_winsock",
                     ("Network stack",), "none",
                     "diagnosis.os_stack_diagnosis.winsock_reset_is_justified"),
    ExtendedOSRepair("repair_wmi_repository",
                     "healing.os_wmi_healing.repair_wmi_repository",
                     ("WMI",), "none",
                     "diagnosis.os_stack_diagnosis.wmi_repair_is_justified"),
    ExtendedOSRepair("enable_windows_device",
                     "healing.os_driver_healing.enable_windows_device",
                     ("Device",), "target_device",
                     "healing.os_driver_healing.enable_is_justified"),
)

EXTENDED_OS_REPAIRS = MappingProxyType({item.action: item for item in _REPAIRS})
EXTENDED_OS_ACTIONS = frozenset(EXTENDED_OS_REPAIRS)


def ai_target_key(action):
    capability = get_capability(action)
    return AI_TARGET_KEYS.get(capability.target_kind) if capability else None


def target_value(action, target_process=None, target_device=None):
    repair = EXTENDED_OS_REPAIRS.get(action)
    if repair is None or repair.target_source == "none":
        return None
    return target_process if repair.target_source == "target_process" else target_device


def _resolve(dotted):
    module_name, function_name = dotted.rsplit(".", 1)
    return getattr(importlib.import_module(module_name), function_name)


def implemented_extended_actions():
    """Extended actions that are registered (implemented and tested) only."""
    return frozenset(action for action in EXTENDED_OS_ACTIONS if get_capability(action) is not None)


def finding_justifies(action, finding):
    """Run the action's shared eligibility policy on a finding. Fails closed."""
    repair = EXTENDED_OS_REPAIRS.get(action)
    if repair is None or not repair.finding_check or not isinstance(finding, dict):
        return False
    try:
        return _resolve(repair.finding_check)(finding) is True
    except Exception:
        return False


def finding_identity(finding):
    """Exact identity of a finding: device instance ID, drive letter, else its target."""
    finding = finding if isinstance(finding, dict) else {}
    return finding.get("instance_id") or finding.get("drive_letter") or finding.get("target")


def proposal_matches_finding(proposal, finding):
    """True only for an extended proposal built for exactly this finding."""
    if not isinstance(proposal, dict) or not isinstance(finding, dict):
        return False
    action = proposal.get("selected_action")
    repair = EXTENDED_OS_REPAIRS.get(action)
    if (repair is None or proposal.get("finding_category") != finding.get("category")
            or finding.get("category") not in repair.categories
            or proposal.get("finding_target") != finding_identity(finding)):
        return False
    if repair.target_source == "none":
        return True
    return target_value(action, proposal.get("target_process"),
                        proposal.get("target_device")) == finding_identity(finding)


def run_extended_repair(action, *, target_process=None, target_device=None, approval=None):
    """Route one approved extended OS repair to its healer (never builds approval)."""
    repair = EXTENDED_OS_REPAIRS.get(action)
    if repair is None:
        return {"status": "blocked", "action": action,
                "reason": "Not an extended OS repair.", "execution_attempted": False}
    if get_capability(action) is None:
        return {"status": "blocked", "action": action,
                "reason": "This OS repair is not registered yet.", "execution_attempted": False}
    healer = _resolve(repair.healer)
    return healer(target_value(action, target_process, target_device), approval=approval)
