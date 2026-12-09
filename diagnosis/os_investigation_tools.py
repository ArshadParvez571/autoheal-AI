"""Single source of truth: which read-only investigation tools fit each OS finding.

Used by the dashboard (to decide which evidence to collect for a finding) and by
the AI validator (to decide which evidence an AI decision may cite). Keeping one
map means the AI can only cite evidence the dashboard actually collects.

Every tool listed here is an existing read-only investigation. This module adds
no tools and no repair capability; it only maps finding categories to tools.
"""

OS_FINDING_INVESTIGATION_TOOLS = {
    "Windows service": ("investigate_windows_services",),
    # Services found by the all-service inventory (outside the 12 monitored ones).
    "Windows service inventory": ("investigate_service_inventory",),
    "Windows Update": ("investigate_windows_updates",),
    # Integrity suspicions come from Windows Update error codes.
    "System Integrity": ("investigate_system_integrity", "investigate_windows_updates"),
    "Disk volume": ("investigate_disk_restore_health", "investigate_os_event_logs"),
    "Restore points": ("investigate_disk_restore_health",),
    "Network stack": ("analyze_network",),
    "WMI": ("investigate_windows_services",),
    "Disk & Restore Health": ("investigate_disk_restore_health",),
    "Disk cleanup": ("preview_temp_cleanup",),
    "Device": ("investigate_hardware_devices",),
    # Event-log service failures need the current service state as well.
    "Event log": ("investigate_os_event_logs", "investigate_windows_services"),
    "TPM & BitLocker": ("investigate_os_event_logs",),
    "Restart": ("investigate_os_event_logs",),
    "Restart & Crash": ("investigate_os_event_logs",),
    # No read-only investigation tool returns activation data; the finding
    # stays manual-review with its scan evidence only.
    "Windows activation": (),
    "Network": ("analyze_network",),
    "Network Issue": ("analyze_network",),
}

# The Windows Update service also gets bounded update status and history.
_WINDOWS_UPDATE_SERVICE = "wuauserv"


def os_investigation_tools_for(finding):
    """Return the ordered read-only tools permitted for one OS finding.

    Unknown categories get no tools (fail closed).
    """
    finding = finding if isinstance(finding, dict) else {}
    category = str(finding.get("category") or "")
    tools = list(OS_FINDING_INVESTIGATION_TOOLS.get(category, ()))
    if (category == "Windows service"
            and str(finding.get("target") or "").casefold() == _WINDOWS_UPDATE_SERVICE
            and "investigate_windows_updates" not in tools):
        tools.append("investigate_windows_updates")
    return tuple(tools)
