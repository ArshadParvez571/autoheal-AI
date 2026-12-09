"""Registry of read-only investigation tools the AI may request.

Phase 1 of the AI decision architecture. Descriptive data only: it does not run
any tool. ``agent.agent_controller.execute_investigation`` remains the only
dispatcher, and it accepts no arguments for any of these tools.

``live_query`` marks tools that take fresh live measurements (still read-only)
instead of reusing the already-collected health report.
"""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class InvestigationTool:
    name: str
    domains: tuple
    purpose: str
    live_query: bool
    read_only: bool = True
    accepts_arguments: bool = False


_TOOLS = (
    InvestigationTool("analyze_high_cpu", ("cpu",),
                      "Top CPU-consuming processes with protection and priority data.", True),
    InvestigationTool("analyze_high_ram", ("ram",),
                      "Top memory-consuming processes with close/restart eligibility.", True),
    InvestigationTool("analyze_ram_workload", ("ram",),
                      "Startup apps, background Store apps and browsers that could be changed; read-only.", True),
    InvestigationTool("preview_temp_cleanup", ("disk",),
                      "Preview of eligible temporary files; deletes nothing.", True),
    InvestigationTool("analyze_network", ("network",),
                      "Fresh connectivity, DNS, latency, packet-loss and adapter checks.", True),
    InvestigationTool("investigate_windows_services", ("os",),
                      "Monitored service states, startup types, recovery settings, related events.", False),
    InvestigationTool("investigate_service_inventory", ("os",),
                      "Evidence assessment of other installed services that look stopped or unclear.", False),
    InvestigationTool("investigate_windows_updates", ("os",),
                      "Windows Update pending state, history and diagnosis.", False),
    InvestigationTool("investigate_system_integrity", ("os",),
                      "This scan's DISM /CheckHealth result and update corruption codes; runs nothing.", False),
    InvestigationTool("investigate_disk_restore_health", ("os", "disk"),
                      "Disk, volume, shadow-copy and restore-point evidence.", False),
    InvestigationTool("investigate_hardware_devices", ("os",),
                      "Hardware summary and Plug-and-Play device health with classification.", False),
    InvestigationTool("investigate_os_event_logs", ("os",),
                      "Bounded Windows event records and fixed event classifications.", False),
)

INVESTIGATION_TOOLS = MappingProxyType({tool.name: tool for tool in _TOOLS})


def get_investigation_tool(name):
    """Return the registered tool, or None for anything unknown (fail closed)."""
    return INVESTIGATION_TOOLS.get(name) if isinstance(name, str) else None


def tools_for_domain(domain):
    return tuple(tool for tool in _TOOLS if domain in tool.domains)
