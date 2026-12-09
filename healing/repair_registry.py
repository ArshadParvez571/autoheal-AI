"""Repair Capability Registry: the implemented, approval-gated repairs only.

Phase 1 of the AI decision architecture. This module is descriptive data: it
does not import, call or execute any healer, and nothing here can run a
command. Each entry documents an EXISTING repair exactly as the current code
implements it, so a future AI decision engine can choose from real capabilities
and Python can check the choice against one source of truth.

Rules for this registry:
- Only implemented and tested repairs belong here. Ideas for new repairs are
  never added here; they go to a separate, non-executable discovery store.
- No capability accepts model-supplied parameters. The AI may only name an
  action and an exact target; Python validates both.
- Every capability requires explicit user approval for the exact target.
- ``executor`` and ``eligibility`` are dotted names of the existing functions,
  kept as text so this module stays import-free and cannot dispatch anything.
"""

from dataclasses import dataclass
from types import MappingProxyType


# Target kinds: what the approval is bound to (see healing/repair_approval.py).
TARGET_PROCESS = "process"             # target_pid + target_process (exact PID and name)
TARGET_SERVICE = "service_name"        # target_process holds the service name
TARGET_DEVICE = "device_instance_id"   # target_device holds the PnP instance ID
TARGET_WIFI_NETWORK = "wifi_network"   # target_device holds the saved Wi-Fi name
TARGET_VOLUME = "volume"               # target_device holds a drive letter such as "D:"
TARGET_STARTUP_ENTRY = "startup_entry" # target_device holds an entry ID such as "HKCU:Run:OneDrive"
TARGET_BACKGROUND_APP = "background_app"  # target_device holds a Store package family name
TARGET_SCHEDULED_TASK = "scheduled_task"  # target_device holds a task path + name such as "\\Vendor\\Task"
TARGET_APP_CACHE = "app_cache"         # target_device holds a known app key such as "firefox"
TARGET_BROWSER = "browser"             # target_device holds a known browser key such as "edge"
TARGET_NONE = "none"                   # no target; action is bound by name only

DOMAINS = ("cpu", "ram", "network", "os", "disk", "app", "workload")


@dataclass(frozen=True)
class RepairCapability:
    action: str
    domain: str
    issue: str                      # issue label used in the approval identity
    target_kind: str
    executor: str                   # existing function that performs the repair
    eligibility: str                # existing Python check(s) that justify it
    verification: str               # how the real outcome is measured afterwards
    requires_admin: bool
    config_switches: tuple = ()     # config.py flags that must allow the action
    risk_level: str = "medium"      # low | medium | high
    reversible: bool = True
    rollback: str = ""
    side_effects: str = ""
    parameters: tuple = ()          # always empty: no model-supplied parameters
    requires_approval: bool = True  # always True: exact-target user approval


def _cap(**fields):
    return RepairCapability(**fields)


_CAPABILITIES = (
    # ---- CPU ---------------------------------------------------------------
    _cap(action="reduce_process_priority", domain="cpu", issue="High CPU Usage",
         target_kind=TARGET_PROCESS,
         executor="healing.auto_repair.reduce_process_priority",
         eligibility="agent.agent_controller.validate_decision (process evidence, PROTECTED_PROCESSES)",
         verification="Re-reads the process priority class after the change.",
         requires_admin=False, risk_level="low",
         rollback="Priority can be raised again in Task Manager; the process keeps running.",
         side_effects="The process may run slower while other work gets more CPU time."),
    _cap(action="enable_efficiency_mode", domain="cpu", issue="High CPU Usage",
         target_kind=TARGET_PROCESS,
         executor="healing.cpu_workload_healing.enable_efficiency_mode",
         eligibility="agent.agent_controller.validate_decision (process evidence, PROTECTED_PROCESSES); "
                     "the healer re-checks PID, name and protection",
         verification="Reads EcoQoS and priority back, then re-measures process and system CPU.",
         requires_admin=False, risk_level="low",
         rollback="disable_efficiency_mode (dashboard) or Task Manager > Efficiency mode.",
         side_effects="The process keeps running but may run slower while other apps stay responsive."),
    # ---- Workload undo / management (offered from the dashboard, not by the AI) --
    _cap(action="disable_efficiency_mode", domain="workload", issue="High CPU Usage",
         target_kind=TARGET_PROCESS,
         executor="healing.cpu_workload_healing.disable_efficiency_mode",
         eligibility="Exact PID and name re-checked; not protected",
         verification="Reads EcoQoS and priority back after the change.",
         requires_admin=False, risk_level="low",
         rollback="enable_efficiency_mode turns it on again.",
         side_effects="The process may use more CPU again."),
    _cap(action="disable_startup_app", domain="ram", issue="High RAM Usage",
         target_kind=TARGET_STARTUP_ENTRY,
         executor="healing.startup_apps.disable_startup_app",
         eligibility="healing.startup_apps.list_startup_entries: entry exists, not protected "
                     "(Windows folder, STARTUP_PROTECTED_WORDS, unknown location); HKLM needs admin",
         verification="Reads the StartupApproved flag back; whether the app still starts is shown "
                      "after the next sign-in.",
         requires_admin=False, config_switches=("STARTUP_APP_MANAGEMENT_ENABLED",), risk_level="low",
         rollback="enable_startup_app (dashboard) or Task Manager > Startup apps.",
         side_effects="The app no longer starts at sign-in; the running copy is not closed."),
    _cap(action="enable_startup_app", domain="workload", issue="Startup Apps",
         target_kind=TARGET_STARTUP_ENTRY,
         executor="healing.startup_apps.enable_startup_app",
         eligibility="Same entry checks as disable_startup_app",
         verification="Reads the StartupApproved flag back.",
         requires_admin=False, config_switches=("STARTUP_APP_MANAGEMENT_ENABLED",), risk_level="low",
         rollback="disable_startup_app turns it off again.",
         side_effects="The app starts again at the next sign-in."),
    _cap(action="restart_leaking_app", domain="workload", issue="Memory Leak",
         target_kind=TARGET_PROCESS,
         executor="healing.app_recovery.restart_leaking_app",
         eligibility="monitoring.process_sampler.find_memory_leaks for this exact PID + start time "
                     "(re-read before acting); has a window; not protected/Explorer/AutoHeal; "
                     "program outside the Windows folder",
         verification="Confirms the app exited and a new copy started, then measures the memory released.",
         requires_admin=False, config_switches=("APP_RECOVERY_RESTART_ENABLED",),
         risk_level="medium", reversible=False,
         rollback="The app is reopened by the repair itself; reopen it manually if that failed.",
         side_effects="The app closes normally and reopens; it may ask to save. Never force-ended."),
    _cap(action="restart_runaway_app", domain="workload", issue="Persistent CPU Spike",
         target_kind=TARGET_PROCESS,
         executor="healing.app_recovery.restart_runaway_app",
         eligibility="monitoring.process_sampler.find_cpu_spikes for this exact PID + start time and a "
                     "fresh CPU measurement above CPU_SPIKE_MIN_PERCENT; same target checks as "
                     "restart_leaking_app",
         verification="Confirms the app exited and a new copy started, then measures the new copy's CPU.",
         requires_admin=False, config_switches=("APP_RECOVERY_RESTART_ENABLED",),
         risk_level="medium", reversible=False,
         rollback="The app is reopened by the repair itself; reopen it manually if that failed.",
         side_effects="The app closes normally and reopens; it may ask to save. Never force-ended."),
    _cap(action="disable_background_app", domain="ram", issue="High RAM Usage",
         target_kind=TARGET_BACKGROUND_APP,
         executor="healing.background_apps.disable_background_app",
         eligibility="healing.background_apps.list_background_apps: installed Store app, not "
                     "BACKGROUND_APP_PROTECTED_WORDS; current user only",
         verification="Reads the background permission back; the list shows whether its processes stopped.",
         requires_admin=False, config_switches=("BACKGROUND_APP_MANAGEMENT_ENABLED",), risk_level="low",
         rollback="allow_background_app (dashboard) or Settings > Apps > Advanced options.",
         side_effects="The app stops working in the background (for example notifications or sync)."),
    _cap(action="allow_background_app", domain="workload", issue="Background Apps",
         target_kind=TARGET_BACKGROUND_APP,
         executor="healing.background_apps.allow_background_app",
         eligibility="Same checks as disable_background_app",
         verification="Reads the background permission back.",
         requires_admin=False, config_switches=("BACKGROUND_APP_MANAGEMENT_ENABLED",), risk_level="low",
         rollback="disable_background_app turns it off again.",
         side_effects="Windows may run the app in the background again."),
    _cap(action="disable_scheduled_task", domain="workload", issue="Scheduled Tasks",
         target_kind=TARGET_SCHEDULED_TASK,
         executor="healing.scheduled_tasks.disable_scheduled_task",
         eligibility="healing.scheduled_tasks.list_scheduled_tasks: third-party task (never \\Microsoft\\), "
                     "not Microsoft-authored, not a Windows program, not SCHEDULED_TASK_PROTECTED_WORDS",
         verification="Reads the task state back from Task Scheduler (must be Disabled).",
         requires_admin=False, config_switches=("SCHEDULED_TASK_MANAGEMENT_ENABLED",), risk_level="low",
         rollback="enable_scheduled_task (dashboard) or Task Scheduler > Enable.",
         side_effects="The app's scheduled job no longer runs (a running copy is not stopped)."),
    _cap(action="enable_scheduled_task", domain="workload", issue="Scheduled Tasks",
         target_kind=TARGET_SCHEDULED_TASK,
         executor="healing.scheduled_tasks.enable_scheduled_task",
         eligibility="Same checks as disable_scheduled_task",
         verification="Reads the task state back from Task Scheduler (must not be Disabled).",
         requires_admin=False, config_switches=("SCHEDULED_TASK_MANAGEMENT_ENABLED",), risk_level="low",
         rollback="disable_scheduled_task turns it off again.",
         side_effects="The task runs on its schedule again."),
    _cap(action="clean_app_cache", domain="workload", issue="App Cache",
         target_kind=TARGET_APP_CACHE,
         executor="healing.app_cache_cleanup.clean_app_cache",
         eligibility="healing.app_cache_cleanup: known app (CACHE_APPS), app fully closed, only its cache "
                     "folders, regular non-reparse files inside them; APP_CACHE_CLEANUP_ENABLED",
         verification="Re-measures the cache size and the drive's free space after deleting.",
         requires_admin=False, config_switches=("APP_CACHE_CLEANUP_ENABLED",), risk_level="low",
         reversible=False, rollback="None needed; the app rebuilds its cache.",
         side_effects="Frees disk space, not RAM. The app's next start may be a little slower; "
                      "files are deleted, not moved to the Recycle Bin."),
    _cap(action="apply_browser_memory_settings", domain="ram", issue="High RAM Usage",
         target_kind=TARGET_BROWSER,
         executor="healing.browser_memory.apply_browser_memory_settings",
         eligibility="healing.browser_memory.BROWSERS documented policies; only missing per-user values "
                     "are created; existing and machine-wide values are never changed",
         verification="Reads every created policy value back.",
         requires_admin=False, config_switches=("BROWSER_MEMORY_SETTINGS_ENABLED",), risk_level="low",
         rollback="undo_browser_memory_settings removes exactly the values AutoHeal created.",
         side_effects="Applies at the browser's next start; it shows 'Managed by your organization'."),
    _cap(action="undo_browser_memory_settings", domain="workload", issue="Browser Memory",
         target_kind=TARGET_BROWSER,
         executor="healing.browser_memory.undo_browser_memory_settings",
         eligibility="Only values recorded as created by AutoHeal that still hold AutoHeal's value",
         verification="Confirms the removed values are gone.",
         requires_admin=False, config_switches=("BROWSER_MEMORY_SETTINGS_ENABLED",), risk_level="low",
         rollback="apply_browser_memory_settings sets them again.",
         side_effects="The browser's own defaults apply again from its next start."),
    _cap(action="restart_high_cpu_service", domain="workload", issue="High CPU Usage",
         target_kind=TARGET_SERVICE,
         executor="healing.service_cpu_healing.restart_high_cpu_service",
         eligibility="healing.service_cpu_healing.restart_block_reason: running, alone in its process, "
                     "SERVICE_RESTART_ALLOWLIST, not SERVICE_START_DENYLIST, CPU >= "
                     "SERVICE_RESTART_MIN_CPU_PERCENT (re-measured before acting)",
         verification="Waits until the service is RUNNING again, then compares the new process' CPU "
                      "with the old one.",
         requires_admin=True, risk_level="medium", reversible=False,
         rollback="Not needed; the service is started again by the restart itself.",
         side_effects="The service is briefly unavailable (for example search or printing)."),
    # ---- RAM ---------------------------------------------------------------
    _cap(action="close_approved_brave", domain="ram", issue="High RAM Usage",
         target_kind=TARGET_PROCESS,
         executor="healing.auto_repair.close_approved_brave",
         eligibility="validate_decision; RAM above RAM_HEAL_THRESHOLD",
         verification="Confirms the processes exited and re-measures RAM.",
         requires_admin=False, config_switches=("AUTO_HEAL_BRAVE_ENABLED",),
         reversible=False, rollback="Reopen the browser manually.",
         side_effects="Open browser tabs close; unsaved page data may be lost."),
    _cap(action="close_approved_app", domain="ram", issue="High RAM Usage",
         target_kind=TARGET_PROCESS,
         executor="healing.auto_repair.close_approved_app",
         eligibility="validate_decision; APPROVED_CLOSE_APPS; not PROTECTED_PROCESSES; RAM above RAM_HEAL_THRESHOLD",
         verification="Confirms the exact PID exited gracefully and re-measures RAM.",
         requires_admin=False, reversible=False,
         rollback="Reopen the application manually.",
         side_effects="Unsaved work in the application may be lost (graceful close, no force kill)."),
    _cap(action="restart_approved_app", domain="ram", issue="High RAM Usage",
         target_kind=TARGET_PROCESS,
         executor="healing.auto_repair.restart_approved_app",
         eligibility="validate_decision; RESTART_APPS and APPROVED_CLOSE_APPS; RAM above RAM_HEAL_THRESHOLD",
         verification="Confirms the old PID exited and a new process started, then re-measures RAM.",
         requires_admin=False,
         rollback="The application is started again by the repair itself.",
         side_effects="Brief interruption; unsaved work in the application may be lost."),
    # ---- Not Responding apps (offered from the dashboard check, not by the AI) --
    _cap(action="close_not_responding_app", domain="app", issue="App Not Responding",
         target_kind=TARGET_PROCESS,
         executor="healing.not_responding_healing.close_not_responding_app",
         eligibility="monitoring.not_responding: window hung on two checks; re-checked before acting; "
                     "not protected, not Explorer, not AutoHeal",
         verification="Waits for the exact process to exit; a sent close request alone is not success.",
         requires_admin=False, risk_level="low", reversible=False,
         rollback="Reopen the application manually.",
         side_effects="The app may ask to save; unsaved work may be lost if it closes."),
    _cap(action="end_not_responding_app", domain="app", issue="App Not Responding",
         target_kind=TARGET_PROCESS,
         executor="healing.not_responding_healing.end_not_responding_app",
         eligibility="Same as close_not_responding_app, and the app must still be Not Responding",
         verification="Confirms the exact process exited.",
         requires_admin=False, config_switches=("NOT_RESPONDING_ALLOW_FORCE_END",),
         risk_level="medium", reversible=False,
         rollback="Reopen the application manually.",
         side_effects="Ends this one process like Task Manager's End task; unsaved work in it is lost."),
    # ---- Disk --------------------------------------------------------------
    _cap(action="temp_cleanup", domain="disk", issue="Low Disk Space",
         target_kind=TARGET_NONE,
         executor="healing.auto_repair.cleanup_temp_files",
         eligibility="preview_temp_cleanup finds eligible files; per-file path, age and size checks",
         verification="Reports deleted files and freed space from the revalidated preview.",
         requires_admin=False, risk_level="low", reversible=False,
         rollback="None; only old temporary files in the approved temp root are removed.",
         side_effects="Removed temporary files cannot be restored."),
    # ---- Network (most sensitive; see healing/network_repair.py) ------------
    _cap(action="enable_wifi_radio", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_wifi_radio_on",
         eligibility="healing.network_repair.network_action_is_justified",
         verification="check_network() after the action; command success is not recovery.",
         requires_admin=False,
         config_switches=("AUTO_HEAL_NETWORK_ENABLED", "NETWORK_ALLOW_WIFI_RADIO_ON"),
         rollback="Turn the Wi-Fi radio off again in Windows settings.",
         side_effects="Wi-Fi becomes active."),
    _cap(action="enable_network_adapter", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_enable_adapter",
         eligibility="network_action_is_justified (disabled, uniquely identified adapter)",
         verification="check_network() after the action.",
         requires_admin=True,
         config_switches=("AUTO_HEAL_NETWORK_ENABLED", "NETWORK_ENABLE_DISABLED_ADAPTER"),
         rollback="Disable the adapter again in Network Connections.",
         side_effects="The adapter starts carrying traffic."),
    _cap(action="reconnect_wifi", domain="network", issue="Network Issue",
         target_kind=TARGET_WIFI_NETWORK,
         executor="healing.network_repair.step_connect_wifi",
         eligibility="network_action_is_justified; resolve_reconnect_profile (one saved, secured network in range)",
         verification="check_network() after the action.",
         requires_admin=False, config_switches=("AUTO_HEAL_NETWORK_ENABLED",),
         rollback="Disconnect from the network in Windows settings.",
         side_effects="Connects to the approved saved Wi-Fi network."),
    _cap(action="flush_dns", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_flush_dns",
         eligibility="network_action_is_justified (DNS failure evidence)",
         verification="check_network() after the action.",
         requires_admin=True, risk_level="low", config_switches=("AUTO_HEAL_NETWORK_ENABLED",),
         rollback="Not needed; the DNS cache refills automatically.",
         side_effects="The first lookups after the flush are slightly slower."),
    _cap(action="restore_dns_server", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_restore_dns_server",
         eligibility="network_action_is_justified (manual DNS failing, DHCP DNS available)",
         verification="check_network(); previous DNS saved and restored automatically on failure.",
         requires_admin=True,
         config_switches=("AUTO_HEAL_NETWORK_ENABLED", "NETWORK_ALLOW_DNS_RESTORE"),
         rollback="Automatic rollback to the saved DNS configuration, with verification.",
         side_effects="Manually configured DNS servers are replaced by DHCP-provided ones."),
    _cap(action="switch_dns_server", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_switch_dns_server",
         eligibility="network_action_is_justified (DHCP DNS failing; IPv4 only)",
         verification="check_network(); previous DNS saved and restored automatically on failure.",
         requires_admin=True,
         config_switches=("AUTO_HEAL_NETWORK_ENABLED", "NETWORK_ALLOW_DNS_SWITCH"),
         rollback="Automatic rollback to the saved DNS configuration, with verification.",
         side_effects="DNS queries go to NETWORK_FALLBACK_DNS_SERVERS."),
    _cap(action="renew_ip", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_renew_ip",
         eligibility="network_action_is_justified (DHCP on, no usable IPv4 lease, unique adapter)",
         verification="check_network() after the action.",
         requires_admin=True,
         config_switches=("AUTO_HEAL_NETWORK_ENABLED", "NETWORK_ALLOW_RENEW_IP"),
         rollback="Not needed; DHCP assigns a lease.",
         side_effects="A brief connection drop while the lease is renewed."),
    _cap(action="restart_network_adapter", domain="network", issue="Network Issue",
         target_kind=TARGET_NONE,
         executor="healing.network_repair.step_restart_adapter",
         eligibility="network_action_is_justified; last resort; independent_connection_available is True",
         verification="check_network() after the action.",
         requires_admin=True, risk_level="high",
         config_switches=("AUTO_HEAL_NETWORK_ENABLED", "NETWORK_ALLOW_ADAPTER_RESTART"),
         rollback="The adapter is re-enabled by the restart itself.",
         side_effects="The connection drops during the restart; remote sessions are blocked."),
    # ---- Windows OS --------------------------------------------------------
    _cap(action="start_windows_service", domain="os", issue="Windows Service Issue",
         target_kind=TARGET_SERVICE,
         executor="healing.os_service_healing.start_approved_service",
         eligibility=("healing.os_service_healing.service_start_is_justified (built-in list) or "
                      "inventory_service_start_is_justified (config.SERVICE_START_EXTRA_ALLOWLIST, "
                      "denylist always wins); os_recovery_cooldown"),
         verification=("Polls the service until RUNNING (timeout 20 s); extra-list services must "
                       "also still be running after config.SERVICE_START_STABILITY_SECONDS."),
         requires_admin=True,
         rollback="Stop the service again in services.msc if needed.",
         side_effects="The allowlisted service starts; configuration is never changed."),
    _cap(action="rescan_windows_device", domain="os", issue="Windows Device Issue",
         target_kind=TARGET_DEVICE,
         executor="healing.os_device_healing.rescan_approved_device",
         eligibility="healing.os_device_healing.classify_device (codes 10/43, safe classes); os_recovery_cooldown",
         verification="Re-queries the device; it must report OK with error code 0.",
         requires_admin=True, risk_level="low",
         rollback="Not needed; a rescan does not change drivers or device settings.",
         side_effects="Plug-and-Play re-detects the device."),
    _cap(action="reset_windows_update_components", domain="os", issue="Windows Update Issue",
         target_kind=TARGET_NONE,
         executor="healing.os_update_healing.reset_windows_update_components",
         eligibility="healing.os_update_healing.update_reset_is_justified (same update failing repeatedly "
                     "with an error code); live precheck: TrustedInstaller not running, services not disabled",
         verification="BITS running, wuauserv not disabled, backup kept; the user retries the update to confirm.",
         requires_admin=True, config_switches=("OS_ALLOW_UPDATE_RESET",),
         rollback="Automatic on failure: the renamed SoftwareDistribution backup is moved back.",
         side_effects="Update download cache and update history view are reset; Windows rebuilds them."),
    _cap(action="repair_component_store", domain="os", issue="System Integrity Issue",
         target_kind=TARGET_NONE,
         executor="healing.os_integrity_healing.repair_component_store",
         eligibility="diagnosis.os_integrity_diagnosis.component_store_repair_is_justified (documented "
                     "corruption error code); live precheck: DISM /ScanHealth reports 'repairable'",
         verification="DISM /CheckHealth must report no component store corruption.",
         requires_admin=True, config_switches=("OS_ALLOW_DISM_REPAIR",),
         reversible=False,
         rollback="Not applicable: DISM only replaces damaged component files with verified copies.",
         side_effects="Runs 10-60 minutes with high disk/CPU use; may download files from Windows Update; "
                      "may need a restart (never forced)."),
    _cap(action="repair_system_files", domain="os", issue="System Integrity Issue",
         target_kind=TARGET_NONE,
         executor="healing.os_integrity_healing.repair_system_files",
         eligibility="diagnosis.os_integrity_diagnosis.system_file_repair_is_justified; live precheck: "
                     "SFC /verifyonly reports integrity violations and no repair awaits a restart",
         verification="SFC /verifyonly must report no integrity violations.",
         requires_admin=True, config_switches=("OS_ALLOW_SFC_REPAIR",),
         reversible=False,
         rollback="Not applicable: SFC only replaces damaged protected files with verified copies.",
         side_effects="Runs 10-30 minutes with high disk use; may need a restart (never forced)."),
    _cap(action="reinstall_device_driver", domain="os", issue="Windows Device Issue",
         target_kind=TARGET_DEVICE,
         executor="healing.os_driver_healing.reinstall_device_driver",
         eligibility="healing.device_policy.decide (codes 18/28, SAFE_DEVICE_CLASSES, never protected "
                     "classes/names/critical PCI class codes; or, with OS_ALLOW_STORE_DRIVER_RECOVERY, a "
                     "non-critical PCI device with exactly one matching best-ranked Microsoft-signed oemN.inf "
                     "in the driver store, backed up first); live re-read of the exact instance ID",
         verification="Re-queries the device until it reports OK with error code 0.",
         requires_admin=True, config_switches=("OS_ALLOW_DRIVER_REINSTALL",),
         reversible=False,
         rollback="A hardware rescan is run again so Windows re-adds the device; driver packages are never deleted.",
         side_effects="The device briefly disappears; Windows installs a driver only from its driver store or "
                      "Windows Update (per device installation settings). AutoHeal never downloads drivers."),
    _cap(action="enable_windows_device", domain="os", issue="Windows Device Issue",
         target_kind=TARGET_DEVICE,
         executor="healing.os_driver_healing.enable_windows_device",
         eligibility="healing.device_policy.decide (code 22 disabled, SAFE_DEVICE_CLASSES; or, with "
                     "OS_ALLOW_USB_PERIPHERAL_RECOVERY, a verified USB peripheral); live re-read of the exact "
                     "instance ID",
         verification="Re-queries the device until it reports OK with error code 0.",
         requires_admin=True, risk_level="low", config_switches=("OS_ALLOW_DEVICE_ENABLE",),
         rollback="Disable the device again in Device Manager.",
         side_effects="A device that someone may have disabled on purpose becomes active."),
    _cap(action="repair_disk_volume", domain="os", issue="Disk Volume Issue",
         target_kind=TARGET_VOLUME,
         executor="healing.os_disk_repair_healing.repair_disk_volume",
         eligibility="diagnosis.os_volume_diagnosis.volume_repair_is_justified (Ntfs 55/98 on a fixed NTFS "
                     "data volume, no physical-disk warning, never the system volume); live Repair-Volume "
                     "-Scan must report SpotFixNeeded",
         verification="A fresh Repair-Volume -Scan must report NoErrorsFound.",
         requires_admin=True, risk_level="high", config_switches=("OS_ALLOW_DISK_REPAIR",),
         reversible=False,
         rollback="Not possible; spot fix only corrects filesystem metadata. Back up important data first.",
         side_effects="The volume is briefly taken offline; programs with open files on it may lose unsaved "
                      "work. Damaged entries may be moved to a found.000 folder."),
    _cap(action="create_restore_point", domain="os", issue="Restore Point Issue",
         target_kind=TARGET_NONE,
         executor="healing.os_disk_repair_healing.create_restore_point",
         eligibility="diagnosis.os_volume_diagnosis.restore_point_is_justified (protection already on, no "
                     "restore point newer than 7 days); live recheck of protection and newest point",
         verification="A new restore point with AutoHeal's fixed description must exist afterwards.",
         requires_admin=True, risk_level="low", config_switches=("OS_ALLOW_RESTORE_POINT",),
         rollback="Delete the restore point in System Protection settings if unwanted.",
         side_effects="Uses some of the disk space already reserved for System Protection."),
    _cap(action="restore_service_startup_type", domain="os", issue="Windows Service Issue",
         target_kind=TARGET_SERVICE,
         executor="healing.os_service_config_healing.restore_service_startup_type",
         eligibility="healing.os_service_config_healing.startup_restore_is_justified (allowlisted service "
                     "with a documented default, currently Disabled; or any other Disabled service that is "
                     "not protected, set to Manual only after a validated AI recommendation); live re-read "
                     "of the startup type and protection",
         verification="Re-reads the startup type; it must equal the documented default (or Manual).",
         requires_admin=True, config_switches=("OS_ALLOW_SERVICE_STARTUP_RESTORE",),
         rollback="Set the service back to Disabled in services.msc if it was disabled on purpose.",
         side_effects="The service may start when Windows needs it; it is not started now. "
                      "Group Policy may override the change."),
    _cap(action="reset_winsock", domain="os", issue="Network Stack Issue",
         target_kind=TARGET_NONE,
         executor="healing.os_network_stack_healing.reset_winsock",
         eligibility="diagnosis.os_stack_diagnosis.winsock_reset_is_justified (loopback self-test fails "
                     "with Winsock provider error 10104/10105/10106); live self-test repeated",
         verification="Reported as pending restart: Winsock changes apply only after Windows restarts.",
         requires_admin=True, risk_level="high", config_switches=("OS_ALLOW_WINSOCK_RESET",),
         reversible=False,
         rollback="Not possible; reinstall VPN or security software that added Winsock providers.",
         side_effects="Removes third-party Winsock providers; a restart is required (never forced). "
                      "IP and DNS settings are not changed."),
    _cap(action="repair_wmi_repository", domain="os", issue="WMI Issue",
         target_kind=TARGET_NONE,
         executor="healing.os_wmi_healing.repair_wmi_repository",
         eligibility="diagnosis.os_stack_diagnosis.wmi_repair_is_justified (WMI error markers in monitor "
                     "errors); live winmgmt /verifyrepository must report inconsistent",
         verification="winmgmt /verifyrepository must report the repository is consistent.",
         requires_admin=True, config_switches=("OS_ALLOW_WMI_REPAIR",),
         reversible=False,
         rollback="Not applicable; salvage keeps registered data (reset is never used).",
         side_effects="WMI-based tools may pause briefly while the repository is rebuilt."),
)

REPAIR_CAPABILITIES = MappingProxyType({item.action: item for item in _CAPABILITIES})


def get_capability(action):
    """Return the registered capability for ``action``, or None (fail closed)."""
    return REPAIR_CAPABILITIES.get(action) if isinstance(action, str) else None


def is_registered_repair(action):
    return get_capability(action) is not None


def capabilities_for_domain(domain):
    """Return capabilities for one domain, in registry order."""
    return tuple(item for item in _CAPABILITIES if item.domain == domain)


def actions_for_domains(*domains):
    """Frozen set of registered action names for the given domains (all if none)."""
    return frozenset(item.action for item in _CAPABILITIES
                     if not domains or item.domain in domains)


def issue_map(*domains):
    """``{action: issue}`` for the given domains (all if none), in registry order."""
    return {item.action: item.issue for item in _CAPABILITIES
            if not domains or item.domain in domains}


def describe_for_ai(domains=None):
    """Compact, read-only description of capabilities for an AI prompt.

    Contains no executor names, so the model only learns what each repair does,
    what it targets and its risks, not how Python runs it.
    """
    selected = [item for item in _CAPABILITIES if domains is None or item.domain in domains]
    return [{
        "action": item.action, "domain": item.domain, "target_kind": item.target_kind,
        "requires_admin": item.requires_admin, "risk_level": item.risk_level,
        "reversible": item.reversible, "rollback": item.rollback,
        "side_effects": item.side_effects, "verification": item.verification,
    } for item in selected]
