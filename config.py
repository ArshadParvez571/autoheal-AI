TEST_MODE = False
AUTO_HEAL_BRAVE_ENABLED = True

# ---- Detection thresholds (used by detection/issue_detector.py) ----
CPU_THRESHOLD = 15
RAM_THRESHOLD = 70
DISK_THRESHOLD = 90

# ---- Healing thresholds (used by agent_controller.py and auto_repair.py) ----
CPU_HEAL_THRESHOLD = 15
RAM_HEAL_THRESHOLD = 70

# ---- Apps the AI may close AUTOMATICALLY when RAM is high ----
# Closed gracefully (window close request), never force-killed.
# An app NOT in this list is only recommended, never closed.
# Use lowercase process names, e.g. "chrome.exe", "msedge.exe".
APPROVED_CLOSE_APPS = {
    "brave.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "telegram.exe",
    "claude.exe",
    "discord.exe",
    "slack.exe",
    "whatsapp.exe",
    "spotify.exe"
}

# ---- Apps the AI may RESTART (close, then open again) ----
# Every app here must ALSO be in APPROVED_CLOSE_APPS (restart includes closing).
# "launch": full path to the .exe, or None = detect it from the running app.
#           (Microsoft Store apps cannot be detected: set the path yourself.)
# "force":  False = restart only if the app exits after a normal close request.
#           True  = if it keeps running (e.g. minimized to the tray), end it
#                   forcibly, then relaunch. Leave False for apps where an
#                   abrupt exit could lose data.
RESTART_APPS = {
    "brave.exe":    {"launch": None, "force": False},
    "chrome.exe":   {"launch": None, "force": False},
    "msedge.exe":   {"launch": None, "force": False},
    "firefox.exe":  {"launch": None, "force": False},
    "telegram.exe": {"launch": None, "force": False},
    "claude.exe":   {"launch": None, "force": False},
    "discord.exe":  {"launch": None, "force": False},
    "slack.exe":    {"launch": None, "force": False},
    "whatsapp.exe": {"launch": None, "force": False},
    "spotify.exe":  {"launch": None, "force": False}
}

# Seconds to wait for an app to exit after the close request
RESTART_EXIT_WAIT_SECONDS = 10

# Seconds to let a relaunched app settle before RAM is measured again
RESTART_SETTLE_SECONDS = 8

# Maximum number of different apps closed in one cycle
MAX_CLOSE_TARGETS = 3

# ---- Processes AutoHeal must never modify (single shared list) ----
PROTECTED_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "wmiprvse.exe",
    "dwm.exe",
    "explorer.exe",
    "avgsrv.exe",
    "avgsvc.exe",
    "memcompression",
    "ccleaner_service.exe"
}

# ================= NETWORK =================

# ---- Detection ----
# Short TCP connections to these (host, port) pairs test internet access.
NETWORK_TEST_TARGETS = [
    ("1.1.1.1", 443),
    ("8.8.8.8", 443),
    ("9.9.9.9", 443)
]
NETWORK_PROBES_PER_TARGET = 3
NETWORK_PROBE_TIMEOUT = 2.0

# Host names used to test DNS (one working name is enough)
NETWORK_DNS_TEST_HOSTS = ["www.microsoft.com", "www.google.com"]
NETWORK_DNS_TIMEOUT = 4.0

# A problem is reported above these values
NETWORK_LATENCY_THRESHOLD_MS = 300
NETWORK_PACKET_LOSS_THRESHOLD = 20

# ---- Healing ----
# Master switch for all network repairs
AUTO_HEAL_NETWORK_ENABLED = True

# Name of YOUR network adapter, exactly as Windows shows it
# (Settings > Network > Advanced network settings), for example "Wi-Fi".
NETWORK_ADAPTER_NAME = "Wi-Fi"

# Switch the adapter back on if it was turned off (needs administrator rights).
# It only ever touches the adapter named above.
NETWORK_ENABLE_DISABLED_ADAPTER = True

# Switch the Wi-Fi radio back on if it was turned off (Wi-Fi toggle or
# airplane mode). Windows may refuse; the report then says why.
NETWORK_ALLOW_WIFI_RADIO_ON = True

# Restore a diagnosed broken IPv4 DNS configuration to automatic/router DNS.
# This changes the configured adapter and therefore requires administrator rights.
NETWORK_ALLOW_DNS_RESTORE = True  # TEMPORARY for switch_dns_server live test; set back to True afterwards

# Allow the AI-selected DNS alternative action to set Cloudflare IPv4 DNS.
# This does not change IPv6 settings and requires administrator rights.
NETWORK_ALLOW_DNS_SWITCH = True
NETWORK_FALLBACK_DNS_SERVERS = ("1.1.1.1", "1.0.0.1")



# Name of a SAVED Wi-Fi network to reconnect to when the adapter is on but
# not connected, for example "Home WiFi". None = rely on Windows to
# reconnect by itself. (Settings > Network > Wi-Fi > Manage known networks)
NETWORK_WIFI_PROFILE = None

# Renew the IP address (needs administrator rights)
NETWORK_ALLOW_RENEW_IP = True

# Restart the adapter (needs administrator rights). Only used when the
# internet is down or packet loss is at least the percentage below.
NETWORK_ALLOW_ADAPTER_RESTART = True
NETWORK_ADAPTER_RESTART_LOSS_PCT = 50

# Seconds to wait for the network to recover after a repair step
NETWORK_QUICK_WAIT_SECONDS = 4
NETWORK_RECOVERY_WAIT_SECONDS = 25

# ---- Extended Windows OS healing (each still needs exact approval, the
# safety gate, administrator rights and a fresh live pre-check) ----
OS_ALLOW_UPDATE_RESET = True          # reset_windows_update_components (renames SoftwareDistribution)
OS_ALLOW_DISM_REPAIR = True           # repair_component_store (DISM /RestoreHealth)
OS_ALLOW_SFC_REPAIR = True            # repair_system_files (sfc /scannow)
OS_ALLOW_DRIVER_REINSTALL = True      # reinstall_device_driver (driver store / Windows Update only)
OS_ALLOW_DISK_REPAIR = True           # repair_disk_volume (online SpotFix, data volumes only)
OS_ALLOW_RESTORE_POINT = True         # create_restore_point (never enables System Protection)
OS_ALLOW_SERVICE_STARTUP_RESTORE = True  # restore_service_startup_type (disabled -> Windows default)
OS_ALLOW_WINSOCK_RESET = True         # reset_winsock (takes effect after a restart; never restarts)
OS_ALLOW_WMI_REPAIR = True            # repair_wmi_repository (salvage only, never reset)
OS_ALLOW_DEVICE_ENABLE = True         # enable_windows_device (disabled safe-class devices)
# Stage 2: also allow enable (code 22) and rescan (codes 10/43) for verified USB
# peripheral devices (USB\VID_ IDs only). USB hubs, root hubs, host controllers
# and storage stay blocked. Off by default: set True only after review.
OS_ALLOW_USB_PERIPHERAL_RECOVERY = True
# Stage 3: also allow driver recovery (codes 18/28) for a non-critical PCI device
# when Windows' driver store already holds exactly one matching, best-ranked,
# Microsoft-signed oemN.inf package. The package is exported to a backup folder
# first; AutoHeal never downloads or deletes drivers. Off by default.
OS_ALLOW_STORE_DRIVER_RECOVERY = True   # enabled for the Realtek RTS522A (code 18, verified oem5.inf)

# ---- Driver Health Intelligence (read-only monitoring of every connected device) ----
# Devices in these classes are counted as "excluded" (virtual or bookkeeping
# devices). A device with a real problem code is never excluded.
DRIVER_HEALTH_EXCLUDED_CLASSES = ("VolumeSnapshot", "SoftwareDevice", "PrintQueue")
DRIVER_HEALTH_EXCLUDED_INSTANCE_PREFIXES = ("HTREE\\ROOT\\",)   # the device-tree root itself
# Most faulty/suspicious devices sent to the AI in one request (one request per batch).
DRIVER_HEALTH_AI_MAX_BATCH = 10

# ---- Windows-wide service starts (start_windows_service beyond the built-in list) ----
# Extra services AutoHeal may offer to START, with your approval, when the
# all-service inventory finds them unexpectedly stopped. Empty by default:
# only you add names here (exact service names, e.g. "Themes"), after review.
# The built-in list in healing/os_service_healing.py is never changed by this.
SERVICE_START_EXTRA_ALLOWLIST = ()
# Services AutoHeal must never start, even if listed above (core and security
# services). This list always wins.
SERVICE_START_DENYLIST = (
    "RpcSs", "RpcEptMapper", "DcomLaunch", "EventLog", "LSM", "SamSs", "BFE", "MpsSvc",
    "WinDefend", "WdNisSvc", "Sense", "SecurityHealthService", "wscsvc", "mpssvc",
    "CryptSvc", "KeyIso", "VaultSvc", "Netlogon", "gpsvc", "TrustedInstaller",
    "Power", "PlugPlay", "ProfSvc", "Schedule", "SENS", "TermService", "WinRM",
    "Dhcp", "Dnscache", "NlaSvc", "nsi", "Wcmsvc", "WlanSvc", "BrokerInfrastructure",
    "SystemEventsBroker", "CoreMessagingRegistrar", "StateRepository", "AppIDSvc",
)
# ---- Disabled services (restore_service_startup_type, AI-gated) ----
# Any disabled, non-protected service can be offered "Enable Service" (startup
# type Disabled -> Manual) only after the AI recommends it, Python validates it
# and you approve it. Services listed here skip ONLY the display-name word
# protection (for example "Authentication" in "OpenSSH Authentication Agent").
# The core protected list and SERVICE_START_DENYLIST still always win.
SERVICE_STARTUP_ENABLE_OVERRIDES = ("ssh-agent",)
# After a newly covered service reaches RUNNING, AutoHeal checks again after
# this many seconds; a service that stopped again is reported as not recovered.
SERVICE_START_STABILITY_SECONDS = 30
# A service AutoHeal failed to start (or that did not stay running) is not
# offered for an AI-evaluated start again for this many hours (manual review).
SERVICE_START_FAILURE_MEMORY_HOURS = 24
# ---- History context for AI repair decisions (agent/history_context.py) ----
# Python summarizes logs/system_history.json for the AI: this PC's usual level,
# whether an issue is new or ongoing, and how often each repair worked before.
HISTORY_CONTEXT_WINDOW_DAYS = 30
# A CPU/RAM/disk/network repair that ran at least this many times for the same
# issue in the window, and worked in fewer than this share of those runs, is
# turned into manual_review instead of being offered again. Only ever blocks.
INEFFECTIVE_REPAIR_MIN_RUNS = 4
INEFFECTIVE_REPAIR_MAX_SUCCESS_RATE = 0.25
# ---- History size (logs/system_logs.py) ----
# logs/system_history.json is rewritten on every save and read by the dashboard,
# so it is kept small: records older than HISTORY_RETENTION_DAYS, or beyond
# HISTORY_MAX_RECORDS, are MOVED (not deleted) to logs/system_history_archive.jsonl.
# Records inside HISTORY_CONTEXT_WINDOW_DAYS are never moved, so the history
# safety rule above always sees its full window.
HISTORY_RETENTION_DAYS = 90
HISTORY_MAX_RECORDS = 1000

# Dashboard: "Propose repair" reuses the AI decision from "Analyze" for the same
# subsystem if it is at most this many seconds old, instead of asking the AI again.
# Approval still re-measures and re-validates in Python before anything runs.
ANALYSIS_REUSE_SECONDS = 120

# Read-only mode: monitor, diagnose and suggest, but never change the PC (no
# repairs, setting changes, cleanups or undos). Also switched on by the
# AUTOHEAL_READ_ONLY=1 environment variable or a READ_ONLY file in the project
# folder (added by the portable package). See healing/read_only.py.
READ_ONLY_MODE = False

# Which build this is: "development" (this project folder), or "read-only" /
# "healing" in a package made by tools/build_portable.py. Only used for labels;
# read-only blocking and all safety checks do not depend on it.
APP_EDITION = "development"
# ---- Not Responding apps (monitoring/not_responding.py) ----
# Seconds to wait for a Not Responding app to close after the normal close request.
NOT_RESPONDING_CLOSE_WAIT_SECONDS = 10
# Allow the separate "End Not Responding app" repair (like Task Manager's End task).
# It is offered only if the app is still not responding after the close request,
# always needs its own exact approval, and loses unsaved work in that app.
NOT_RESPONDING_ALLOW_FORCE_END = True
# ---- Startup apps (healing/startup_apps.py) ----
# Allow AutoHeal to turn startup apps off/on (the same switch Task Manager's
# Startup apps page uses). Nothing is deleted; every change can be undone.
STARTUP_APP_MANAGEMENT_ENABLED = True
# Startup entries whose name or command contains one of these words are never
# offered (security, input and audio/graphics helpers). Entries that run from
# the Windows folder are always protected as well.
STARTUP_PROTECTED_WORDS = ("SecurityHealth", "Defender", "Antivirus", "ctfmon",
                           "Realtek", "Synaptics", "IntelGraphics", "igfx", "NVIDIA", "AMD")
# ---- High-CPU service restart (healing/service_cpu_healing.py) ----
# Only these Windows services may be restarted when they are measured using
# high CPU. SERVICE_START_DENYLIST and the protected service lists always win.
SERVICE_RESTART_ALLOWLIST = ("WSearch", "SysMain", "Spooler")
# A service's process must use at least this much CPU (% of one core, averaged
# over the measurement) before a restart is offered.
SERVICE_RESTART_MIN_CPU_PERCENT = 25
# ---- Process sampler: memory leaks and persistent CPU spikes (monitoring/process_sampler.py) ----
# The dashboard's "Record samples" button takes this many samples this many seconds apart.
PROCESS_SAMPLE_COUNT = 12
PROCESS_SAMPLE_INTERVAL_SECONDS = 5
# Stored samples older than this are ignored.
PROCESS_SAMPLE_RETENTION_HOURS = 24
# Evidence must be recent: the process must have been seen within this many minutes.
PROCESS_EVIDENCE_MAX_AGE_MINUTES = 15
# Memory leak: the same process instance, seen at least LEAK_MIN_SAMPLES times over at
# least LEAK_MIN_SPAN_MINUTES, grew its private memory by LEAK_MIN_GROWTH_MB and by
# LEAK_MIN_GROWTH_PERCENT, and did not fall in at least LEAK_MIN_RISE_SHARE of the steps.
LEAK_MIN_SAMPLES = 6
LEAK_MIN_SPAN_MINUTES = 10
LEAK_MIN_GROWTH_MB = 200
LEAK_MIN_GROWTH_PERCENT = 30
LEAK_MIN_RISE_SHARE = 0.7
# Persistent CPU spike: above CPU_SPIKE_MIN_PERCENT (of one core) in at least
# CPU_SPIKE_MIN_SHARE of the samples for at least CPU_SPIKE_MIN_SECONDS, looking at
# the last CPU_SPIKE_WINDOW_MINUTES.
CPU_SPIKE_MIN_PERCENT = 50
CPU_SPIKE_MIN_SECONDS = 60
CPU_SPIKE_MIN_SHARE = 0.8
CPU_SPIKE_WINDOW_MINUTES = 10
# Graceful app restart for a leaking / runaway app: allowed at all, and how long to
# wait for the app to close after the normal close request. Nothing is force-ended.
APP_RECOVERY_RESTART_ENABLED = True
APP_RECOVERY_CLOSE_WAIT_SECONDS = 15
# ---- Background apps (healing/background_apps.py) ----
# Allow AutoHeal to set a Store app's "Background app permission" to Never (and back).
BACKGROUND_APP_MANAGEMENT_ENABLED = True
# Store packages whose name contains one of these words are never offered
# (Windows components, security, the Store itself and shared frameworks).
BACKGROUND_APP_PROTECTED_WORDS = (
    "Microsoft.Windows.", "MicrosoftWindows.", "windows.", "SecHealthUI", "DesktopAppInstaller",
    "WindowsStore", "StorePurchaseApp", "AAD.BrokerPlugin", "AccountsControl", "LockApp",
    "Win32WebViewHost", "VCLibs", "UI.Xaml", ".NET.", "Framework", "Runtime", "Ink.Handwriting",
    "WebExperience", "WindowsAppRuntime", "Defender", "Antivirus",
)
# ---- Scheduled tasks (healing/scheduled_tasks.py) ----
# Allow AutoHeal to turn third-party scheduled tasks off (and on again).
# Tasks under \Microsoft\ are never listed.
SCHEDULED_TASK_MANAGEMENT_ENABLED = True
# Tasks whose path, name or program contains one of these words are never offered.
SCHEDULED_TASK_PROTECTED_WORDS = (
    "Update", "Upgrade", "Defender", "Antivirus", "Security", "Backup", "Driver", "Firmware",
    "NVIDIA", "Intel", "AMD", "Realtek", "Lenovo", "BitLocker",
)
# ---- App cache cleanup (healing/app_cache_cleanup.py) ----
# Allow AutoHeal to empty the cache folders of known, fully closed apps
# (browsers, VS Code, Discord, Slack, Spotify). Frees disk space, not RAM.
APP_CACHE_CLEANUP_ENABLED = True
# ---- Browser memory settings (healing/browser_memory.py) ----
# Allow AutoHeal to add documented per-user browser policies that reduce memory
# (no background running after close; Edge: no startup boost, sleeping tabs).
BROWSER_MEMORY_SETTINGS_ENABLED = True
# ---- AI-proposed RAM workload changes (agent/ram_workload.py) ----
# The AI may propose turning off a startup app or a Store app's background activity,
# or adding browser memory settings, only for candidates using at least this much RAM
# (MB) in the read-only analyze_ram_workload investigation. Python validates; you approve.
AI_WORKLOAD_MIN_RAM_MB = 50
