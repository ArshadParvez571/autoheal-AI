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
NETWORK_ALLOW_DNS_RESTORE = True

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
