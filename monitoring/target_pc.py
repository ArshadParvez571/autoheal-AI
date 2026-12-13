"""Which PC is AutoHeal running on, and which repairs can work here? (read-only)

Nothing in this module changes the PC. It reads the computer name, Windows
version, administrator state, the Windows drive and (when given) the network
adapter evidence that monitoring already collected, and combines them with the
repair registry. Each install keeps its own data, and `pc_id()` lets history
written on one PC be told apart from history written on another.
"""

import hashlib
import os
import platform
from functools import lru_cache
from pathlib import Path

import config
from healing.os_command import is_administrator
from healing.read_only import read_only_enabled
from healing.repair_registry import REPAIR_CAPABILITIES
from monitoring.system_drive import system_drive_root


# Start script shipped only in the healing package (tools/build_portable.py).
ADMIN_START_SCRIPT = "Start AutoHeal (Administrator).bat"
# Installed healing app (tools/build_installer.py): its main "AutoHeal AI" shortcut asks
# Windows for administrator rights at every start; this second launcher never does.
INSTALLED_NO_ADMIN_LAUNCHER = "AutoHeal (without admin).cmd"
INSTALLED_MAIN_SHORTCUT = "AutoHeal AI"
PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Repairs that only make sense when the PC has a Wi-Fi adapter.
WIFI_ACTIONS = frozenset({"enable_wifi_radio", "reconnect_wifi"})

AVAILABLE = "available"
NEEDS_ADMIN = "needs_administrator"
READ_ONLY_BLOCKED = "blocked_read_only"
DISABLED = "disabled_in_settings"
NOT_APPLICABLE = "not_applicable"

AVAILABILITY_LABELS = {
    AVAILABLE: "Available (after your approval)",
    NEEDS_ADMIN: "Needs administrator rights (manual review)",
    READ_ONLY_BLOCKED: "Blocked: read-only mode",
    DISABLED: "Turned off in settings",
    NOT_APPLICABLE: "Not applicable on this PC",
}


def _machine_guid():
    """Windows MachineGuid (read-only registry value), or None."""
    try:
        import winreg
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, access) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
        return str(value).strip() or None
    except Exception:
        return None


def pc_name():
    return (platform.node() or os.environ.get("COMPUTERNAME") or "").strip() or "Unknown PC"


@lru_cache(maxsize=1)
def pc_id():
    """Short, stable ID for this PC. The raw MachineGuid is hashed, never stored."""
    source = _machine_guid() or f"name:{pc_name().casefold()}"
    return hashlib.sha256(f"autoheal:{source}".encode("utf-8")).hexdigest()[:12]


def app_mode():
    if read_only_enabled():
        return "read-only"
    edition = getattr(config, "APP_EDITION", "development")
    return edition if edition in {"healing", "development"} else "read-only"


def target_pc_identity():
    """Who/what is being monitored and repaired. Every field degrades to a safe value."""
    try:
        admin = bool(is_administrator())
    except Exception:
        admin = False
    return {
        "name": pc_name(),
        "pc_id": pc_id(),
        "windows": f"{platform.system()} {platform.release()} (build {platform.version()})".strip(),
        "is_admin": admin,
        "system_drive": system_drive_root(),
        "edition": getattr(config, "APP_EDITION", "development"),
        "mode": app_mode(),
    }


def network_adapter_summary(adapter_details):
    """Summarise adapter evidence already collected by monitoring (no new commands)."""
    adapters = [item for item in (adapter_details or {}).get("adapters") or [] if isinstance(item, dict)]
    names = [str(item.get("name")) for item in adapters if item.get("name")]
    known = bool(adapters) and not (adapter_details or {}).get("errors")

    def wireless(item):
        text = f"{item.get('name') or ''} {item.get('interface_description') or ''}".casefold()
        return any(word in text for word in ("wi-fi", "wifi", "wireless", "wlan", "802.11"))

    if not known:
        has_wifi = None                          # no evidence: never rule Wi-Fi out
    elif any(wireless(item) for item in adapters):
        has_wifi = True
    elif all(item.get("interface_description") for item in adapters):
        has_wifi = False                         # every adapter described, none wireless
    else:
        has_wifi = None                          # names only: not enough to say "no Wi-Fi"
    return {
        "known": known,
        "physical_adapters": names,
        "count": len(names),
        "auto_detected": names[0] if len(names) == 1 else None,
        "has_wifi": has_wifi,
    }


def _switches_on(capability):
    return all(getattr(config, switch, False) is True for switch in capability.config_switches)


def repair_availability(*, is_admin=None, read_only=None, has_wifi=None):
    """Return {action: availability} for every registered repair.

    This is guidance for the dashboard only. The repair pipeline still runs its
    own validation, safety gate and approval checks before anything executes.
    Unknown hardware evidence (has_wifi None) never marks a repair unavailable.
    """
    is_admin = bool(is_administrator()) if is_admin is None else bool(is_admin)
    read_only = read_only_enabled() if read_only is None else bool(read_only)
    result = {}
    for action, capability in REPAIR_CAPABILITIES.items():
        if read_only:
            result[action] = READ_ONLY_BLOCKED
        elif not _switches_on(capability):
            result[action] = DISABLED
        elif action in WIFI_ACTIONS and has_wifi is False:
            result[action] = NOT_APPLICABLE
        elif capability.requires_admin and not is_admin:
            result[action] = NEEDS_ADMIN
        else:
            result[action] = AVAILABLE
    return result


def admin_start_hint(identity, availability):
    """Text telling the user how to get admin repairs, or None when not relevant."""
    if identity.get("mode") != "healing" or identity.get("is_admin"):
        return None
    if NEEDS_ADMIN not in set(availability.values()):
        return None
    if (PROJECT_ROOT / INSTALLED_NO_ADMIN_LAUNCHER).is_file():
        how = (f"open \"{INSTALLED_MAIN_SHORTCUT}\" again and click Yes when Windows asks "
               "for administrator rights")
    elif (PROJECT_ROOT / ADMIN_START_SCRIPT).is_file():
        how = f"double-click \"{ADMIN_START_SCRIPT}\" in the AutoHeal folder"
    else:
        return None
    return ("Some repairs need administrator rights, so AutoHeal leaves them for manual review. "
            f"To allow them, close this AutoHeal window and {how}. Windows will ask you to confirm; "
            "every repair still needs your approval in AutoHeal.")


def record_belongs_here(record, current_id=None):
    """History records from another PC are excluded; untagged (older) records are kept."""
    tag = (record or {}).get("pc_id") if isinstance(record, dict) else None
    return tag is None or tag == (current_id or pc_id())
