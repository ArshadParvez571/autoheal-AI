"""Python limits for AI-decided Windows service starts (Phase A: not wired in).

Two pure, read-only checks used later by the scan, the AI validator and the
executor, so all three apply exactly the same rules:

1. ``service_protection(record)`` - the strict protected-service policy. It can
   only BLOCK. Core, security-critical, networking/remote-access, driver and
   "hub" services are never started by AutoHeal, whatever the AI recommends.
2. ``ai_start_floor(record, classification)`` - the eligibility floor. Only a
   service that passes it may even be *considered* by the AI for a start. Every
   failed check is listed; missing evidence always fails (manual review).

Neither function starts anything or decides that a start should happen: the AI
decides, Python validates, the user approves.
"""

from datetime import datetime, timedelta
import re

from diagnosis import service_state_classifier as classifier
from diagnosis.os_service_diagnosis import _event_id, _service_matches


# Built-in protection. config.SERVICE_START_DENYLIST can only ADD names to it.
CORE_PROTECTED_SERVICES = frozenset(name.casefold() for name in (
    # Service control, RPC, COM, sessions, logon, profiles, power, plug and play
    "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "Winlogon", "ProfSvc", "Power",
    "PlugPlay", "BrokerInfrastructure", "SystemEventsBroker", "CoreMessagingRegistrar",
    "StateRepository", "TimeBrokerSvc", "UserManager", "gpsvc", "Schedule", "SENS", "EventLog",
    "EventSystem", "Winmgmt", "AppIDSvc", "AppInfo", "camsvc",
    # Security, identity and encryption
    "WinDefend", "WdNisSvc", "WdBoot", "WdFilter", "Sense", "SecurityHealthService", "wscsvc",
    "MpsSvc", "BFE", "mpssvc", "CryptSvc", "KeyIso", "VaultSvc", "Netlogon", "NgcSvc", "NgcCtnrSvc",
    "EFS", "BDESVC", "SgrmBroker", "wbengine", "seclogon", "TokenBroker", "webthreatdefsvc",
    "webthreatdefusersvc", "mpssvc",
    # Servicing and updates
    "TrustedInstaller", "msiserver", "wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "DoSvc",
    # Licensing and activation
    "sppsvc", "ClipSVC", "LicenseManager", "wlidsvc",
    # Networking and remote access (a wrong start can change connectivity or sessions)
    "Dhcp", "Dnscache", "NlaSvc", "netprofm", "nsi", "Wcmsvc", "WlanSvc", "WwanSvc", "dot3svc",
    "LanmanWorkstation", "LanmanServer", "iphlpsvc", "RasMan", "RasAuto", "SstpSvc", "IKEEXT",
    "PolicyAgent", "TermService", "UmRdpService", "SessionEnv", "WinRM", "RemoteRegistry",
    "RemoteAccess", "SharedAccess", "NetSetupSvc", "Netman", "WinHttpAutoProxySvc",
))
# Core Windows programs: anything hosted by them is protected.
PROTECTED_PROGRAMS = frozenset({
    "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe",
    "system", "ntoskrnl.exe",
})
# Display-name words that mark security, identity, networking or recovery roles.
# Matching only ever blocks, so a false match is safe (it means manual review).
PROTECTED_DISPLAY_WORDS = (
    "defender", "firewall", "security", "antivirus", "antimalware", "malware", "bitlocker",
    "credential", "certificate", "encrypt", "crypt", "authentication", "kerberos", "smart card",
    "logon", "biometric", "vpn", "remote desktop", "remote access", "remote procedure",
    "remote registry", "group policy", "windows update", "update orchestrator", "installer",
    "backup", "recovery", "network", "dhcp", "dns", "wlan", "wi-fi", "wireless", "ethernet",
    "tcp/ip", "ipsec", "proxy", "firmware", "boot", "kernel", "driver", "license", "activation",
    # Third-party security products
    "avast", "avg", "norton", "mcafee", "kaspersky", "bitdefender", "sophos", "malwarebytes",
)
# Per-user service copies are named "<template>_<hex id>" (for example CDPUserSvc_4243d).
_PER_USER_SUFFIX = re.compile(r"^(?P<base>.+)_[0-9a-f]{4,8}$", re.IGNORECASE)
# A service that this many installed services depend on is treated as core.
HUB_DEPENDENT_THRESHOLD = 3
# Startup-type changes this recent may be intentional (Service Control Manager 7040).
RECENT_CHANGE_DAYS = 7
START_CHANGE_EVENT_ID = 7040
AI_CONSIDERABLE_CLASSES = frozenset({classifier.UNEXPECTEDLY_STOPPED, classifier.STOPPED_NO_HISTORY})


def _config_denylist():
    """Extra protected names from config (can only add protection)."""
    try:
        import config
        value = getattr(config, "SERVICE_START_DENYLIST", ())
    except Exception:
        return set()
    if isinstance(value, str):
        value = (value,)
    try:
        return {item.strip().casefold() for item in value if isinstance(item, str) and item.strip()}
    except TypeError:
        return set()


def per_user_template(name):
    """Template name of a per-user service copy, or None for a normal service."""
    match = _PER_USER_SUFFIX.match(str(name or ""))
    return match.group("base") if match else None


def _program_name(binary_path):
    path = classifier._program_path(binary_path)
    if not path:
        return None
    return path.rsplit("\\", 1)[-1]


def service_protection(record, *, inventory_by_name=None, ignore_display_words=False):
    """Return ``{"protected": bool, "reasons": [...]}``. Missing data -> protected.

    ``ignore_display_words=True`` skips only the display-name word check (used for
    services you listed in config.SERVICE_STARTUP_ENABLE_OVERRIDES). The core list,
    your denylist, driver/boot types, core programs and hub services still apply.
    """
    if not isinstance(record, dict) or not isinstance(record.get("name"), str) or not record["name"].strip():
        return {"protected": True, "reasons": ["No usable service record, so it is treated as protected."]}
    name = record["name"].strip()
    template = per_user_template(name)
    reasons = []
    if name.casefold() in CORE_PROTECTED_SERVICES or (template or "").casefold() in CORE_PROTECTED_SERVICES:
        reasons.append("Core, security, servicing or networking service on AutoHeal's protected list.")
    if {name.casefold(), (template or "").casefold()} & _config_denylist():
        reasons.append("Listed in SERVICE_START_DENYLIST in config.py.")
    service_type = str(record.get("service_type") or "").casefold()
    if "driver" in service_type:
        reasons.append(f"Driver-type service ({record.get('service_type')}), not a normal service.")
    if str(record.get("start_type") or "").casefold() in {"boot", "system"}:
        reasons.append(f"Boot or system start type ({record.get('start_type')}).")
    program = _program_name(record.get("binary_path"))
    if program in PROTECTED_PROGRAMS:
        reasons.append(f"Hosted by a core Windows program ({program}).")
    display = str(record.get("display_name") or "").casefold()
    words = [] if ignore_display_words else [
        word for word in PROTECTED_DISPLAY_WORDS if word in display or word in name.casefold()]
    if words:
        reasons.append(f"Its name suggests a security, identity, networking or recovery role ({', '.join(words)}).")
    dependents = record.get("dependents")
    if isinstance(dependents, list) and len(dependents) >= HUB_DEPENDENT_THRESHOLD:
        reasons.append(f"{len(dependents)} other services depend on it, so it is treated as a core hub.")
    return {"protected": bool(reasons), "reasons": reasons}


def _recent_start_type_change(record, events, now):
    cutoff = now - timedelta(days=RECENT_CHANGE_DAYS)
    for event in events or []:
        if not isinstance(event, dict) or _event_id(event) != START_CHANGE_EVENT_ID:
            continue
        if "service control manager" not in str(event.get("source") or "").casefold():
            continue
        if not _service_matches(event, record):
            continue
        moment = classifier._parse_time(event.get("timestamp"))
        if moment is None or moment >= cutoff:   # undated counts: it may be recent
            return True
    return False


def ai_start_floor(record, classification, *, inventory_by_name=None, events=None,
                   recent_failed_starts=None, now=None, system_root=None):
    """May the AI *consider* starting this service? Every failed check is listed.

    ``recent_failed_starts``: names AutoHeal recently failed to start or that
    did not stay running (failure memory; added in a later phase).
    """
    now = now or datetime.now()
    record = record if isinstance(record, dict) else {}
    classification = classification if isinstance(classification, dict) else {}
    name = record.get("name")
    blocked = []
    protection = service_protection(record, inventory_by_name=inventory_by_name)
    if protection["protected"]:
        blocked.append("Protected service: " + " ".join(protection["reasons"]))
    if classification.get("name") != name:
        blocked.append("The classification does not belong to this exact service.")
    if classification.get("classification") not in AI_CONSIDERABLE_CLASSES:
        blocked.append(f"Classification '{classification.get('classification')}' is not a stopped "
                       "automatic service with complete evidence.")
    if record.get("status") != "stopped":
        blocked.append(f"The service is not stopped (status: {record.get('status')}).")
    if str(record.get("start_type") or "").casefold() not in {"automatic", "delayed automatic"}:
        blocked.append(f"Startup type '{record.get('start_type')}' is not automatic.")
    if record.get("trigger_start") is not False:
        blocked.append("Trigger-start setting is on or unknown; Windows starts such services itself.")
    if record.get("access_denied"):
        blocked.append("Access was denied while reading the service.")
    if per_user_template(name):
        blocked.append("Per-user service copy; Windows manages these per signed-in user.")
    if not record.get("binary_path"):
        blocked.append("The service program location is unknown.")
    hosted = classifier.windows_hosted(record.get("binary_path"), system_root)
    if hosted is False:
        blocked.append("Third-party (non-Windows) service: manual review only.")
    elif hosted is None and record.get("binary_path"):
        blocked.append("Could not tell whether the program is part of Windows.")

    dependencies = record.get("dependencies")
    if dependencies is None:
        blocked.append("Dependencies could not be read.")
    else:
        lookup = {str(key).casefold(): value for key, value in (inventory_by_name or {}).items()}
        for dependency in dependencies:
            other = lookup.get(str(dependency).casefold())
            if other is None:
                blocked.append(f"Dependency {dependency} could not be found in the inventory.")
            elif other.get("status") != "running":
                blocked.append(f"Dependency {dependency} is not running ({other.get('status')}).")
    if record.get("dependency_groups"):
        blocked.append("It depends on a service group, which AutoHeal cannot verify.")

    failed = {str(item).casefold() for item in (recent_failed_starts or ())}
    if isinstance(name, str) and name.casefold() in failed:
        blocked.append("AutoHeal recently failed to start it, or it did not stay running.")
    if _recent_start_type_change(record, events, now):
        blocked.append("Its startup type was changed recently, which may have been intentional.")

    eligible = not blocked
    return {
        "name": name,
        "eligible": eligible,
        "blocked_reasons": blocked,
        "protection": protection,
        "allowed_ai_decisions": (("start_windows_service", "leave_alone", "manual_review") if eligible
                                 else ("leave_alone", "manual_review")),
    }
