"""Restore a disabled Windows service's startup type (approval-gated, one service).

Two paths share one executor:

* Built-in (rule-based): the services in ``DEFAULT_START_TYPES`` (a subset of
  the existing service allowlist) go back to their documented Windows default.
* Any other disabled service (AI-gated): Python first checks it is not
  protected (``disabled_service_enable_problems``); it can then only be
  offered after the AI recommends enabling it, Python validates that
  recommendation and you approve it. Its startup type becomes Manual
  (demand start), never Automatic, so it runs only when Windows or an app
  needs it.

The change is one ``sc.exe config <name> start= <type>`` with a fixed value;
the service is NOT started (start_windows_service is a separate repair).
"""

import psutil

from healing import os_command
from healing.os_repair_runner import run_approved_os_repair
from healing.os_service_healing import ALLOWED_SERVICE_NAMES


ACTION = "restore_service_startup_type"
INVENTORY_CATEGORY = "Windows service inventory"   # diagnosis.service_state_classifier.INVENTORY_FINDING_CATEGORY
# Windows 10/11 documented defaults: sc.exe value -> psutil start_type.
DEFAULT_START_TYPES = {
    "wuauserv": ("demand", "manual"),
    "BITS": ("demand", "manual"),
    "W32Time": ("demand", "manual"),
    "Audiosrv": ("auto", "automatic"),
    "Winmgmt": ("auto", "automatic"),
}
if not set(DEFAULT_START_TYPES) <= set(ALLOWED_SERVICE_NAMES):
    raise RuntimeError("Startup-type defaults must stay within the existing service allowlist.")
# Any other disabled service is only ever set to Manual (demand start).
ENABLE_START_TYPE = ("demand", "manual")
# Never enabled by AutoHeal even though the generic protection does not catch them.
STARTUP_ENABLE_PROTECTED = {
    "shpamsvc": "Shared PC Account Manager can delete user accounts when enabled.",
}


def _start_type(name):
    return str(psutil.win_service_get(name).as_dict().get("start_type") or "unknown").lower()


def _live_record(name):
    """Read-only: the live service record in the inventory's field names."""
    info = psutil.win_service_get(name).as_dict()
    return {"name": info.get("name") or name, "display_name": info.get("display_name"),
            "start_type": str(info.get("start_type") or "unknown").lower(),
            "binary_path": info.get("binpath")}


def _run(argv, timeout=30):
    return os_command.run_fixed(argv, timeout=timeout)


def _overrides():
    try:
        import config
        value = getattr(config, "SERVICE_STARTUP_ENABLE_OVERRIDES", ())
    except Exception:
        return set()
    if isinstance(value, str):
        value = (value,)
    try:
        return {item.strip().casefold() for item in value if isinstance(item, str) and item.strip()}
    except TypeError:
        return set()


def startup_target(name):
    """(sc.exe value, expected psutil start type) for ``name``."""
    return DEFAULT_START_TYPES.get(name, ENABLE_START_TYPE)


def disabled_service_enable_problems(record):
    """Why a disabled non-built-in service may NOT be offered (empty list = may be offered).

    Uses the existing service protection policy (core list, your denylist,
    driver/boot types, core programs, hub services, display-name words). A
    name in config.SERVICE_STARTUP_ENABLE_OVERRIDES skips only the
    display-name word check. Fails closed.
    """
    from healing import service_start_policy
    if not isinstance(record, dict):
        return ["No usable service record."]
    name = str(record.get("name") or "").strip()
    if not name or not os_command.valid_service_name(name):
        return ["The service name is missing or not a valid Windows service name."]
    problems = []
    if str(record.get("start_type") or "").casefold() != "disabled":
        problems.append("The service is not disabled.")
    if name in DEFAULT_START_TYPES:
        problems.append("This service uses the built-in startup-type restore instead.")
    if name.casefold() in STARTUP_ENABLE_PROTECTED:
        problems.append(STARTUP_ENABLE_PROTECTED[name.casefold()])
    protection = service_start_policy.service_protection(
        record, ignore_display_words=name.casefold() in _overrides())
    problems.extend(protection["reasons"])
    return problems


def startup_restore_is_justified(finding):
    """Built-in: allowlisted service, currently disabled, with a documented default.

    Inventory finding (any other service): the Python-built service record on
    the finding is disabled and not protected. Such a finding still needs a
    validated AI recommendation before it can be approved (see the validator).
    """
    if not isinstance(finding, dict):
        return False
    name = finding.get("target")
    if finding.get("category") == "Windows service":
        return (name in DEFAULT_START_TYPES
                and "disabled" in str(finding.get("start_type") or "").lower())
    if finding.get("category") == INVENTORY_CATEGORY:
        record = finding.get("service_record")
        return (isinstance(record, dict) and record.get("name") == name
                and not disabled_service_enable_problems(record))
    return False


def _validate_service(name):
    if not isinstance(name, str) or not os_command.valid_service_name(name):
        return "A valid Windows service name is required."
    if name in DEFAULT_START_TYPES:
        return None
    problems = [item for item in disabled_service_enable_problems({"name": name, "start_type": "disabled"})]
    if problems:
        return "This service may not have its startup type changed: " + " ".join(problems)
    return None


def restore_service_startup_type(service_name, approval=None, *, is_administrator=None):
    """Set one disabled service back to its default (built-in) or to Manual (AI-gated)."""
    sc_value, expected = startup_target(service_name)
    built_in = service_name in DEFAULT_START_TYPES

    def precheck():
        if built_in:
            current = _start_type(service_name)
        else:
            live = _live_record(service_name)
            current = live["start_type"]
        if current == expected:
            return {"state": "healthy", "start_type": current,
                    "reason": f"The service already uses the {expected} startup type."}
        if current != "disabled":
            return {"state": "blocked", "start_type": current,
                    "reason": "The service is not disabled; its custom startup type is left unchanged."}
        if not built_in:
            problems = disabled_service_enable_problems(live)
            if problems:
                return {"state": "blocked", "start_type": current,
                        "reason": "The live service is protected: " + " ".join(problems)}
        return {"state": "eligible", "start_type": current, "reason": "The service is disabled."}

    def execute():
        result = _run(["sc.exe", "config", service_name, "start=", sc_value])
        if result["returncode"] != 0:
            return {"ok": False, "reason": "sc.exe config failed: " + os_command.output_text(result)[:200]}
        return {"ok": True, "reason": f"Startup type set to {expected}."}

    def verify(_check):
        current = _start_type(service_name)
        if current == expected:
            what = "its default startup type" if built_in else "the Manual startup type"
            return {"outcome": "verified", "start_type": current,
                    "reason": f"{service_name} now uses {what} ({expected}). "
                              "It was not started; Group Policy may still override this setting."}
        return {"outcome": "failed", "start_type": current,
                "reason": f"{service_name} still reports startup type {current} (it may be policy-managed)."}

    return run_approved_os_repair(
        action=ACTION, approval=approval, target=service_name,
        target_kwargs={"target_process": service_name}, validate_target=_validate_service,
        precheck=precheck, execute=execute, verify=verify, is_administrator=is_administrator)
