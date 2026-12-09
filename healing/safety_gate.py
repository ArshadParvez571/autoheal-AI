"""Deterministic Python safety gate for AI and rule-based repair decisions (Phase 5).

The gate can only BLOCK. It never approves, never builds an approved request
and never executes anything. A decision that passes the gate still needs the
existing exact-target user approval, and the existing executors keep all of
their own checks (approval_matches, admin, remote session, cooldowns,
protected processes, rollback). This adds one consistent, explainable
pre-flight checklist in front of them.
"""

import config
from healing.repair_registry import (
    TARGET_APP_CACHE, TARGET_BACKGROUND_APP, TARGET_BROWSER, TARGET_DEVICE, TARGET_NONE, TARGET_PROCESS, TARGET_SCHEDULED_TASK,
    TARGET_SERVICE, TARGET_STARTUP_ENTRY, TARGET_VOLUME, TARGET_WIFI_NETWORK,
    get_capability,
)


NO_REPAIR_ACTIONS = frozenset({"manual_review", "no_action"})

# Which capability domains each decision domain may pick from.
DOMAIN_SCOPE = {
    "cpu": {"cpu"},
    "ram": {"ram"},
    "disk": {"disk"},
    "network": {"network"},
    # Not Responding apps: only their own dashboard check may offer these.
    "app": {"app"},
    # Undo and startup/service management: only their own dashboard sections offer these.
    "workload": {"workload"},
    # The console path decides CPU, RAM, disk and network issues together.
    "console": {"cpu", "ram", "disk", "network"},
    # OS findings may lead to OS, disk-cleanup, approved-app or network actions
    # (the same set agent_controller.OS_DECISION_ACTIONS accepts).
    "os": {"os", "disk", "ram", "network"},
}

# Fields an AI reply must never use to claim approval for itself.
_SELF_APPROVAL_FLAGS = ("approved", "user_approved", "auto_approved")
_APPROVAL_OBJECTS = ("approval", "approval_request")


def _self_approval_claims(decision):
    claims = [key for key in _SELF_APPROVAL_FLAGS if decision.get(key) is True]
    claims += [key for key in _APPROVAL_OBJECTS
               if isinstance(decision.get(key), dict) and decision[key].get("approved") is True]
    return claims


def _is_admin():
    try:
        from healing.network_repair import is_admin
        return bool(is_admin())
    except Exception:
        return False                         # fail closed: assume no administrator


def _remote_session():
    try:
        from healing.network_repair import remote_session_detected
        return bool(remote_session_detected())
    except Exception:
        return True                          # fail closed: assume a remote session


def _target_problem(kind, decision):
    pid = decision.get("target_pid")
    process = decision.get("target_process")
    device = decision.get("target_device")
    if kind == TARGET_PROCESS:
        if decision.get("selected_action") == "close_approved_brave":
            return None                      # bound to brave.exe by the approval builder
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
            return "an exact process ID is required"
        if not isinstance(process, str) or not process.strip():
            return "an exact process name is required"
    elif kind == TARGET_SERVICE and not (isinstance(process, str) and process.strip()):
        return "an exact service name is required"
    elif kind in (TARGET_DEVICE, TARGET_WIFI_NETWORK) and not (isinstance(device, str) and device.strip()):
        return "an exact device or network target is required"
    elif kind == TARGET_VOLUME and not (isinstance(device, str) and len(device.strip().rstrip("\\")) == 2
                                        and device.strip()[0].isalpha() and device.strip()[1] == ":"):
        return "an exact drive letter (for example D:) is required"
    elif kind == TARGET_STARTUP_ENTRY and not (
            isinstance(device, str)
            and device.startswith(("HKCU:Run:", "HKLM:Run:", "HKLM:Run32:",
                                   "HKCU:StartupFolder:", "HKLM:StartupFolder:"))
            and device.split(":", 2)[2].strip()):
        return "an exact startup entry is required"
    elif kind == TARGET_BACKGROUND_APP:
        from healing.background_apps import valid_family_name
        if not valid_family_name(device):
            return "an exact Store app package name is required"
    elif kind == TARGET_APP_CACHE:
        from healing.app_cache_cleanup import CACHE_APPS
        if not (isinstance(device, str) and device in CACHE_APPS):
            return "a known app cache is required"
    elif kind == TARGET_BROWSER:
        from healing.browser_memory import BROWSERS
        if not (isinstance(device, str) and device in BROWSERS):
            return "a known browser is required"
    elif kind == TARGET_SCHEDULED_TASK:
        from healing.scheduled_tasks import split_task_id
        if split_task_id(device) == (None, None):
            return "an exact third-party scheduled task is required"
    elif kind not in (TARGET_PROCESS, TARGET_SERVICE, TARGET_DEVICE, TARGET_WIFI_NETWORK,
                      TARGET_VOLUME, TARGET_STARTUP_ENTRY, TARGET_BACKGROUND_APP,
                      TARGET_SCHEDULED_TASK, TARGET_APP_CACHE, TARGET_BROWSER, TARGET_NONE):
        return "unknown target kind"
    return None


def evaluate(decision, *, domain, validated, admin=None, remote_session=None):
    """Return a pre-flight report: ``{"passed", "repair", "checks", "blocked_reasons"}``.

    ``validated`` must be True only when the decision came out of the domain's
    Python validator (None skips that check; used at execution time, after
    the decision-time check already ran). ``admin`` / ``remote_session`` may be supplied by callers
    (and tests); otherwise they are measured with the existing helpers.
    """
    decision = decision if isinstance(decision, dict) else {}
    action = decision.get("selected_action")
    checks = []

    def check(name, passed, detail=""):
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    if action in NO_REPAIR_ACTIONS:
        return {"passed": False, "repair": False, "action": action, "checks": [],
                "blocked_reasons": [f"No repair proposed ({action})."]}

    capability = get_capability(action)
    check("registered_capability", capability is not None,
          "" if capability else f"{action!r} is not an implemented, registered repair.")
    if capability is not None:
        scope = DOMAIN_SCOPE.get(domain, set())
        check("domain_scope", capability.domain in scope,
              f"{capability.domain} repair requested for {domain} decision")
        if validated is not None:           # None: execution-time check, validated earlier
            check("python_validation", validated is True,
                  "" if validated is True else "The decision did not pass the domain validator.")
        switches = [name for name in capability.config_switches
                    if getattr(config, name, False) is not True]
        check("config_switches", not switches,
              "" if not switches else "Disabled in config.py: " + ", ".join(switches))
        problem = _target_problem(capability.target_kind, decision)
        check("exact_target", problem is None, problem or "")
        process = decision.get("target_process")
        protected = isinstance(process, str) and process.lower() in {
            name.lower() for name in getattr(config, "PROTECTED_PROCESSES", ())}
        check("not_protected", not protected,
              f"{process} is a protected process" if protected else "")
        check("no_model_parameters", not decision.get("parameters"),
              "Repairs accept no model-supplied parameters." if decision.get("parameters") else "")
        claimed = _self_approval_claims(decision)
        check("no_self_approval", not claimed,
              "AI output tried to set approval fields: " + ", ".join(claimed) if claimed else "")
        if capability.requires_admin:
            has_admin = _is_admin() if admin is None else bool(admin)
            check("administrator", has_admin,
                  "" if has_admin else "This repair requires running AutoHeal as administrator.")
        if capability.domain == "network" and capability.risk_level != "low":
            remote = _remote_session() if remote_session is None else bool(remote_session)
            check("no_remote_session", not remote,
                  "Blocked during a remote session; it could cut the connection." if remote else "")

    blocked = [item["detail"] or item["name"] for item in checks if not item["passed"]]
    return {"passed": not blocked, "repair": True, "action": action,
            "checks": checks, "blocked_reasons": blocked}


def execution_preflight(action, *, target_pid=None, target_process=None, target_device=None,
                        admin=None, remote_session=None):
    """Gate one approved repair right before its healer runs.

    Returns None for actions that are not registered repairs (the executor
    already refuses those). Enforced inside ``execute_auto_repair``, the single
    path every repair takes, so no caller can skip it.
    """
    capability = get_capability(action)
    if capability is None:
        return None
    decision = {"selected_action": action, "target_pid": target_pid,
                "target_process": target_process, "target_device": target_device}
    return evaluate(decision, domain=capability.domain, validated=None,
                    admin=admin, remote_session=remote_session)


def blocked_result(report, action):
    """Standard result for a repair the gate stopped (nothing was executed)."""
    reasons = "; ".join(report.get("blocked_reasons") or ["safety check failed"])
    return {"status": "blocked", "action": action, "execution_attempted": False,
            "reason": f"Safety gate blocked this repair: {reasons}",
            "safety_gate": report}
