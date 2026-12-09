"""RAM workload evidence for the AI, and Python validation of its proposals.

The AI may PROPOSE three low-risk, reversible RAM repairs for "High RAM Usage":

- ``disable_startup_app``            (healing/startup_apps.py)
- ``disable_background_app``         (healing/background_apps.py)
- ``apply_browser_memory_settings``  (healing/browser_memory.py)

It can only pick a target that this read-only investigation listed as a
candidate. ``validate_ram_workload_decision`` checks every proposal against
that evidence in Python; anything else becomes ``manual_review``. The user
still approves the exact target, and each healer re-checks everything again
right before acting. The undo actions are never offered to the AI.
"""

import config


TOOL_NAME = "analyze_ram_workload"
AI_ACTIONS = frozenset({"disable_startup_app", "disable_background_app", "apply_browser_memory_settings"})
ISSUE = "High RAM Usage"
MAX_CANDIDATES = 5


def _min_ram_mb():
    value = getattr(config, "AI_WORKLOAD_MIN_RAM_MB", 50)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else 50


def _ram(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def analyze_ram_workload():
    """Read-only: startup apps, background Store apps and browsers worth changing."""
    minimum = _min_ram_mb()
    result = {"min_ram_mb": minimum, "startup_apps": [], "background_apps": [], "browsers": [], "errors": []}
    try:
        from healing.startup_apps import list_startup_entries
        listing = list_startup_entries()
        entries = [entry for entry in listing.get("entries", [])
                   if entry.get("enabled") and not entry.get("protected") and _ram(entry.get("ram_mb")) >= minimum]
        entries.sort(key=lambda entry: _ram(entry.get("ram_mb")), reverse=True)
        result["startup_apps"] = [{"entry_id": entry["entry_id"], "name": entry["name"],
                                   "running_now": bool(entry.get("running_pids")), "ram_mb": entry["ram_mb"],
                                   "requires_admin": entry.get("requires_admin", False)}
                                  for entry in entries[:MAX_CANDIDATES]]
        result["errors"] += [f"startup: {error}" for error in listing.get("errors", [])]
    except Exception as error:
        result["errors"].append(f"startup apps could not be read ({type(error).__name__})")
    try:
        from healing.background_apps import list_background_apps
        listing = list_background_apps()
        apps = [app for app in listing.get("apps", [])
                if app.get("background_allowed") and not app.get("protected") and app.get("running_pids")
                and not app.get("has_window") and _ram(app.get("ram_mb")) >= minimum]
        result["background_apps"] = [{"family": app["family"], "name": app["name"], "ram_mb": app["ram_mb"],
                                      "processes": app.get("processes", [])}
                                     for app in apps[:MAX_CANDIDATES]]
        if listing.get("status") != "completed":
            result["errors"].append(listing.get("reason") or "background apps could not be read")
    except Exception as error:
        result["errors"].append(f"background apps could not be read ({type(error).__name__})")
    try:
        from healing.browser_memory import list_browser_memory
        for row in list_browser_memory().get("browsers", []):
            if not row.get("settings_supported") or row.get("settings_applied") or not row.get("running"):
                continue
            missing = sorted(name for name, item in (row.get("settings") or {}).items()
                             if item.get("current") is None and item.get("machine") is None)
            if missing and _ram(row.get("ram_mb")) >= minimum:
                result["browsers"].append({"key": row["key"], "label": row["label"], "ram_mb": row["ram_mb"],
                                           "background_only": row.get("background_only", False),
                                           "missing_settings": missing})
    except Exception as error:
        result["errors"].append(f"browsers could not be read ({type(error).__name__})")
    result["note"] = ("Changes apply at the next sign-in (startup), when Windows next suspends the app "
                      "(background) or at the browser's next start. None closes a running app now.")
    return result


def _evidence(investigations):
    """The completed analyze_ram_workload result, or None."""
    for investigation in investigations or []:
        if not isinstance(investigation, dict) or investigation.get("tool") != TOOL_NAME:
            continue
        result = investigation.get("result") or {}
        if result.get("status") == "completed" and isinstance(result.get("result"), dict):
            return result["result"]
    return None


def _refuse(reason):
    return {"issue": ISSUE, "root_cause": "The proposed RAM workload change could not be verified.",
            "selected_action": "manual_review", "target_pid": None, "target_process": None,
            "target_device": None, "reason": f"Automatic repair blocked: {reason}",
            "risk_level": "low", "requires_approval": True}


def validate_ram_workload_decision(decision, system_data, investigations):
    """Python check of one AI proposal against the analyze_ram_workload evidence."""
    action = decision.get("selected_action")
    target = decision.get("target_device")
    ram = (system_data or {}).get("ram", (system_data or {}).get("ram_usage"))
    threshold = getattr(config, "RAM_THRESHOLD", 70)
    if not isinstance(ram, (int, float)) or ram <= threshold:
        return _refuse(f"RAM usage is not above the {threshold}% threshold.")
    evidence = _evidence(investigations)
    if evidence is None:
        return _refuse("the read-only analyze_ram_workload investigation was not run or did not complete.")
    if not isinstance(target, str) or not target:
        return _refuse("an exact target from the investigation is required.")
    lists = {"disable_startup_app": ("startup_apps", "entry_id"),
             "disable_background_app": ("background_apps", "family"),
             "apply_browser_memory_settings": ("browsers", "key")}
    list_name, field = lists[action]
    candidate = next((item for item in evidence.get(list_name) or []
                      if isinstance(item, dict) and item.get(field) == target), None)
    if candidate is None:
        return _refuse(f"{target!r} is not one of the candidates the investigation found.")
    validated = {key: value for key, value in decision.items()
                 if key in {"issue", "root_cause", "selected_action", "reason", "confidence"}}
    validated.update({"issue": ISSUE, "target_pid": None, "target_process": None, "target_device": target,
                      "requires_approval": True, "risk_level": "low",
                      "evidence": {key: candidate.get(key) for key in candidate}})
    return validated

