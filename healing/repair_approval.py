"""Exact-action approval helpers shared by AutoHeal repair dispatchers."""

import hashlib
import json

from healing.repair_registry import (
    TARGET_APP_CACHE, TARGET_BACKGROUND_APP, TARGET_BROWSER, TARGET_DEVICE, TARGET_SCHEDULED_TASK, TARGET_SERVICE, TARGET_STARTUP_ENTRY, TARGET_VOLUME, TARGET_WIFI_NETWORK, get_capability, issue_map,
)


# Only registered repairs can be approved; the registry is the source of truth.
ACTION_ISSUES = issue_map()

# Extra identity field per target kind (registry target_kind -> approval key).
# The value comes from target_process (services) or target_device (others).
_TARGET_FIELDS = {
    TARGET_SERVICE: ("service_name", "target_process"),
    TARGET_DEVICE: ("target_device", "target_device"),
    TARGET_WIFI_NETWORK: ("target_network", "target_device"),
    TARGET_VOLUME: ("target_volume", "target_device"),
    TARGET_STARTUP_ENTRY: ("target_startup_entry", "target_device"),
    TARGET_BACKGROUND_APP: ("target_background_app", "target_device"),
    TARGET_SCHEDULED_TASK: ("target_scheduled_task", "target_device"),
    TARGET_APP_CACHE: ("target_app_cache", "target_device"),
    TARGET_BROWSER: ("target_browser", "target_device"),
}


def _target_field(action):
    capability = get_capability(action)
    return _TARGET_FIELDS.get(capability.target_kind) if capability else None


def _identity_keys(action):
    keys = ["action", "issue", "target_pid", "target_process"]
    field = _target_field(action)
    if field:
        keys.append(field[0])
    return keys


def build_approval_request(action, target_pid=None, target_process=None, target_device=None):
    """Build an approval request bound to one action and optional process target."""
    issue = ACTION_ISSUES.get(action)
    if issue is None:
        return None
    if action == "close_approved_brave" and target_process is None:
        target_process = "brave.exe"
    identity = {
        "action": action,
        "issue": issue,
        "target_pid": target_pid,
        "target_process": target_process,
    }
    # Bind the approval to the exact target for this capability's target kind
    # (service name, device instance ID, Wi-Fi network or volume).
    field = _target_field(action)
    if field:
        identity[field[0]] = {"target_process": target_process,
                              "target_device": target_device}[field[1]]
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    request = dict(identity)
    request.update({
        "approval_id": hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:20],
        "approved": False,
    })
    return request


def approval_matches(approval, action, target_pid=None, target_process=None, target_device=None):
    """Accept only an explicit approval for this exact action and target."""
    if not isinstance(approval, dict) or approval.get("approved") is not True:
        return False
    expected = build_approval_request(action, target_pid, target_process, target_device)
    if expected is None or approval.get("approval_id") != expected["approval_id"]:
        return False
    keys = _identity_keys(action)
    return all(approval.get(key) == expected.get(key) for key in keys)


def approval_status(approval, action, target_pid=None, target_process=None, target_device=None):
    """Report whether this exact request is approved, denied, or unresolved."""
    if approval_matches(approval, action, target_pid, target_process, target_device):
        return "approved"
    if not isinstance(approval, dict) or approval.get("approved") is not False:
        return "awaiting_approval"
    expected = build_approval_request(action, target_pid, target_process, target_device)
    if expected is None or approval.get("approval_id") != expected.get("approval_id"):
        return "awaiting_approval"
    keys = _identity_keys(action)
    return "denied" if all(approval.get(key) == expected.get(key) for key in keys) else "awaiting_approval"


def find_approved_action(approved_actions, action, target_pid=None, target_process=None, target_device=None):
    """Return the matching approved request from a list, if one was supplied."""
    if not isinstance(approved_actions, (list, tuple)):
        return None
    for approval in approved_actions:
        if approval_matches(approval, action, target_pid, target_process, target_device):
            return approval
    return None


def awaiting_approval_result(action, target_pid=None, target_process=None, target_device=None, approval=None):
    request = build_approval_request(action, target_pid, target_process, target_device)
    return {
        "status": "awaiting_approval",
        "action": action,
        "issue": request["issue"] if request else None,
        "target_pid": target_pid,
        "target_process": request["target_process"] if request else target_process,
        **({field[0]: request.get(field[0])} if request and (field := _target_field(action))
           and field[0] != "service_name" else {}),
        "approval_result": approval_status(approval, action, target_pid, target_process, target_device),
        "approval_required": True,
        "approval_request": request,
        "reason": "This specific repair action was not explicitly approved; no repair was executed.",
    }
