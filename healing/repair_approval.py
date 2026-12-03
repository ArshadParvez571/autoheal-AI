"""Exact-action approval helpers shared by AutoHeal repair dispatchers."""

import hashlib
import json


ACTION_ISSUES = {
    "reduce_process_priority": "High CPU Usage",
    "close_approved_brave": "High RAM Usage",
    "close_approved_app": "High RAM Usage",
    "restart_approved_app": "High RAM Usage",
    "enable_wifi_radio": "Network Issue",
    "enable_network_adapter": "Network Issue",
    "reconnect_wifi": "Network Issue",
    "flush_dns": "Network Issue",
    "restore_dns_server": "Network Issue",
    "switch_dns_server": "Network Issue",
    "renew_ip": "Network Issue",
    "restart_network_adapter": "Network Issue",
    "temp_cleanup": "Low Disk Space",
    "start_windows_service": "Windows Service Issue",
    "rescan_windows_device": "Windows Device Issue",
}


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
    if action == "start_windows_service":
        # Keep the service identity explicit in user-facing approval payloads.
        identity["service_name"] = target_process
    if action == "rescan_windows_device":
        identity["target_device"] = target_device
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
    keys = ["action", "issue", "target_pid", "target_process"]
    if action == "start_windows_service":
        keys.append("service_name")
    if action == "rescan_windows_device":
        keys.append("target_device")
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
    keys = ["action", "issue", "target_pid", "target_process"]
    if action == "start_windows_service":
        keys.append("service_name")
    if action == "rescan_windows_device":
        keys.append("target_device")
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
        **({"target_device": request.get("target_device")} if request and action == "rescan_windows_device" else {}),
        "approval_result": approval_status(approval, action, target_pid, target_process, target_device),
        "approval_required": True,
        "approval_request": request,
        "reason": "This specific repair action was not explicitly approved; no repair was executed.",
    }
