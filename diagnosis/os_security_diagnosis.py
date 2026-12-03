"""Evidence-based, read-only diagnosis for TPM, BitLocker, and related events."""

from datetime import datetime, timezone
import re


CORRELATION_WINDOW_SECONDS = 10 * 60


def _event_id(event):
    try:
        return int(event.get("event_id"))
    except (TypeError, ValueError, AttributeError):
        return None


def _time(value):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _is_relevant_event(event, provider):
    source = str(event.get("source") or "").casefold()
    severity = str(event.get("severity") or "").casefold()
    message = str(event.get("message") or "").casefold()
    return provider in source and (
        severity in {"critical", "error", "warning"}
        or any(term in message for term in ("failed", "failure", "error"))
        or _event_id(event) in {17, 18, 19, 20, 21}
    )


def _safe_event(event):
    safe = dict(event)
    message = str(safe.get("message") or "")
    safe["message"] = re.sub(r"\b(?:\d{6}-){7}\d{6}\b", "[redacted key material]", message)
    return safe


def _correlations(records, incidents):
    results = []
    event_times = [_time(item.get("timestamp")) for item in records]
    event_times = [item for item in event_times if item]
    for incident in incidents or []:
        incident_time = _time(incident.get("timestamp"))
        if incident_time is None:
            continue
        deltas = [abs((event_time - incident_time).total_seconds()) for event_time in event_times]
        if deltas and min(deltas) <= CORRELATION_WINDOW_SECONDS:
            results.append({
                "timestamp": incident.get("timestamp"),
                "classification": incident.get("classification"),
                "distance_seconds": int(min(deltas)),
                "causal_link_confirmed": False,
                "note": "This TPM/BitLocker record occurred near a restart incident; timing does not establish that it caused the incident.",
            })
    return results


def diagnose_tpm_bitlocker(security_health, events=None, restart_incidents=None):
    """Return beginner-friendly findings from monitor data, without proposing repairs."""
    health = security_health if isinstance(security_health, dict) else {}
    records = [item for item in (events or []) if isinstance(item, dict)]
    tpm_events = [_safe_event(item) for item in records if _is_relevant_event(item, "tpm")]
    bitlocker_events = [_safe_event(item) for item in records if _is_relevant_event(item, "bitlocker")]
    findings = []
    tpm = health.get("tpm") if isinstance(health.get("tpm"), dict) else None
    tpm_status = (tpm or {}).get("status") or "Unavailable"
    tpm_needs_review = tpm_status != "Ready" or bool(tpm_events)
    if tpm_needs_review:
        if tpm_status == "Not ready":
            diagnosis = "Windows detects a TPM, but reports that it is not ready. The reason is not established by this status alone."
            next_step = "Check Windows Security > Device security and review the TPM event details. Ask the device administrator or manufacturer before changing TPM settings. Do not clear or reset the TPM as a troubleshooting step."
        elif tpm_status == "Disabled or not activated":
            diagnosis = "Windows detects the TPM but reports it is disabled or not activated. This may reflect firmware policy or device configuration."
            next_step = "Check the device manufacturer's guidance and your organization's security policy. Do not clear or reconfigure the TPM without an administrator's plan."
        elif tpm_status == "Not present":
            diagnosis = "Windows did not detect a TPM. Some devices do not have one or may have it disabled in firmware; the available evidence cannot distinguish those cases."
            next_step = "Check the device specifications and manufacturer guidance if TPM support is required."
        elif tpm_status == "Ready" and tpm_events:
            diagnosis = "The TPM currently reports ready, but relevant TPM event records were found. These are event-log evidence and do not by themselves show a current TPM failure."
            next_step = "Review the listed TPM events and check whether they recur or coincide with a current Windows Security warning."
        else:
            diagnosis = "TPM readiness information is unavailable or incomplete. No TPM state can be confirmed from this scan."
            next_step = "Retry the read-only scan with suitable permissions, then check Windows Security and the TPM event log."
        state_evidence = []
        if tpm:
            state_evidence.append({key: tpm.get(key) for key in (
                "present", "ready", "enabled", "activated", "specification_version", "manufacturer", "status"
            ) if tpm.get(key) is not None})
        findings.append({
            "kind": "TPM", "target": "Trusted Platform Module (TPM)",
            "status": tpm_status, "diagnosis": diagnosis,
            "confirmed_evidence": state_evidence + tpm_events,
            "possible_explanations": [],
            "evidence_limitations": list(health.get("tpm_errors") or []) or ["Event records and TPM state do not establish a cause for any nearby restart."],
            "nearby_restart_incidents": _correlations(tpm_events, restart_incidents),
            "repairability": "Manual investigation; no safe automated TPM repair",
            "risk": "High impact security component; changes require an administrator and manufacturer guidance",
            "next_step": next_step,
        })

    volumes = [item for item in (health.get("volumes") or []) if isinstance(item, dict)]
    volume_findings = []
    for volume in volumes:
        status = str(volume.get("status") or "Status unavailable")
        if status == "Protected":
            continue
        mount = str(volume.get("mount_point") or "BitLocker volume")
        if status == "Protection off":
            diagnosis = f"{mount} is encrypted, but BitLocker protection is reported off. The scan cannot determine whether suspension was intentional."
            next_step = "Confirm whether protection was intentionally suspended and review BitLocker status with your administrator before changing it."
        elif status == "Encryption incomplete":
            diagnosis = f"{mount} has not reached a fully encrypted state. The current conversion state is {volume.get('volume_status') or 'unknown'}."
            next_step = "Check BitLocker status and available power/storage conditions, then follow your administrator's recovery guidance. Do not force a conversion change."
        elif status == "Decryption in progress":
            diagnosis = f"{mount} is currently decrypting. The scan cannot tell whether this was expected."
            next_step = "Confirm this change was authorized with the device administrator and review the current volume status."
        elif status == "Not encrypted":
            diagnosis = f"{mount} is reported as fully decrypted. This may be intentional; the device's encryption policy is not available to AutoHeal."
            next_step = "Confirm whether this volume is expected to be encrypted under your device or organization policy."
        else:
            diagnosis = f"BitLocker state for {mount} is incomplete or unavailable, so protection cannot be confirmed."
            next_step = "Retry the read-only scan with appropriate permissions and verify the volume in Windows BitLocker settings."
        volume_findings.append({
            "kind": "BitLocker", "target": mount, "status": status,
            "diagnosis": diagnosis, "confirmed_evidence": [volume] + bitlocker_events,
            "possible_explanations": [],
            "evidence_limitations": ["The scan does not reveal why this state was chosen and does not collect recovery keys or protector details."],
            "nearby_restart_incidents": _correlations(bitlocker_events, restart_incidents),
            "repairability": "Manual recovery; no safe automated BitLocker repair",
            "risk": "High impact disk-security setting; no automatic changes are available",
            "next_step": next_step,
        })
    findings.extend(volume_findings)
    if bitlocker_events and not volume_findings:
        findings.append({
            "kind": "BitLocker", "target": "BitLocker event records",
            "status": "Historical event evidence",
            "diagnosis": "Relevant BitLocker event-log records were found, but the current volume snapshot does not show an affected volume.",
            "confirmed_evidence": bitlocker_events, "possible_explanations": [],
            "evidence_limitations": ["Historical events do not establish a current protection problem or explain a nearby restart."],
            "nearby_restart_incidents": _correlations(bitlocker_events, restart_incidents),
            "repairability": "Manual review; no safe automated repair identified",
            "risk": "Review the records before taking action",
            "next_step": "Review the event details and current BitLocker status in Windows settings.",
        })
    if not health.get("volumes"):
        bitlocker_limits = list(health.get("bitlocker_errors") or []) or ["No volume records were supplied by the monitor."]
        findings.append({
            "kind": "BitLocker", "target": "BitLocker volume status",
            "status": "Unavailable", "diagnosis": "No BitLocker volume data was returned, so encryption and protection cannot be confirmed.",
            "confirmed_evidence": [], "possible_explanations": [],
            "evidence_limitations": bitlocker_limits,
            "nearby_restart_incidents": [],
            "repairability": "Manual investigation; no safe automated repair",
            "risk": "Unknown until volume status is available",
            "next_step": "Retry the read-only scan with suitable permissions and check the BitLocker status in Windows settings.",
        })
    return findings

