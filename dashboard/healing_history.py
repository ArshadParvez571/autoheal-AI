"""Beginner-friendly summaries for persisted healing history entries."""


def _first_text(*values):
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _humanize(value):
    return str(value or "").replace("_", " ").strip().capitalize()


def _measurements(value):
    if not isinstance(value, dict):
        return None
    labels = {"cpu": "CPU", "ram": "RAM", "disk": "Disk"}
    parts = []
    for key, item in value.items():
        if isinstance(item, (int, float)) and not isinstance(item, bool):
            label = labels.get(str(key).lower(), str(key).replace("_", " ").capitalize())
            suffix = "%" if str(key).lower() in labels else ""
            parts.append(f"{label}: {item:g}{suffix}")
    return ", ".join(parts) if parts else None


def build_healing_history_explanation(item, record):
    """Turn one stored repair and its optional agent evidence into plain text."""
    item = item if isinstance(item, dict) else {}
    record = record if isinstance(record, dict) else {}
    details = record.get("agent_details") or {}
    details = details if isinstance(details, dict) else {}
    outcome = details.get("repair_result") or {}
    outcome = outcome if isinstance(outcome, dict) else {}
    decision = outcome.get("decision") or details.get("healing_decision") or {}
    decision = decision if isinstance(decision, dict) else {}

    status = _first_text(outcome.get("status"), item.get("status"), "unknown").lower()
    action = _first_text(item.get("action"), outcome.get("action"), decision.get("selected_action"))
    is_service_start = action == "start_windows_service"
    approval_request = decision.get("approval_request") or {}
    approval_request = approval_request if isinstance(approval_request, dict) else {}
    service_name = (_first_text(
        item.get("service_name"), item.get("target_process"),
        outcome.get("service_name"), outcome.get("target_process"),
        decision.get("target_process"), approval_request.get("target_process"),
        approval_request.get("service_name"),
    ) if is_service_start else None)
    service_labels = {
        "bits": "BITS",
        "wuauserv": "Windows Update",
        "audiosrv": "Windows Audio",
        "winmgmt": "Windows Management Instrumentation",
        "w32time": "Windows Time",
    }
    service_label = service_labels.get(service_name.casefold(), service_name) if service_name else None
    title = f"{service_label} Service Recovery" if service_label else _first_text(
        item.get("issue"), decision.get("issue"), "Repair"
    )
    action_label = (
        f"Start {service_label} service" if service_label
        else f"Start Windows service: {service_name}" if is_service_start and service_name
        else _humanize(action) if action else "No action details were saved."
    )
    attempted = outcome.get("execution_attempted")
    if not isinstance(attempted, bool):
        attempted = item.get("execution_attempted")
    if not isinstance(attempted, bool):
        attempted = None

    verify = _first_text(
        outcome.get("verification_outcome"), outcome.get("verification_status"),
        item.get("verification_outcome"), item.get("verification_status"),
    )
    verification = outcome.get("verification") or item.get("verification") or {}
    if not verify and isinstance(verification, dict):
        verify = _first_text(verification.get("status"), verification.get("outcome"))

    if status == "completed":
        if attempted is False:
            final = "The history says completed, but it also records that the action did not run. Success is not confirmed."
        elif verify and verify.lower() in {"verified", "passed", "success", "succeeded"}:
            final = "Completed and verified."
        else:
            final = "Marked completed, but verification evidence is missing. Success is not confirmed."
    elif status in {"failed", "start_failed"}:
        final = "The repair failed."
    elif status == "blocked":
        final = "The repair was blocked; no successful repair is recorded."
    elif status == "partial":
        final = "The repair was only partially successful; full recovery is not confirmed."
    elif status == "verification_failed":
        final = "The action did not pass verification; success is not confirmed."
    elif attempted is False and (status in {"awaiting_approval", "pending"} or
                                 str(outcome.get("approval_result", "")).lower() == "approved"):
        final = "Approved or awaiting approval, but the action has not run."
    else:
        final = f"Recorded outcome: {_humanize(status)}."

    if attempted is True:
        executed = "Yes, the action was attempted."
    elif attempted is False:
        executed = "No, the action did not run."
    else:
        executed = "Not recorded."

    if verify:
        verify_text = _humanize(verify)
        verified_status = _first_text(outcome.get("verified_status"), item.get("verified_status"))
        if verify.lower() in {"verified", "passed", "success", "succeeded"} and verified_status:
            verify_text += f" ({verified_status})."
        else:
            verify_text += "."
    elif attempted is False:
        verify_text = "Not run."
    else:
        verify_text = "No verification result recorded."

    before = _measurements(item.get("before_metrics"))
    after = _measurements(item.get("after_metrics"))
    if isinstance(verification, dict):
        before = before or _measurements(verification.get("before"))
        after = after or _measurements(verification.get("after"))
    measurements = []
    if before:
        measurements.append(f"Before: {before}")
    if after:
        measurements.append(f"After: {after}")

    detected = _first_text(item.get("diagnosis"), decision.get("root_cause"),
                           item.get("issue"), decision.get("issue"))
    if not detected:
        issues = record.get("detected_issues")
        if isinstance(issues, list):
            detected = ", ".join(str(issue) for issue in issues if issue)
    before_state = outcome.get("before_state") or item.get("before_state")
    after_state = outcome.get("after_state") or item.get("after_state")
    if is_service_start:
        evidence = decision.get("evidence") or {}
        evidence = evidence if isinstance(evidence, dict) else {}
        if not isinstance(before_state, dict) and evidence.get("status"):
            before_state = {
                "status": evidence.get("status"),
                "start_type": evidence.get("start_type"),
            }
        verified_status = _first_text(outcome.get("verified_status"), item.get("verified_status"))
        if not isinstance(after_state, dict) and verified_status:
            after_state = {"status": verified_status}
    return {
        "timestamp": _first_text(record.get("timestamp"), item.get("timestamp")) or "Time unavailable",
        "title": title,
        "issue": _first_text(item.get("issue"), decision.get("issue")) or "Issue unavailable",
        "target": service_name,
        "status": status,
        "problem": detected or "No problem details were saved.",
        "action": action_label,
        "execution": executed,
        "verification": verify_text,
        "final_outcome": final,
        "measurements": measurements,
        "approval": _first_text(
            outcome.get("approval_result"), details.get("approval_result"), item.get("approval_result"),
            record.get("approval_result"),
        ) or "Not recorded",
        "before_state": before_state,
        "after_state": after_state,
        "reason": _first_text(item.get("reason"), outcome.get("reason")),
    }
