"""Conservative Windows Update evidence grouping and plain-language diagnosis."""

from datetime import datetime, timezone


def diagnose_windows_updates(update_data, *, now=None):
    data = update_data if isinstance(update_data, dict) else {}
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    history = [item for item in (data.get("recent_activity") or []) if isinstance(item, dict)]
    pending = [item for item in (data.get("pending_update_records") or []) if isinstance(item, dict)]
    pending_by_id = {str(item.get("update_id") or item.get("title") or "unknown"): item for item in pending}
    by_id = {}
    for item in history:
        update_id = str(item.get("update_id") or "").strip()
        if not update_id:
            continue
        by_id.setdefault(update_id, []).append(item)
    findings = []
    for update_id, events in by_id.items():
        events.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
        pending_item = pending_by_id.get(update_id)
        failures = [item for item in events if item.get("result_code") in (4, 5)]
        successes = [item for item in events if item.get("result_code") in (2, 3)]
        latest, failure = events[0], (failures[0] if failures else None)
        failure_is_latest = bool(failure and (not successes or
            str(failure.get("timestamp") or "") > str(successes[0].get("timestamp") or "")))
        if pending_item and failure_is_latest:
            classification = "unresolved"
            status = "pending_after_failure"
            explanation = "Windows still lists this update as pending, and its latest recorded attempt failed or was aborted."
        elif pending_item:
            classification, status = "active", "pending"
            explanation = "Windows currently lists this update as pending. No installation attempt is implied by this status."
        elif failure_is_latest and len(failures) >= 2:
            classification = "historical"
            status = "historical_repeated_failure"
            explanation = ("Multiple failed attempts are recorded with no later successful attempt in the available history, "
                           "but Windows does not currently list this update as pending.")
        elif failure_is_latest:
            classification, status = "historical", "failed_attempt"
            explanation = "A failed attempt is recorded, but Windows does not currently list this update as pending."
        else:
            continue
        findings.append({
            "update_id": update_id,
            "title": (pending_item or latest).get("title") or failure.get("title") if failure else (pending_item or latest).get("title"),
            "timestamp": (failure or latest).get("timestamp"),
            "status": status,
            "classification": classification,
            "occurrences": len(failures),
            "error_code": (failure or {}).get("error_code"),
            "kb_ids": (failure or latest).get("kb_ids") or [],
            "explanation": explanation,
            "evidence": events[:5],
            "repairability": "manual_review",
            "recommended_action": "Use Settings > Windows Update to review the update and retry it when appropriate.",
            "stuck": False,
        })
    # Pending updates without history still produce one factual finding each.
    for update_id, item in pending_by_id.items():
        if update_id in by_id:
            continue
        findings.append({
            "update_id": item.get("update_id"), "title": item.get("title"),
            "timestamp": None, "status": "pending", "classification": "active",
            "occurrences": 0, "error_code": None, "kb_ids": [],
            "explanation": "Windows currently lists this update as pending; no recent attempt was returned.",
            "evidence": [item], "repairability": "manual_review",
            "recommended_action": "Review Windows Update and choose an appropriate time to install pending updates.",
            "stuck": False,
        })
    if not pending and isinstance(data.get("pending_updates"), int) and data["pending_updates"] > 0:
        findings.append({
            "update_id": None, "title": "Pending Windows updates",
            "timestamp": None, "status": "pending", "classification": "active",
            "occurrences": 0, "error_code": None, "kb_ids": [],
            "explanation": f"Windows currently reports {data['pending_updates']} pending update(s), but did not return their individual identifiers.",
            "evidence": [], "repairability": "manual_review",
            "recommended_action": "Review Windows Update and choose an appropriate time to install pending updates.",
            "stuck": False,
        })
    # Event records without a stable update identity remain historical evidence;
    # dedupe them by provider event/time and never infer a stuck update.
    event_groups = {}
    seen = set()
    for event in history:
        if event.get("update_id") or event.get("result_code") not in (4, 5):
            continue
        key = (event.get("timestamp"), event.get("event_id"), event.get("error_code"), event.get("message"))
        if key in seen:
            continue
        seen.add(key)
        group_key = (tuple(event.get("kb_ids") or []), event.get("error_code"), event.get("event_id"))
        event_groups.setdefault(group_key, []).append(event)
    for (kb_ids, error_code, event_id), events in event_groups.items():
        events.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
        findings.append({
            "update_id": None, "title": (list(kb_ids) or [None])[0],
            "timestamp": events[0].get("timestamp"), "status": "historical_failure",
            "classification": "historical", "occurrences": len(events),
            "error_code": error_code, "event_id": event_id, "kb_ids": list(kb_ids),
            "explanation": f"Windows recorded {len(events)} matching update failure event(s), but these events alone do not show that the update remains unresolved.",
            "evidence": events[:5], "repairability": "manual_review",
            "recommended_action": "Check Windows Update history and retry only if Windows still reports the update as needed.",
            "stuck": False,
        })
    findings.sort(key=lambda item: (item["classification"] == "historical", str(item.get("timestamp") or "")), reverse=False)
    return {
        "findings": findings,
        "pending_status": data.get("pending_updates_status", "unavailable"),
        "pending_count": data.get("pending_updates"),
        "errors": list(data.get("errors") or []),
        "summary": ("Windows Update status is unavailable." if data.get("pending_updates_status") == "unavailable"
                    else f"{len(findings)} update finding(s) from the available history and pending-state query."),
    }


def diagnose_windows_activation(activation_data):
    data = activation_data if isinstance(activation_data, dict) else {}
    status = data.get("status", "unavailable")
    result = {"status": status, "license_status": data.get("license_status"),
              "error_code": data.get("error_code"), "errors": list(data.get("errors") or [])}
    explanations = {
        "activated": ("Windows reports that it is activated.", "No activation action is needed."),
        "not_activated": ("Windows reports that it is not activated. The licensing status code is evidence; the specific cause may need Microsoft or organization support.",
                          "Open Settings > System > Activation and follow the displayed troubleshooter or your organization's licensing guidance. AutoHeal will not change keys."),
        "permission_denied": ("Windows licensing status could not be read because access was denied.", "Run the read-only status check with appropriate Windows permissions, or review Activation in Settings."),
        "unavailable": ("Windows activation status is unavailable; this does not mean activation succeeded or failed.", "Review Settings > System > Activation when the licensing interface is available."),
    }
    explanation, next_step = explanations.get(status, explanations["unavailable"])
    result.update({"diagnosis": explanation, "next_step": next_step,
                   "confidence": "high" if status in {"activated", "not_activated"} else "low",
                   "repairability": "manual_only"})
    return result
