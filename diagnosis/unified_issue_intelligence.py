"""Normalize AutoHeal evidence into a deduplicated, auditable issue register."""

import hashlib
import re


def _text(value, fallback="Unavailable"):
    return value.strip() if isinstance(value, str) and value.strip() else fallback


def _identity(item):
    target = item.get("target") or item.get("component") or item.get("issue") or "system"
    events = ",".join(map(str, sorted(item.get("event_ids") or [])))
    material = "|".join((str(item.get("category") or "system").casefold(),
                          str(target).casefold(), events,
                          str(item.get("update_id") or ""),
                          str(item.get("instance_id") or ""),
                          re.sub(r"\s+", " ", str(item.get("issue") or "").casefold())[:200]))
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]


def _is_targeted_proposal(proposal):
    """Extended OS proposals name the exact finding (category + identity) they were built for."""
    return isinstance(proposal, dict) and bool(proposal.get("finding_category"))


def _proposal_for(finding, proposals):
    from healing.os_extended_repairs import proposal_matches_finding
    for proposal in proposals:
        if not isinstance(proposal, dict):
            continue
        if _is_targeted_proposal(proposal):
            # Exact match only: these repairs often have no process or device
            # target, so the generic target rules below cannot match them.
            if proposal_matches_finding(proposal, finding):
                return proposal
            continue
        if finding.get("instance_id") and proposal.get("target_device") == finding.get("instance_id"):
            return proposal
        if finding.get("target") and proposal.get("target_process") == finding.get("target"):
            return proposal
        group = proposal.get("event_log_group") or {}
        if finding.get("group_id") and finding.get("group_id") == group.get("group_id"):
            return proposal
        if finding.get("update_id") and finding.get("update_id") == proposal.get("update_id"):
            return proposal
        if (finding.get("category") == "Disk cleanup" and
                proposal.get("selected_action") == "temp_cleanup"):
            return proposal
    return None


def _historical(finding):
    category = str(finding.get("category") or "").casefold()
    status = str(finding.get("status") or "").casefold()
    if finding.get("classification") in {"historical", "unresolved", "active"}:
        return finding["classification"]
    if "event log" in category or "restart & crash" in category:
        return "historical"
    if ("historical" in status or "event history" in status
            or "planned restart" in status or "unexpected shutdown" in status):
        return "historical"
    if finding.get("current") is False:
        return "historical"
    if str(finding.get("status") or "").casefold() in {"", "unknown", "unavailable", "permission_denied"}:
        return "unknown"
    return "active"


def _finding_bucket(finding, classification, proposal):
    """Classify one normalized record for concise dashboard totals."""
    category = str(finding.get("category") or "").casefold()
    severity = str(finding.get("severity") or "").casefold()
    if "monitoring limitation" in category or classification == "unknown":
        return "monitoring_limitation"
    if _is_targeted_proposal(proposal):
        # Its eligibility policy accepted this exact finding as repairable now,
        # even when the finding is labelled informational or historical.
        return "repairable_active"
    if "event log" in category and severity == "information":
        return "informational"
    if "tpm & bitlocker" in category:
        raw_status = finding.get("status")
        if raw_status is None and isinstance(finding.get("security_diagnosis"), dict):
            raw_status = finding["security_diagnosis"].get("status")
        status = raw_status.strip().casefold() if isinstance(raw_status, str) else ""
        if not status or status in {"unknown", "unavailable", "permission_denied"}:
            return "monitoring_limitation"
        if status in {"ready", "protected"}:
            return "informational"
    if classification == "historical":
        return "historical"
    if severity == "information":
        return "informational"
    if classification not in {"active", "unresolved"}:
        return "monitoring_limitation"
    if proposal:
        return "repairable_active"
    if finding.get("manual_reason") or finding.get("repairability") or finding.get("next_step"):
        return "manual_recovery"
    return "active"


def summarize_unified_issues(issues):
    """Return disjoint finding buckets and active/repairable dashboard totals."""
    buckets = {
        "repairable_active": 0, "manual_recovery": 0, "active": 0,
        "historical": 0, "informational": 0, "monitoring_limitation": 0,
    }
    for issue in issues or []:
        bucket = issue.get("finding_bucket")
        if bucket in buckets:
            buckets[bucket] += 1
    buckets["active_issues"] = (buckets["repairable_active"] + buckets["manual_recovery"] + buckets["active"])
    buckets["total"] = sum(buckets[key] for key in (
        "repairable_active", "manual_recovery", "active", "historical",
        "informational", "monitoring_limitation"))
    return buckets


def build_unified_issues(report, *, scan_findings=None, proposals=None, history=None):
    """Create consistent issue records from existing report and OS scan evidence.

    The function is pure: it does not query Windows, call an LLM, or execute a
    repair. Repair proposals are only linked if a deterministic existing scan
    supplied the exact target/action approval request.
    """
    report = report if isinstance(report, dict) else {}
    proposals = [item for item in (proposals or []) if isinstance(item, dict)]
    history = history if isinstance(history, list) else []
    source_findings = [item for item in (scan_findings or []) if isinstance(item, dict)]
    normalized = []

    # Existing system-health findings cover CPU/RAM/disk/network/update/activation.
    for item in report.get("issues") or []:
        if not isinstance(item, dict):
            continue
        source = item.get("source") or "system"
        if source in {"windows_update", "activation"}:
            continue
        if scan_findings and source not in {"resources", "network"}:
            continue
        source_category = {
            "resources": "System resources", "network": "Network & Wi-Fi",
            "windows_update": "Windows Update", "activation": "Windows activation",
            "disk_health": "Disk & Restore Health", "services": "Windows services",
            "device_health": "Device drivers", "restart": "Restart & Crash",
            "security_health": "TPM & BitLocker", "event_logs": "Windows events",
        }.get(source, str(source).replace("_", " ").title())
        source_findings.append({"category": source_category, "target": source_category,
                                "issue": item.get("message"), "severity": item.get("severity"),
                                "status": "Detected", "source": source,
                                "rule_based_explanation": item.get("message")})

    # Add structured update diagnoses, including historical records not present
    # in the active health summary.
    try:
        from diagnosis.os_update_diagnosis import diagnose_windows_updates
        for update in diagnose_windows_updates(report.get("windows_update") or {}).get("findings") or []:
            source_findings.append({"category": "Windows Update", "target": update.get("title") or update.get("update_id") or "Windows Update",
                                    "issue": update.get("explanation"), "status": update.get("status"),
                                    "classification": update.get("classification"), "update_id": update.get("update_id"),
                                    "timestamp": update.get("timestamp"), "error_code": update.get("error_code"),
                                    "event_ids": [event.get("event_id") for event in update.get("evidence", []) if event.get("event_id") is not None],
                                    "severity": "Warning" if update.get("classification") == "unresolved" else "Information",
                                    "rule_based_explanation": update.get("explanation"), "next_step": update.get("recommended_action"),
                                    "repairability": update.get("repairability"), "update_evidence": update.get("evidence")} )
    except Exception:
        pass

    activation = report.get("activation") or {}
    if activation.get("status") != "activated":
        try:
            from diagnosis.os_update_diagnosis import diagnose_windows_activation
            diagnosed = diagnose_windows_activation(activation)
            source_findings.append({
                "category": "Windows activation", "target": "Windows licensing",
                "issue": diagnosed["diagnosis"], "status": diagnosed["status"],
                "classification": "active" if diagnosed["status"] == "not_activated" else "unknown",
                "severity": "Warning" if diagnosed["status"] == "not_activated" else "Unknown",
                "error_code": diagnosed.get("error_code"),
                "rule_based_explanation": diagnosed["diagnosis"],
                "manual_reason": "Windows activation changes are outside AutoHeal's safe repair scope.",
                "next_step": diagnosed["next_step"], "repairability": "manual_recovery",
            })
        except Exception:
            pass

    # An absent or failed monitor is explicitly unknown, never healthy.
    errors = [str(item) for item in (report.get("errors") or [])]
    monitored_sections = (
        "resources", "network", "os", "services", "device_health", "event_logs",
        "restart", "windows_update", "activation", "disk_health", "restore_health",
        "security_health",
    )
    for section in monitored_sections:
        data = report.get(section)
        section_errors = [message for message in errors if message.casefold().startswith(section + ":")]
        embedded_errors = data.get("errors") if isinstance(data, dict) else None
        if section == "windows_update" and isinstance(data, dict):
            if data.get("pending_updates_status") == "unavailable":
                section_errors = list(dict.fromkeys(section_errors + [
                    str(message) for message in (embedded_errors or [])
                ]))
                if not section_errors:
                    section_errors = ["Windows Update pending status is unavailable."]
            elif embedded_errors:
                section_errors = list(dict.fromkeys(section_errors + [
                    str(message) for message in (embedded_errors or [])
                ]))
        if (not data and section_errors) or section_errors:
            if section == "activation" and any(
                item.get("category") == "Windows activation" for item in source_findings
            ):
                continue
            source_findings.append({"category": "Monitoring limitation", "target": section.replace("_", " ").title(),
                                    "issue": "; ".join(section_errors), "status": "Unavailable",
                                    "classification": "unknown", "severity": "Unknown",
                                    "rule_based_explanation": "The monitor did not return usable evidence; no healthy state is assumed.",
                                    "next_step": "Retry the read-only scan or check the reported permission/provider limitation."})

    seen, unique = set(), []
    for finding in source_findings:
        category = str(finding.get("category") or "System")
        target = str(finding.get("target") or finding.get("component") or "System")
        classification = _historical(finding)
        finding_bucket = _finding_bucket(finding, classification, None)
        key = (category.casefold(), target.casefold(),
               str(finding.get("update_id") or ""),
               tuple(sorted(map(str, finding.get("event_ids") or []))),
               str(finding.get("issue") or "").casefold())
        if key in seen:
            continue
        seen.add(key)
        proposal = _proposal_for(finding, proposals)
        finding_bucket = _finding_bucket(finding, classification, proposal)
        evidence = {
            key: finding.get(key) for key in (
                "status", "timestamp", "event_ids", "error_code", "update_id",
                "instance_id", "device_class", "severity", "group_id",
            ) if finding.get(key) is not None
        }
        for details_key in ("records", "update_evidence", "restart_incident", "device_diagnosis",
                            "security_diagnosis", "service_intelligence", "disk_restore_finding"):
            if finding.get(details_key) is not None:
                evidence[details_key] = finding[details_key]
        action_labels = {
            "start_windows_service": f"Start {finding.get('target_process') or target} service",
            "rescan_windows_device": "Rescan the device",
            "flush_dns": "Flush the DNS cache",
            "temp_cleanup": "Clean eligible temporary files",
            "restart_network_adapter": "Restart the network adapter",
            "renew_ip": "Renew the network address",
            "reconnect_wifi": "Reconnect Wi-Fi",
            "enable_network_adapter": "Enable the network adapter",
            "enable_wifi_radio": "Turn on the Wi-Fi radio",
        }
        proposed_action = (proposal or {}).get("selected_action")
        issue = {
            "issue_id": _identity(finding),
            "category": category,
            "affected_component": target,
            "current_status": _text(finding.get("status"), "Unknown"),
            "severity": _text(finding.get("severity"), "Unknown"),
            "supporting_evidence": evidence,
            "diagnosis": _text(finding.get("rule_based_explanation") or finding.get("issue")),
            "confidence": "low" if classification == "unknown" else "high" if evidence else "low",
            "classification": classification,
            "finding_bucket": finding_bucket,
            "repairability": ("repairable" if proposal else
                              "unknown" if classification == "unknown" else
                              "manual_recovery" if finding.get("manual_reason") or
                              finding.get("repairability") or finding.get("next_step") else
                              "not_assessed"),
            "repairability_reason": (
                "An existing deterministic proposal matches this exact target and requires approval."
                if proposal else _text(finding.get("manual_reason"),
                    "No validated automatic proposal is available from this scan.")
            ),
            "recommended_action": _text(
                action_labels.get(proposed_action) or finding.get("next_step") or finding.get("manual_reason"),
                "Review the evidence; no action is recorded.",
            ),
            "approval_requirements": {
                "required": bool(proposal),
                "status": "pending" if proposal else "not_applicable",
                "exact_action": (proposal or {}).get("selected_action"),
                "approval_id": ((proposal or {}).get("approval_request") or {}).get("approval_id"),
            },
            "execution_status": "not_attempted",
            "execution": {"action_proposed": bool(proposal), "approval_received": False,
                          "action_attempted": False, "command_succeeded": None,
                          "problem_resolved": None},
            "verification_result": "not_run",
            "final_outcome": "No repair attempt is recorded.",
        }
        if classification == "historical":
            issue["repairability"] = "historical_review"
            issue["final_outcome"] = "Historical evidence; current status is not established by this record."
        elif finding_bucket == "informational":
            issue["repairability"] = "not_applicable"
            issue["final_outcome"] = "Informational evidence; this record does not identify an active fault."
        elif finding_bucket == "monitoring_limitation":
            issue["repairability"] = "unknown"
            issue["final_outcome"] = "Monitoring did not return enough evidence to determine current health."
        if proposal:
            issue["final_outcome"] = "An exact repair is proposed and awaits explicit approval."
        if _is_targeted_proposal(proposal):
            issue["repairability"] = "repairable"
        unique.append(issue)

    # Link saved outcomes by exact proposal id first, then strict action + issue
    # identity for older history formats. Do not infer verification from success labels.
    repairs = []
    for record in history:
        if not isinstance(record, dict): continue
        repairs.extend((record, item) for item in (record.get("repair_results") or []) if isinstance(item, dict))
    for issue in unique:
        req = issue["approval_requirements"]
        def matches(record, repair):
            if req.get("approval_id") and repair.get("proposal_id") == req["approval_id"]:
                return True
            if repair.get("action") != req.get("exact_action"):
                return False
            details = record.get("agent_details") or {}
            outcome = details.get("repair_result") or {}
            decision = (outcome.get("decision") or details.get("healing_decision") or {})
            target = decision.get("target_process") or decision.get("target_device")
            if target and str(target).casefold() == issue["affected_component"].casefold():
                return True
            return (not target and str(repair.get("issue") or "").casefold()
                    == issue["affected_component"].casefold())
        match = next(((record, repair) for record, repair in reversed(repairs)
                      if matches(record, repair)), None)
        if not match: continue
        record, repair = match
        status = str(repair.get("status") or "unknown")
        issue["execution_status"] = status
        issue["approval_requirements"]["status"] = repair.get("approval_result") or "recorded"
        details = record.get("agent_details") or {}
        outcome = details.get("repair_result") or {}
        step = outcome.get("step") or {}
        attempted = repair.get("execution_attempted", outcome.get("execution_attempted", outcome.get("attempted")))
        if not isinstance(attempted, bool):
            attempted = bool(outcome.get("attempted") is True
                             or outcome.get("execution_attempted") is True
                             or step.get("status") in {"done", "failed"})
        command_succeeded = repair.get("command_succeeded")
        if not isinstance(command_succeeded, bool):
            command_succeeded = outcome.get("action_succeeded")
        if not isinstance(command_succeeded, bool) and step:
            command_succeeded = step.get("status") == "done"
        problem_resolved = repair.get("problem_resolved")
        if not isinstance(problem_resolved, bool):
            problem_resolved = outcome.get("network_recovered")
        issue["execution"].update({
            "action_proposed": True,
            "approval_received": repair.get("approval_result", outcome.get("approval_result")) == "approved",
            "action_attempted": attempted,
            "command_succeeded": command_succeeded,
        })
        verified = outcome.get("final_network_healthy")
        verification = outcome.get("verification") or {}
        verification_status = (repair.get("verification_outcome") or outcome.get("verification_outcome")
                               or outcome.get("verification_status")
                               or (verification.get("status") if isinstance(verification, dict) else None))
        if verified is True or str(verification_status or "").casefold() in {"verified", "passed", "success", "succeeded"}:
            issue["verification_result"] = "verified"
        elif verified is False or outcome.get("verification_performed") or verification_status:
            issue["verification_result"] = "failed" if verified is False or str(verification_status or "").casefold() in {"failed", "verification_failed", "not_verified"} else "unavailable"
        issue["execution"]["problem_resolved"] = (
            True if verified is True else False if verified is False else problem_resolved
        )
        issue["final_outcome"] = str(repair.get("reason") or outcome.get("reason") or status.replace("_", " ").capitalize())
        issue["supporting_evidence"].update({
            key: repair.get(key) for key in ("before_metrics", "after_metrics", "before_state", "after_state")
            if repair.get(key) is not None
        })
    unique.sort(key=lambda item: ({"critical": 0, "error": 0, "warning": 1, "unknown": 2, "information": 3}.get(item["severity"].casefold(), 2),
                                  item["classification"] == "historical", item["affected_component"].casefold()))
    return unique
