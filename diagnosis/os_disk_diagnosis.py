"""Beginner-friendly disk and restore-health findings from read-only evidence."""


_VSS_EVENT_IDS = {33, 36}
_DISK_PROVIDERS = ("disk", "ntfs", "storahci", "stornvme", "storport", "iastor")


def _event_id(event):
    try:
        return int(event.get("event_id"))
    except (TypeError, ValueError, AttributeError):
        return None


def _deduplicate(events):
    records, seen = [], set()
    for event in events or []:
        if not isinstance(event, dict):
            continue
        key = (event.get("timestamp"), event.get("source"), _event_id(event),
               event.get("log_name"), event.get("message"))
        if key not in seen:
            seen.add(key)
            records.append(event)
    return records


def _relevant_vss(event):
    source = str(event.get("source") or "").casefold()
    severity = str(event.get("severity") or "").casefold()
    provider = any(term in source for term in ("volsnap", "vss", "volumesnapshot", "volumeshadow"))
    return provider and (
        _event_id(event) in _VSS_EVENT_IDS or severity in {"critical", "error", "warning"}
    )


def diagnose_disk_restore(disk_health, restore_health, events=None):
    disk = disk_health if isinstance(disk_health, dict) else {}
    restore = restore_health if isinstance(restore_health, dict) else {}
    records = _deduplicate(events)
    findings = []

    for volume in disk.get("volumes") or []:
        if not isinstance(volume, dict):
            continue
        free = volume.get("free_percent")
        critical = volume.get("critical_low_space") is True
        status = str(volume.get("status") or "").casefold()
        unhealthy = status not in {"", "ok", "healthy", "unknown"}
        if not critical and not unhealthy and not (isinstance(free, (int, float)) and free < 15):
            continue
        name = volume.get("drive_letter") or "Volume"
        if critical:
            classification = "Critical low space"
            diagnosis = f"{name} has {free}% free space, below the configured critical-space threshold. This can prevent applications and Windows from writing data."
        elif isinstance(free, (int, float)) and free < 15:
            classification = "Low space"
            diagnosis = f"{name} has {free}% free space. Capacity is low, although the critical threshold has not been crossed."
        else:
            classification = "Disk status requires review"
            diagnosis = f"Windows reports {name} volume status as {volume.get('status')}. This does not identify the underlying cause."
        findings.append({
            "kind": "disk_volume", "target": name, "status": classification,
            "diagnosis": diagnosis, "evidence": volume,
            "repairability": "Safe temporary-file cleanup may be available after preview and explicit approval; other storage changes require manual review.",
            "next_step": "Review large personal files and installed applications manually. AutoHeal only offers age- and size-limited temporary-file cleanup after a separate preview and approval.",
        })

    abnormal_disks = []
    for physical in disk.get("physical_disks") or []:
        if not isinstance(physical, dict):
            continue
        health = str(physical.get("health_status") or "").casefold()
        operational = str(physical.get("operational_status") or "").casefold()
        if health and health not in {"healthy", "ok", "unknown", "unavailable"}:
            abnormal_disks.append(physical)
        elif operational and any(term in operational for term in ("error", "failed", "degraded", "lost communication")):
            abnormal_disks.append(physical)
    for physical in abnormal_disks:
        name = physical.get("name") or "Physical disk"
        findings.append({
            "kind": "physical_disk", "target": name, "status": "Physical disk health warning",
            "diagnosis": f"A physical disk reports health {physical.get('health_status') or 'unknown'} and operational state {physical.get('operational_status') or 'unknown'}. This differs from logical free-space measurements and needs investigation.",
            "evidence": physical,
            "repairability": "Manual investigation; no safe automated physical-disk repair",
            "next_step": "Back up important files if possible, then review the manufacturer's disk diagnostics or ask a technician. Do not run destructive disk commands.",
        })

    disk_events = [event for event in records if any(
        provider in str(event.get("source") or "").casefold() for provider in _DISK_PROVIDERS
    ) and str(event.get("severity") or "").casefold() in {"critical", "error", "warning"}]
    if disk_events:
        findings.append({
            "kind": "disk_events", "target": "Disk and filesystem event history",
            "status": f"{len(disk_events)} historical event(s)",
            "diagnosis": "Windows recorded disk or filesystem warnings/errors. Event records are historical evidence and do not by themselves prove the disk is currently failing.",
            "evidence": disk_events,
            "repairability": "Manual investigation; no automated disk operation is available",
            "next_step": "Review the event messages and run the disk manufacturer's non-destructive health diagnostics. Back up important files if errors recur.",
        })

    vss_events = [event for event in records if _relevant_vss(event)]
    storage = [item for item in (restore.get("shadow_storage") or []) if isinstance(item, dict)]
    near_limit = [item for item in storage if item.get("near_limit") is True]
    if near_limit or vss_events or restore.get("errors") or not storage:
        if near_limit:
            diagnosis = "Shadow-copy storage is at least 90% of its configured limit. If it fills, Windows may be unable to keep new shadow copies or restore points; this scan does not show that data has already been lost."
            if vss_events:
                diagnosis += " VSS/Volsnap records were also found, but their timing does not prove that quota pressure caused those events."
            status = "Shadow storage near limit"
        elif vss_events:
            diagnosis = "Volume Shadow Copy or Volsnap event records were found. Their messages describe the recorded condition; timing alone does not prove that shadow-storage capacity caused it."
            status = "VSS event history requires review"
        elif not storage:
            diagnosis = "No shadow-storage allocation data was returned, so VSS capacity cannot be confirmed."
            status = "VSS status unavailable"
        else:
            diagnosis = "VSS or System Restore monitoring returned incomplete information."
            status = "Restore health unavailable"
        findings.append({
            "kind": "restore_health", "target": "Volume Shadow Copy & System Restore",
            "status": status, "diagnosis": diagnosis,
            "evidence": {"shadow_storage": storage, "shadow_copies": restore.get("shadow_copies") or [],
                         "restore_points": restore.get("restore_points") or [],
                         "events": vss_events, "errors": restore.get("errors") or []},
            "repairability": "Manual review; AutoHeal does not delete restore points or change shadow-storage limits",
            "next_step": "Review System Protection and shadow-storage usage. If the limit is too small or records keep failing, ask an administrator before changing it.",
        })
    return findings

