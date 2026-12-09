"""Read-only System Integrity findings from Windows Update and DISM /CheckHealth evidence.

Windows Update reports a few well-documented error codes that mean the
component store (WinSxS) or protected system files are damaged. When one of
them is the recorded failure code, two findings are produced:

- "Windows component store" -> may be offered DISM /RestoreHealth
- "Protected system files"   -> may be offered SFC /scannow

These are only *suspicions*: each healer re-checks the live system with a
read-only scan (DISM /ScanHealth, SFC /verifyonly) before any repair runs.
"""

CATEGORY = "System Integrity"
COMPONENT_STORE_TARGET = "Windows component store"
SYSTEM_FILES_TARGET = "Protected system files"

# Documented Windows Update / servicing error codes meaning damaged servicing data.
CORRUPTION_CODES = {
    "0x800F081F": "CBS_E_SOURCE_MISSING: a component's source files could not be found.",
    "0x800F0831": "CBS_E_STORE_CORRUPTION: the component store is corrupted.",
    "0x80073712": "ERROR_SXS_COMPONENT_STORE_CORRUPT: the component store is corrupted.",
    "0x800F0984": "PSFX_E_MATCHING_BINARY_MISSING: a component file is missing.",
}


def _normalize_code(value):
    text = str(value or "").strip().upper()
    if text.startswith("0X"):
        text = "0x" + text[2:]
    return text


def corruption_codes(update_findings):
    """Sorted corruption codes seen in update findings (fails closed to [])."""
    codes = set()
    for finding in update_findings or []:
        if isinstance(finding, dict):
            code = _normalize_code(finding.get("error_code"))
            if code in CORRUPTION_CODES:
                codes.add(code)
    return sorted(codes)


DISM_EVIDENCE_KEYS = ("status", "reason", "checked_at", "exit_code", "restart_pending", "output_excerpt")


def _dism_evidence(component_store):
    store = component_store if isinstance(component_store, dict) else {}
    return {key: store.get(key) for key in DISM_EVIDENCE_KEYS if key in store}


def diagnose_system_integrity(update_findings, component_store=None):
    """Return System Integrity findings. Never runs commands.

    Evidence sources:
    - Windows Update corruption codes -> component store + system files findings.
    - DISM /CheckHealth (``component_store``, from the read-only monitor):
      "repairable" -> component store finding (repair may be proposed);
      "unrepairable" -> manual-recovery finding (no proposal);
      "unavailable"/"unknown" -> a monitoring limitation, never healthy.
    DISM /CheckHealth says nothing about protected system files, so it never
    creates the System File Checker finding.
    """
    codes = corruption_codes(update_findings)
    store = component_store if isinstance(component_store, dict) else {}
    dism_status = store.get("status") if store.get("status") in {
        "healthy", "repairable", "unrepairable", "unknown", "unavailable"} else None
    dism = _dism_evidence(store)
    evidence = [finding for finding in update_findings or []
                if isinstance(finding, dict) and _normalize_code(finding.get("error_code")) in codes]
    meaning = " ".join(CORRUPTION_CODES[code] for code in codes)
    common = {"category": CATEGORY, "corruption_codes": codes, "records": evidence[:5],
              "dism_check_status": dism_status, "dism_check": dism}
    findings = []

    if dism_status == "unrepairable":
        findings.append({
            **common, "target": COMPONENT_STORE_TARGET, "status": "unrepairable_reported",
            "classification": "active", "repair_action": None,
            "diagnosis": "DISM reports the Windows component store is damaged and cannot be repaired online.",
            "next_step": ("Manual recovery: repair with Windows installation media as the source, or ask an "
                          "administrator. AutoHeal does not offer this repair."),
        })
    elif dism_status == "repairable" or codes:
        parts = []
        if dism_status == "repairable":
            parts.append("DISM /CheckHealth reports the Windows component store is repairable.")
        if codes:
            parts.append("Windows Update failed with " + ", ".join(codes)
                         + ", which points to a damaged Windows component store. " + meaning)
        findings.append({
            **common, "target": COMPONENT_STORE_TARGET,
            "status": "repairable_reported" if dism_status == "repairable" else "suspected_corruption",
            "classification": "active", "repair_action": "repair_component_store",
            "diagnosis": " ".join(parts),
            "next_step": "Approve a DISM component store repair; it first runs a read-only scan.",
        })
    elif dism_status in {"unknown", "unavailable"}:
        findings.append({
            **common, "target": COMPONENT_STORE_TARGET,
            "status": "Unavailable" if dism_status == "unavailable" else "Unknown",
            "classification": "unknown", "repair_action": None,
            "diagnosis": "Component store health is not known: " + str(store.get("reason") or "no result."),
            "next_step": "Run the OS scan with the dashboard started as administrator to check it.",
        })

    if codes:
        findings.append({
            **common, "target": SYSTEM_FILES_TARGET, "status": "suspected_corruption",
            "classification": "active", "repair_action": "repair_system_files",
            "diagnosis": ("Windows Update failed with " + ", ".join(codes)
                          + "; protected system files may also be damaged. " + meaning),
            "next_step": "Run the DISM repair first, then approve System File Checker if it still reports problems.",
        })
    return findings


def _justified(finding, target):
    if not isinstance(finding, dict):
        return False
    codes = finding.get("corruption_codes")
    return (finding.get("category") == CATEGORY and finding.get("target") == target
            and isinstance(codes, list) and bool(codes)
            and all(_normalize_code(code) in CORRUPTION_CODES for code in codes))


def component_store_repair_is_justified(finding):
    """Documented update corruption code, or DISM /CheckHealth "repairable".

    Never when DISM reports the store cannot be repaired online. The repair
    itself still confirms the live state with DISM /ScanHealth first.
    """
    if not isinstance(finding, dict) or finding.get("dism_check_status") == "unrepairable":
        return False
    if (finding.get("category") == CATEGORY and finding.get("target") == COMPONENT_STORE_TARGET
            and finding.get("dism_check_status") == "repairable"):
        return True
    return _justified(finding, COMPONENT_STORE_TARGET)


def system_file_repair_is_justified(finding):
    return _justified(finding, SYSTEM_FILES_TARGET)
