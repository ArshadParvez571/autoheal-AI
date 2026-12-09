"""Windows system integrity repairs: DISM component store and SFC (approval-gated).

repair_component_store  DISM /ScanHealth (read-only precheck) -> /RestoreHealth
                        -> /CheckHealth (verification)
repair_system_files     SFC /verifyonly (read-only precheck) -> /scannow
                        -> SFC /verifyonly (verification)

- Fixed argument lists only; executables are taken from %SystemRoot%\\System32.
- Repair files come only from Windows itself / Windows Update (no downloads by
  AutoHeal, no custom sources).
- Neither repair can be undone, but both only replace damaged Windows files
  with verified copies. Restarts are reported as pending_restart, never forced.
- Output is parsed in English; unrecognized output fails closed (blocked/failed).
- Only one integrity repair runs at a time.
"""

import os
import threading

from healing import os_command
from healing.os_repair_runner import run_approved_os_repair


DISM_ACTION = "repair_component_store"
SFC_ACTION = "repair_system_files"
SCAN_TIMEOUT_SECONDS = 1800
REPAIR_TIMEOUT_SECONDS = 7200
_LOCK = threading.Lock()


def _exe(name):
    return os.path.join(os_command.system_root(), "System32", name)


def _run(argv, timeout):
    return os_command.run_fixed(argv, timeout=timeout)


def dism_command(step):
    if step not in {"/ScanHealth", "/RestoreHealth", "/CheckHealth"}:
        raise os_command.CommandRejected("Unsupported DISM step.")
    return [_exe("dism.exe"), "/Online", "/Cleanup-Image", step]


def sfc_command(step):
    if step not in {"/verifyonly", "/scannow"}:
        raise os_command.CommandRejected("Unsupported SFC step.")
    return [_exe("sfc.exe"), step]


# ---- output classification (English output; anything else is "unknown") -----

def dism_state(result):
    text = os_command.output_text(result).lower()
    restart = result.get("returncode") == 3010 or ("restart" in text and "required" in text)
    if "no component store corruption detected" in text:
        state = "healthy"
    elif "component store is repairable" in text:
        state = "repairable"
    elif "component store cannot be repaired" in text:
        state = "unrepairable"
    elif "restore operation completed successfully" in text:
        state = "restored"
    else:
        state = "unknown"
    return state, restart


def sfc_state(result):
    text = " ".join(os_command.output_text(result).lower().split())
    if "system repair pending which requires reboot" in text:
        return "pending_reboot"
    if "did not find any integrity violations" in text:
        return "clean"
    if "found corrupt files and successfully repaired them" in text:
        return "repaired"
    if "found corrupt files but was unable to fix some" in text:
        return "unfixed"
    if "found integrity violations" in text:
        return "violations"
    return "unknown"


def _busy(action):
    return {"status": "blocked", "action": action, "execution_attempted": False,
            "verification_outcome": "not_run",
            "reason": "Another system integrity repair is already running."}


# ---- DISM ----------------------------------------------------------------------

def repair_component_store(target=None, approval=None, *, is_administrator=None):
    """DISM component store repair after exact approval."""
    def precheck():
        state, _ = dism_state(_run(dism_command("/ScanHealth"), SCAN_TIMEOUT_SECONDS))
        if state == "healthy":
            return {"state": "healthy", "dism_scan": state,
                    "reason": "DISM found no component store corruption; nothing to repair."}
        if state == "repairable":
            return {"state": "eligible", "dism_scan": state,
                    "reason": "DISM reports the component store is repairable."}
        if state == "unrepairable":
            return {"state": "blocked", "dism_scan": state,
                    "reason": "DISM reports the store cannot be repaired online; it needs Windows "
                              "installation media as a source (manual recovery)."}
        return {"state": "blocked", "dism_scan": state,
                "reason": "The DISM scan result could not be read safely; no repair was attempted."}

    restart = {"needed": False}

    def execute():
        result = _run(dism_command("/RestoreHealth"), REPAIR_TIMEOUT_SECONDS)
        state, needs_restart = dism_state(result)
        restart["needed"] = needs_restart
        if result.get("returncode") in (0, 3010) and state in {"restored", "healthy"}:
            return {"ok": True, "reason": "DISM RestoreHealth completed.", "returncode": result["returncode"]}
        return {"ok": False, "returncode": result.get("returncode"),
                "reason": f"DISM RestoreHealth did not complete (exit code {result.get('returncode')})."}

    def verify(_check):
        state, needs_restart = dism_state(_run(dism_command("/CheckHealth"), SCAN_TIMEOUT_SECONDS))
        if state == "healthy":
            if restart["needed"] or needs_restart:
                return {"outcome": "pending_restart", "dism_check": state,
                        "reason": "The component store is repaired; restart Windows to finish (not done automatically)."}
            return {"outcome": "verified", "dism_check": state,
                    "reason": "DISM CheckHealth reports no component store corruption."}
        return {"outcome": "failed", "dism_check": state,
                "reason": "DISM CheckHealth still does not report a healthy component store."}

    if not _LOCK.acquire(blocking=False):
        return _busy(DISM_ACTION)
    try:
        return run_approved_os_repair(action=DISM_ACTION, approval=approval, precheck=precheck,
                                      execute=execute, verify=verify,
                                      is_administrator=is_administrator, cooldown_target="")
    finally:
        _LOCK.release()


# ---- SFC -----------------------------------------------------------------------

def repair_system_files(target=None, approval=None, *, is_administrator=None):
    """System File Checker repair after exact approval."""
    def precheck():
        state = sfc_state(_run(sfc_command("/verifyonly"), SCAN_TIMEOUT_SECONDS))
        if state == "clean":
            return {"state": "healthy", "sfc_scan": state,
                    "reason": "System File Checker found no integrity violations; nothing to repair."}
        if state == "violations":
            return {"state": "eligible", "sfc_scan": state,
                    "reason": "System File Checker found integrity violations."}
        if state == "pending_reboot":
            return {"state": "blocked", "sfc_scan": state,
                    "reason": "A system repair is already waiting for a restart. Restart Windows first "
                              "(AutoHeal never restarts automatically)."}
        return {"state": "blocked", "sfc_scan": state,
                "reason": "The SFC scan result could not be read safely; no repair was attempted."}

    def execute():
        state = sfc_state(_run(sfc_command("/scannow"), REPAIR_TIMEOUT_SECONDS))
        if state in {"repaired", "clean"}:
            return {"ok": True, "sfc_result": state, "reason": "System File Checker finished."}
        if state == "unfixed":
            return {"ok": False, "sfc_result": state,
                    "reason": "SFC could not repair some files. Run the DISM component store repair first, "
                              "then try SFC again."}
        return {"ok": False, "sfc_result": state, "reason": "System File Checker did not complete."}

    def verify(_check):
        state = sfc_state(_run(sfc_command("/verifyonly"), SCAN_TIMEOUT_SECONDS))
        if state == "clean":
            return {"outcome": "verified", "sfc_check": state,
                    "reason": "System File Checker now finds no integrity violations."}
        if state == "pending_reboot":
            return {"outcome": "pending_restart", "sfc_check": state,
                    "reason": "Repairs finish after a restart; restart Windows (not done automatically)."}
        return {"outcome": "failed", "sfc_check": state,
                "reason": "System File Checker still reports integrity problems."}

    if not _LOCK.acquire(blocking=False):
        return _busy(SFC_ACTION)
    try:
        return run_approved_os_repair(action=SFC_ACTION, approval=approval, precheck=precheck,
                                      execute=execute, verify=verify,
                                      is_administrator=is_administrator, cooldown_target="")
    finally:
        _LOCK.release()
