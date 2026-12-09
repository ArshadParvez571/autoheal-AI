"""Windows Update component reset (approval-gated, reversible).

Standard Microsoft recovery for a broken update download cache:
stop wuauserv and BITS, RENAME %SystemRoot%\\SoftwareDistribution to a
timestamped backup (nothing is deleted), start both services again. Windows
recreates a clean SoftwareDistribution folder.

- Never runs while Windows Modules Installer (TrustedInstaller) is running,
  because an update may be installing.
- Never touches catroot2 / CryptSvc (security components).
- Rolls back (renames the backup back and restarts services) if a step fails.
- Verification is "partial": the reset itself is measured, but whether the
  failing update now installs can only be confirmed by retrying it in
  Settings > Windows Update.
"""

import os
import time
from datetime import datetime

import psutil

from healing import os_command
from healing.os_repair_runner import run_approved_os_repair


ACTION = "reset_windows_update_components"
SERVICES = ("wuauserv", "BITS")
INSTALLER_SERVICE = "TrustedInstaller"
FOLDER = "SoftwareDistribution"
BACKUP_PREFIX = "SoftwareDistribution.autoheal-"
STOP_TIMEOUT_SECONDS = 60
POLL_SECONDS = 0.5
# Update failures that a cache reset can address (download/cache/datastore).
REPEATED_FAILURE_MINIMUM = 2


# ---- small, replaceable system helpers (tests patch these) -----------------

def _run(argv, timeout=60):
    return os_command.run_fixed(argv, timeout=timeout)


def _service_state(name):
    data = psutil.win_service_get(name).as_dict()
    return (str(data.get("status") or "unknown").lower(),
            str(data.get("start_type") or "unknown").lower().replace("_", " "))


def _folder_path():
    return os.path.join(os_command.system_root(), FOLDER)


def _exists(path):
    return os.path.isdir(path)


def _rename(source, destination):
    os.rename(source, destination)


def _now():
    return datetime.now()


def _sleep(seconds):
    time.sleep(seconds)


# ---- eligibility (shared by the OS scan proposal and the AI validator) -----

def update_reset_is_justified(update_finding):
    """A cache reset is offered only for the same update failing repeatedly."""
    if not isinstance(update_finding, dict):
        return False
    try:
        occurrences = int(update_finding.get("occurrences") or 0)
    except (TypeError, ValueError):
        occurrences = 0
    return (update_finding.get("status") in {"historical_repeated_failure", "pending_after_failure"}
            and occurrences >= REPEATED_FAILURE_MINIMUM
            and bool(update_finding.get("error_code")))


# ---- the repair --------------------------------------------------------------

def _wait_for(name, wanted, deadline):
    while True:
        status, _ = _service_state(name)
        if status == wanted:
            return True
        if time.monotonic() >= deadline:
            return False
        _sleep(POLL_SECONDS)


def reset_windows_update_components(target=None, approval=None, *, is_administrator=None):
    """Reset the Windows Update download cache after exact approval."""
    folder = _folder_path()
    state = {"backup": None}

    def precheck():
        installer, _ = _service_state(INSTALLER_SERVICE)
        if installer == "running":
            return {"state": "blocked",
                    "reason": "Windows Modules Installer is running; an update may be installing. Try again later."}
        for name in SERVICES:
            _, start_type = _service_state(name)
            if start_type == "disabled":
                return {"state": "blocked",
                        "reason": f"{name} is disabled; restore its startup type first."}
        if not _exists(folder):
            return {"state": "blocked", "reason": "The SoftwareDistribution folder was not found."}
        return {"state": "eligible", "reason": "Update services are available and no installation is running.",
                "folder": folder}

    def execute():
        for name in SERVICES:
            _run(["sc.exe", "stop", name], timeout=30)       # stopping an already stopped service is fine
        deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
        not_stopped = [name for name in SERVICES if not _wait_for(name, "stopped", deadline)]
        if not_stopped:
            return {"ok": False, "reason": "Could not stop: " + ", ".join(not_stopped)}
        backup = os.path.join(os_command.system_root(),
                              BACKUP_PREFIX + _now().strftime("%Y%m%d-%H%M%S") + ".bak")
        _rename(folder, backup)
        state["backup"] = backup
        failed = [name for name in ("BITS", "wuauserv")
                  if _run(["sc.exe", "start", name], timeout=30)["returncode"] not in (0, 1056)]
        if failed:                                             # 1056 = already running
            return {"ok": False, "reason": "Could not start: " + ", ".join(failed), "backup": backup}
        return {"ok": True, "reason": "Update cache renamed and services restarted.", "backup": backup}

    def rollback():
        backup = state["backup"]
        if not backup or not _exists(backup):
            restored, reason = True, "The update folder was not renamed, so nothing needed restoring."
        elif _exists(folder):
            # Windows already created a new folder: never overwrite or delete either one.
            restored, reason = False, ("Windows already created a new SoftwareDistribution folder, so the "
                                       "original was not moved back; it is kept at " + str(backup))
        else:
            try:
                _rename(backup, folder)
                restored, reason = True, "Original update folder restored."
            except OSError:
                restored, reason = False, "Could not move the backup folder back; it is kept at " + str(backup)
        for name in ("BITS", "wuauserv"):
            _run(["sc.exe", "start", name], timeout=30)
        return {"ok": restored, "reason": reason + " Update services were started again."}

    def verify(_check):
        deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
        bits_running = _wait_for("BITS", "running", deadline)
        wu_status, wu_start = _service_state("wuauserv")
        details = {"backup_kept": bool(state["backup"] and _exists(state["backup"])),
                   "folder_recreated": _exists(folder),
                   "bits": "running" if bits_running else "not running",
                   "wuauserv": wu_status, "wuauserv_start_type": wu_start}
        if details["backup_kept"] and bits_running and wu_start != "disabled":
            return {"outcome": "partial", **details,
                    "reason": "Update components were reset (backup kept). Retry the update in "
                              "Settings > Windows Update to confirm the original failure is fixed."}
        return {"outcome": "failed", **details,
                "reason": "The reset could not be verified; check the update services manually."}

    return run_approved_os_repair(action=ACTION, approval=approval, target=None,
                                  precheck=precheck, execute=execute, verify=verify,
                                  rollback=rollback, is_administrator=is_administrator,
                                  cooldown_target="")
