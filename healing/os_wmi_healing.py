"""WMI repository salvage (approval-gated).

winmgmt /verifyrepository (read-only) -> /salvagerepository -> /verifyrepository.
Never runs /resetrepository (that discards registered WMI data).
"""

import os

from healing import os_command
from healing.os_repair_runner import run_approved_os_repair


ACTION = "repair_wmi_repository"


def _command(step):
    if step not in {"/verifyrepository", "/salvagerepository"}:
        raise os_command.CommandRejected("Unsupported winmgmt step.")
    return [os.path.join(os_command.system_root(), "System32", "wbem", "winmgmt.exe"), step]


def _run(argv, timeout=600):
    return os_command.run_fixed(argv, timeout=timeout)


def repository_state(result):
    text = os_command.output_text(result).lower()
    if "is inconsistent" in text:
        return "inconsistent"
    if "is consistent" in text:
        return "consistent"
    return "unknown"


def repair_wmi_repository(target=None, approval=None, *, is_administrator=None):
    """Salvage an inconsistent WMI repository after exact approval."""
    def precheck():
        state = repository_state(_run(_command("/verifyrepository")))
        if state == "consistent":
            return {"state": "healthy", "repository": state, "reason": "The WMI repository is consistent."}
        if state == "inconsistent":
            return {"state": "eligible", "repository": state, "reason": "The WMI repository is inconsistent."}
        return {"state": "blocked", "repository": state,
                "reason": "The WMI repository check could not be read safely."}

    def execute():
        result = _run(_command("/salvagerepository"))
        if result["returncode"] != 0 or "salvaged" not in os_command.output_text(result).lower():
            return {"ok": False, "reason": "winmgmt /salvagerepository did not report success."}
        return {"ok": True, "reason": "WMI repository salvaged."}

    def verify(_check):
        state = repository_state(_run(_command("/verifyrepository")))
        if state == "consistent":
            return {"outcome": "verified", "repository": state, "reason": "The WMI repository is now consistent."}
        return {"outcome": "failed", "repository": state,
                "reason": "The WMI repository is still not consistent; manual repair is needed."}

    return run_approved_os_repair(action=ACTION, approval=approval, precheck=precheck, execute=execute,
                                  verify=verify, is_administrator=is_administrator, cooldown_target="")
