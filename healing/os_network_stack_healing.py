"""Winsock catalog reset (approval-gated; takes effect after a restart).

Runs only ``netsh winsock reset`` (fixed arguments) after a live loopback
self-test confirms a Winsock provider error. It does NOT run
``netsh int ip reset`` (that would wipe static IP/DNS settings). AutoHeal never
restarts Windows, so a successful reset is reported as pending_restart.
"""

import os

from diagnosis.os_stack_diagnosis import WINSOCK_CORRUPTION_ERRORS, loopback_self_test
from healing import os_command
from healing.os_repair_runner import run_approved_os_repair


ACTION = "reset_winsock"


def _self_test():
    return loopback_self_test()


def _run(argv, timeout=120):
    return os_command.run_fixed(argv, timeout=timeout)


def reset_winsock(target=None, approval=None, *, is_administrator=None):
    """Reset the Winsock catalog after exact approval."""
    def precheck():
        test = _self_test()
        if test.get("loopback_ok") is True:
            return {"state": "healthy", "reason": "The loopback connection test now passes; no reset needed."}
        if test.get("winsock_error") in WINSOCK_CORRUPTION_ERRORS:
            return {"state": "eligible", "winsock_error": test["winsock_error"],
                    "reason": "The live loopback test still fails with a Winsock provider error."}
        return {"state": "blocked", "winsock_error": test.get("winsock_error"),
                "reason": "The loopback failure is not a Winsock catalog error; a reset would not help."}

    def execute():
        result = _run([os.path.join(os_command.system_root(), "System32", "netsh.exe"), "winsock", "reset"])
        text = os_command.output_text(result).lower()
        if result["returncode"] != 0 or "successfully reset" not in text:
            return {"ok": False, "reason": "netsh winsock reset did not report success."}
        return {"ok": True, "reason": "Winsock catalog reset."}

    def verify(_check):
        return {"outcome": "pending_restart",
                "reason": "Winsock was reset. Restart Windows to apply it (AutoHeal never restarts "
                          "automatically); some VPN or security software may need reinstalling afterwards."}

    return run_approved_os_repair(action=ACTION, approval=approval, precheck=precheck, execute=execute,
                                  verify=verify, is_administrator=is_administrator, cooldown_target="")
