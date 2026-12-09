"""Read-only Windows component store health (DISM /CheckHealth).

Runs exactly one fixed, allowlisted command:

    %SystemRoot%\\System32\\dism.exe /Online /Cleanup-Image /CheckHealth

/CheckHealth only reads the corruption flag Windows has already recorded; it
changes nothing (DISM still writes its normal log file). It reports the last
*recorded* state, so a repair always re-checks the live system with
DISM /ScanHealth before doing anything.

- Without administrator rights nothing is run (DISM needs elevation); the result
  is "unavailable", never "healthy".
- While an integrity repair (DISM or SFC) is running, nothing is run.
- Output is parsed in English with the healer's own parser; anything else is
  "unknown". Errors and timeouts are "unavailable". A non-zero DISM exit code
  (other than 3010, restart needed) is a diagnostic failure: "unknown".
"""

import subprocess
from datetime import datetime

CHECK_TIMEOUT_SECONDS = 120
STATES = ("healthy", "repairable", "unrepairable", "unknown", "unavailable")


def _result(status, reason, **extra):
    return {"status": status, "reason": reason, "checked": status not in {"unavailable"},
            "source": "DISM /CheckHealth", "errors": [], **extra}


def get_component_store_health(*, runner=None, is_administrator=None):
    """Return {"status", "reason", "checked", ...}. Never raises, never repairs."""
    from healing import os_command, os_integrity_healing

    checked_at = datetime.now().astimezone().isoformat(timespec="seconds")
    try:
        admin = bool((is_administrator or os_command.is_administrator)())
    except Exception:
        admin = False
    if not admin:
        return _result("unavailable", "DISM needs administrator rights; the component store was not "
                                      "checked. Start the dashboard as administrator to check it.",
                       checked_at=checked_at, needs_admin=True)
    lock = os_integrity_healing._LOCK
    if not lock.acquire(blocking=False):
        return _result("unavailable", "A system integrity repair is running; the check was skipped.",
                       checked_at=checked_at)
    try:
        try:
            output = os_command.run_fixed(os_integrity_healing.dism_command("/CheckHealth"),
                                          timeout=CHECK_TIMEOUT_SECONDS, runner=runner)
        except subprocess.TimeoutExpired:
            return {**_result("unavailable", "DISM /CheckHealth timed out.", checked_at=checked_at),
                    "errors": ["DISM /CheckHealth timed out."]}
        except Exception as error:
            message = f"DISM /CheckHealth could not run ({type(error).__name__})."
            return {**_result("unavailable", message, checked_at=checked_at), "errors": [message]}
    finally:
        lock.release()

    state, restart_pending = os_integrity_healing.dism_state(output)
    exit_code = output.get("returncode")
    excerpt = os_command.output_text(output)[-600:]
    common = {"checked_at": checked_at, "exit_code": exit_code, "restart_pending": restart_pending,
              "output_excerpt": excerpt}
    if exit_code not in (0, 3010):
        # DISM itself failed (e.g. Error 87 "The parameter is incorrect"): a diagnostic
        # failure, never corruption and never healthy, whatever the output text says.
        message = f"DISM /CheckHealth failed with exit code {exit_code}; component store health is unknown."
        return {**_result("unknown", message, diagnostic_failure=True, **common), "errors": [message]}
    if state == "healthy":
        return _result("healthy", "DISM reports no component store corruption.", **common)
    if state == "repairable":
        return _result("repairable", "DISM reports the component store is repairable.", **common)
    if state == "unrepairable":
        return _result("unrepairable", "DISM reports the component store cannot be repaired online.", **common)
    return _result("unknown", "The DISM result could not be read safely (unexpected or non-English "
                              "output); no health is assumed.", **common)
