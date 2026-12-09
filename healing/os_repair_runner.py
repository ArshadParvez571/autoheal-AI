"""One approval-gated execution flow shared by the extended OS healers.

Every extended OS repair runs through ``run_approved_os_repair`` in this order:

    target check -> exact approval -> config switch -> administrator
    -> cooldown -> fresh read-only precheck -> execute (fixed command)
    -> rollback on failure (when supported) -> real-state verification -> record

The precheck must re-read the live system and may answer ``healthy`` (nothing
to do), ``eligible`` (repair may run) or ``blocked`` (not safe / not needed).
Verification re-reads the live system again; command success is never enough.

Verification outcomes:
    verified         the measured state is healthy after the repair
    partial          the repair's own state change is verified, but the original
                     symptom needs a user retry to confirm (e.g. Windows Update)
    pending_restart  Windows applies the change only after a restart; AutoHeal
                     never restarts the PC itself
    failed           the measured state is still unhealthy
"""

import logging
import subprocess

import config
from healing import os_command, os_recovery_cooldown
from healing.repair_approval import approval_matches, approval_status, build_approval_request
from healing.repair_registry import get_capability


_LOGGER = logging.getLogger(__name__)
_STATUS_FOR_OUTCOME = {
    "verified": "completed",
    "partial": "partial",
    "pending_restart": "pending_restart",
    "failed": "verification_failed",
}


def _record(result):
    try:
        _LOGGER.info("Windows OS healing result", extra={"os_healing": dict(result)})
    except Exception:
        pass
    return result


def run_approved_os_repair(*, action, approval, target=None, target_kwargs=None,
                           validate_target=None, precheck, execute, verify,
                           rollback=None, is_administrator=None, cooldown_target=None):
    """Run one registered OS repair. See the module docstring for the flow.

    ``target_kwargs`` are the approval identity fields (``target_process`` or
    ``target_device``). ``precheck()`` -> {"state", "reason", ...};
    ``execute()`` -> {"ok": bool, "reason", ...}; ``verify(precheck_info)`` ->
    {"outcome", "reason", ...}; ``rollback()`` -> {"ok": bool, "reason"}.
    """
    target_kwargs = dict(target_kwargs or {})
    result = {
        "action": action, "target": target,
        "approval_result": approval_status(approval, action, **target_kwargs),
        "execution_attempted": False, "verification_outcome": "not_run",
    }

    def finish(status, reason, **extra):
        result.update(status=status, reason=reason, **extra)
        return _record(result)

    capability = get_capability(action)
    if capability is None or capability.domain != "os":
        return finish("blocked", "This action is not a registered OS repair.")
    if validate_target is not None:
        problem = validate_target(target)
        if problem:
            return finish("blocked", problem)
    if not approval_matches(approval, action, **target_kwargs):
        result["approval_request"] = build_approval_request(action, **target_kwargs)
        return finish("awaiting_approval", "Exact approval for this repair and target is required.")
    disabled = [name for name in capability.config_switches if getattr(config, name, False) is not True]
    if disabled:
        return finish("blocked", "Disabled in config.py: " + ", ".join(disabled))
    try:
        admin = (is_administrator or os_command.is_administrator)()
    except Exception as error:
        return finish("blocked", f"Administrator check failed ({type(error).__name__}).")
    if not admin:
        return finish("blocked", "Administrator privileges are required for this repair.")
    cooldown_key = cooldown_target if cooldown_target is not None else (target or "")
    if os_recovery_cooldown.active(action, cooldown_key):
        return finish("blocked", "This repair was attempted recently; its cooldown is still active.")

    try:
        check = precheck() or {}
    except subprocess.TimeoutExpired:
        return finish("blocked", "The read-only pre-check timed out; no repair was attempted.")
    except Exception as error:
        return finish("blocked", f"The read-only pre-check failed ({type(error).__name__}: {str(error)[:200]}).")
    result["precheck"] = {key: value for key, value in check.items() if key != "raw"}
    state = check.get("state")
    if state == "healthy":
        result["verification_outcome"] = "verified"
        return finish("already_healthy", check.get("reason") or "The live check found nothing to repair.")
    if state != "eligible":
        return finish("blocked", check.get("reason") or "The live pre-check does not justify this repair.")

    # Cooldown starts at the real attempt (success or failure), like existing healers.
    os_recovery_cooldown.record(action, cooldown_key)
    result["execution_attempted"] = True
    try:
        outcome = execute() or {}
    except subprocess.TimeoutExpired as error:
        outcome = {"ok": False, "reason": f"The repair command timed out after {error.timeout} seconds."}
    except os_command.CommandRejected as error:
        outcome = {"ok": False, "reason": f"Command rejected: {error}"}
    except Exception as error:
        outcome = {"ok": False, "reason": f"The repair failed ({type(error).__name__}: {str(error)[:200]})."}
    result["execution"] = {key: value for key, value in outcome.items() if key != "raw"}
    if not outcome.get("ok"):
        if rollback is not None:
            try:
                undo = rollback() or {}
            except Exception as error:
                undo = {"ok": False, "reason": f"Rollback failed ({type(error).__name__})."}
            result["rollback_attempted"] = True
            result["rollback_verified"] = bool(undo.get("ok"))
            result["rollback"] = undo
        result["verification_outcome"] = "failed"
        return finish("failed", outcome.get("reason") or "The repair command failed.")

    try:
        verification = verify(check) or {}
    except Exception as error:
        verification = {"outcome": "failed",
                        "reason": f"Verification could not read the system ({type(error).__name__})."}
    verdict = verification.get("outcome") if verification.get("outcome") in _STATUS_FOR_OUTCOME else "failed"
    result["verification"] = {key: value for key, value in verification.items() if key != "raw"}
    result["verification_outcome"] = verdict
    return finish(_STATUS_FOR_OUTCOME[verdict],
                  verification.get("reason") or outcome.get("reason") or "Repair finished.")
