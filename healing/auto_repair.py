
import os
import time
import tempfile
import stat
import statistics
import shutil
import psutil
import ctypes
import subprocess
from healing.network_repair import (
    execute_network_repair_action,
)
from healing import os_service_healing
from healing import os_device_healing
from healing import safety_gate
from healing.os_extended_repairs import EXTENDED_OS_ACTIONS, run_extended_repair
from healing.repair_registry import REPAIR_CAPABILITIES, actions_for_domains
from healing.repair_approval import (
    approval_matches,
    awaiting_approval_result,
    build_approval_request,
)
from config import (
    RAM_HEAL_THRESHOLD,
    CPU_HEAL_THRESHOLD,
    PROTECTED_PROCESSES,
    APPROVED_CLOSE_APPS,
    RESTART_APPS,
    RESTART_EXIT_WAIT_SECONDS,
    RESTART_SETTLE_SECONDS
)


TEMP_CLEANUP_MIN_AGE_SECONDS = 7 * 24 * 60 * 60
TEMP_CLEANUP_MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_PROTECTED_FILE_ATTRIBUTES = (
    getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
    | getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)
    | getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1)
)


def _is_protected_temp_file(path, metadata):
    """Avoid hidden, system, and read-only temp entries where exposed."""
    return (
        os.path.basename(path).startswith(".")
        or bool(getattr(metadata, "st_file_attributes", 0) & _PROTECTED_FILE_ATTRIBUTES)
    )


def _metadata_is_reparse(path, metadata):
    if stat.S_ISLNK(metadata.st_mode):
        return True
    if getattr(metadata, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    is_junction = getattr(os.path, "isjunction", None)
    return bool(is_junction and is_junction(path))


def _is_reparse_path(path):
    """Treat symlinks and Windows reparse points as ineligible paths."""
    try:
        metadata = os.lstat(path)
    except OSError:
        return True
    return _metadata_is_reparse(path, metadata)


def _approved_temp_cleanup_root():
    """Return the one approved cleanup root, rejecting symlinked roots."""
    candidate = os.path.abspath(tempfile.gettempdir())
    if _is_reparse_path(candidate):
        return None, "The temporary cleanup root is missing or is a symlink/reparse point."

    resolved = os.path.realpath(candidate)
    if os.path.normcase(resolved) != os.path.normcase(candidate):
        return None, "The temporary cleanup root resolves outside its approved path."
    if not os.path.isdir(candidate):
        return None, "The approved temporary cleanup root is not a directory."
    return candidate, None


def _is_within_approved_root(root, path):
    """Check a non-reparse path using a component-aware containment test."""
    if _is_reparse_path(path):
        return False
    try:
        resolved_root = os.path.realpath(root)
        resolved_path = os.path.realpath(path)
        common = os.path.commonpath([resolved_root, resolved_path])
        return os.path.normcase(common) == os.path.normcase(resolved_root)
    except (OSError, ValueError):
        return False


def _eligible_temp_files(root, cutoff_time, errors):
    """Collect regular files using the shared preview/deletion eligibility rules."""
    eligible = []

    def record_walk_error(error):
        errors.append(f"Directory scan failed: {type(error).__name__}")

    for current_root, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=record_walk_error
    ):
        if not _is_within_approved_root(root, current_root):
            errors.append("Skipped a directory outside the approved temporary root.")
            directories[:] = []
            continue

        directories[:] = [
            name for name in directories
            if _is_within_approved_root(root, os.path.join(current_root, name))
        ]

        for filename in filenames:
            file_path = os.path.join(current_root, filename)
            try:
                entry_info = os.lstat(file_path)
            except OSError as error:
                errors.append(f"{filename}: {type(error).__name__}")
                continue

            if _metadata_is_reparse(file_path, entry_info):
                continue

            try:
                if not _is_within_approved_root(root, file_path):
                    continue
                file_info = os.stat(file_path, follow_symlinks=False)
                if not stat.S_ISREG(file_info.st_mode):
                    continue
                if _is_protected_temp_file(file_path, file_info):
                    continue
                if (
                    file_info.st_mtime < cutoff_time
                    and file_info.st_size <= TEMP_CLEANUP_MAX_FILE_SIZE_BYTES
                ):
                    eligible.append((file_path, file_info))
            except (OSError, ValueError) as error:
                errors.append(f"{filename}: {type(error).__name__}")

    return eligible


def _is_still_eligible_temp_file(root, file_path, cutoff_time, expected_info):
    """Recheck path and file metadata immediately before unlinking."""
    if not _is_within_approved_root(root, os.path.dirname(file_path)):
        return False
    if not _is_within_approved_root(root, file_path):
        return False
    try:
        info = os.stat(file_path, follow_symlinks=False)
    except (OSError, ValueError):
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_dev == expected_info.st_dev
        and info.st_ino == expected_info.st_ino
        and info.st_size == expected_info.st_size
        and info.st_mtime == expected_info.st_mtime
        and not _is_protected_temp_file(file_path, info)
        and info.st_mtime < cutoff_time
        and info.st_size <= TEMP_CLEANUP_MAX_FILE_SIZE_BYTES
    )


# ==========================================
# 1. PREVIEW TEMPORARY FILE CLEANUP
# ==========================================

def preview_temp_cleanup():
    temp_folder, root_error = _approved_temp_cleanup_root()
    errors = []
    if root_error:
        return {
            "file_count": 0,
            "potential_space_bytes": 0,
            "potential_space_mb": 0,
            "errors": [root_error],
        }

    cutoff_time = time.time() - TEMP_CLEANUP_MIN_AGE_SECONDS

    print("\n===== TEMP FILE CLEANUP PREVIEW =====")
    print("Scanning:", temp_folder)

    eligible = _eligible_temp_files(temp_folder, cutoff_time, errors)
    total_size = sum(info.st_size for _, info in eligible)
    file_count = len(eligible)

    size_mb = total_size / (1024 * 1024)

    print("\nEligible files:", file_count)
    print("Potential space recovery:", round(size_mb, 2), "MB")
    print("No files have been deleted.")

    return {
        "file_count": file_count,
        "potential_space_bytes": total_size,
        "potential_space_mb": round(size_mb, 2),
        "errors": errors,
    }


# ==========================================
# 2. ACTUAL TEMP FILE CLEANUP
# ==========================================

def cleanup_temp_files(confirm=False, approval=None):

    if confirm is not True or not approval_matches(
        approval, "temp_cleanup"
    ):

        print("Cleanup requires explicit approval for this action.")

        return {
            **awaiting_approval_result("temp_cleanup"),
            "deleted_count": 0,
            "execution_attempted": False,
        }

    temp_folder, root_error = _approved_temp_cleanup_root()
    if root_error:
        return {
            "status": "blocked",
            "action": "temp_cleanup",
            "deleted_count": 0,
            "failed_count": 0,
            "recovered_bytes": 0,
            "recovered_mb": 0,
            "approval_result": "approved",
            "execution_attempted": False,
            "verification_outcome": "not_run",
            "errors": [root_error],
        }

    cutoff_time = time.time() - TEMP_CLEANUP_MIN_AGE_SECONDS
    errors = []
    eligible = _eligible_temp_files(temp_folder, cutoff_time, errors)
    if errors:
        return {
            "status": "blocked",
            "action": "temp_cleanup",
            "deleted_count": 0,
            "failed_count": 0,
            "recovered_bytes": 0,
            "recovered_mb": 0,
            "errors": errors,
            "reason": "Cleanup scan was incomplete; no files were removed.",
            "approval_result": "approved",
            "execution_attempted": False,
            "verification_outcome": "not_run",
        }

    deleted_count = 0
    deleted_size = 0
    failed_count = 0
    skipped_count = 0

    try:
        free_before = shutil.disk_usage(temp_folder).free
    except OSError as error:
        return {
            "status": "failed",
            "action": "temp_cleanup",
            "deleted_count": 0,
            "failed_count": 0,
            "recovered_bytes": None,
            "recovered_mb": None,
            "approval_result": "approved",
            "execution_attempted": False,
            "verification_outcome": "not_run",
            "errors": [f"Could not measure free space before cleanup: {type(error).__name__}"],
        }

    print("\n===== STARTING TEMP CLEANUP =====")
    execution_attempted = True

    for file_path, original_info in eligible:
        filename = os.path.basename(file_path)
        if not _is_still_eligible_temp_file(
            temp_folder, file_path, cutoff_time, original_info
        ):
            skipped_count += 1
            continue
        try:
            os.remove(file_path)
            deleted_count += 1
            deleted_size += original_info.st_size
            print("Deleted:", filename)
        except (OSError, ValueError) as error:
            failed_count += 1
            if len(errors) < 20:
                errors.append(f"{filename}: {type(error).__name__}")

    try:
        free_after = shutil.disk_usage(temp_folder).free
    except OSError as error:
        return {
            "status": "not_verified",
            "action": "temp_cleanup",
            "deleted_count": deleted_count,
            "failed_count": failed_count,
            "skipped_count": skipped_count,
            "deleted_file_bytes": deleted_size,
            "recovered_bytes": None,
            "recovered_mb": None,
            "free_before_bytes": free_before,
            "free_after_bytes": None,
            "approval_result": "approved",
            "execution_attempted": execution_attempted,
            "verification_outcome": "not_verified",
            "verification": {"status": "not_verified", "free_before_bytes": free_before,
                             "free_after_bytes": None},
            "errors": errors + [
                f"Could not measure free space after cleanup: {type(error).__name__}"
            ],
        }

    actual_recovered = max(0, free_after - free_before)
    status = (
        "partial"
        if deleted_count > 0 and actual_recovered > 0
        and (failed_count or skipped_count or errors)
        else "completed"
        if deleted_count > 0 and actual_recovered > 0
        else "not_improved"
    )

    print("\n===== CLEANUP SUMMARY =====")
    print("Files deleted:", deleted_count)
    print("Failed or skipped files:", failed_count)

    print(
        "Deleted file size:",
        round(deleted_size / (1024 * 1024), 2),
        "MB"
    )

    print(
        "Actual free-space increase:",
        round(actual_recovered / (1024 * 1024), 2),
        "MB"
    )

    print("===========================")

    return {
        "status": status,
        "action": "temp_cleanup",
        "deleted_count": deleted_count,
        "failed_count": failed_count,
        "skipped_count": skipped_count,
        "deleted_file_bytes": deleted_size,
        "free_before_bytes": free_before,
        "free_after_bytes": free_after,
        "approval_result": "approved",
        "execution_attempted": execution_attempted,
        "verification_outcome": "verified" if actual_recovered > 0 else "not_improved",
        "verification": {"status": "verified" if actual_recovered > 0 else "not_improved",
                         "free_before_bytes": free_before,
                         "free_after_bytes": free_after,
                         "recovered_bytes": actual_recovered},
        "recovered_bytes": actual_recovered,
        "recovered_mb": round(
            actual_recovered / (1024 * 1024), 2
        ),
        "errors": errors,
    }


# ==========================================
# 3. RAM REPAIR RECOMMENDATIONS
# ==========================================

def suggest_ram_repair(top_processes):

    recommendations = []

    for process in top_processes:

        name = process.get("name", "")
        ram = process.get("ram", 0)
        pid = process.get("pid")

        if ram >= 5:

            recommendations.append({

                "process": name,
                "pid": pid,
                "ram_usage": round(ram, 2),

                "recommendation": (
                    f"Review {name}. Close it manually "
                    "if it is no longer required."
                )

            })

    return recommendations


# ==========================================
# 4. REPAIR VERIFICATION
# ==========================================

def verify_repair(issue, before_value):

    if issue == "High CPU Usage":

        after_value = psutil.cpu_percent(interval=1)

    elif issue == "High RAM Usage":

        after_value = psutil.virtual_memory().percent

    else:

        return {
            "verified": False,
            "reason": "Unsupported issue."
        }

    improved = after_value <= before_value - 2

    return {
        "verified": True,
        "before": before_value,
        "after": after_value,
        "improved": improved
    }


def verify_disk_cleanup(cleanup_result):
    """Verify cleanup using the measured free bytes on the temp volume."""
    before = cleanup_result.get("free_before_bytes")
    after = cleanup_result.get("free_after_bytes")
    recovered = cleanup_result.get("recovered_bytes")
    measured = before is not None and after is not None and recovered is not None
    improved = bool(
        measured and recovered > 0 and cleanup_result.get("deleted_count", 0) > 0
    )
    return {
        "verified": measured,
        "before_free_bytes": before,
        "after_free_bytes": after,
        "recovered_bytes": recovered,
        "improved": improved,
        "reason": (
            "Free space increased on the cleanup volume."
            if improved else
            "Free space increased, but no cleanup deletion can be credited for it."
            if measured and recovered > 0 else
            "Free space did not increase on the cleanup volume."
            if measured else
            "Free-space change could not be measured."
        ),
    }


# ==========================================
# 5. MAIN AUTO REPAIR ENGINE
# ==========================================

def repair_issues(issues, top_processes=None):

    results = []

    if top_processes is None:
        top_processes = []

    # Capture metrics before repair
    before_metrics = {
        "cpu": psutil.cpu_percent(interval=1),
        "ram": psutil.virtual_memory().percent,
    }

    for issue in issues:

        print(f"\nChecking repair options for: {issue}")

        # ----------------------------------
        # HIGH RAM USAGE
        # ----------------------------------

        if issue == "High RAM Usage":

            recommendations = suggest_ram_repair(
                top_processes
            )

            result = {

                "issue": issue,

                "status": "recommendations_generated",

                "action": "manual_review",

                "recommendations": recommendations,

                "reason": (
                    "RAM-heavy processes identified "
                    "for manual review."
                )

            }

            print("\n===== RAM REPAIR RECOMMENDATIONS =====")

            if recommendations:

                for item in recommendations:

                    print("\nProcess:", item["process"])
                    print("PID:", item["pid"])
                    print("RAM Usage:", item["ram_usage"], "%")
                    print("Action:", item["recommendation"])

            else:

                print("No processes exceeded the recommendation threshold.")

        # ----------------------------------
        # HIGH CPU USAGE
        # ----------------------------------

        elif issue == "High CPU Usage":

            result = {

                "issue": issue,

                "status": "skipped",

                "action": "none",

                "reason": (
                    "Process investigation is required."
                )

            }

        # ----------------------------------
        # LOW DISK SPACE
        # ----------------------------------

        elif issue == "Low Disk Space":

            preview = preview_temp_cleanup()

            if preview.get("errors"):

                result = {
                    "issue": issue,
                    "status": "blocked",
                    "action": "none",
                    "reason": "Cleanup preview was incomplete: " + "; ".join(preview["errors"]),
                }

            elif preview["file_count"] == 0:

                result = {

                    "issue": issue,

                    "status": "skipped",

                    "action": "none",

                    "reason": "No eligible temporary files were found."

                }

            else:

                approval = input(
                    "\nDo you want to delete these eligible "
                    "temporary files? Type YES to continue: "
                )

                if approval.strip() == "YES":

                    cleanup_result = cleanup_temp_files(
                        confirm=True,
                        approval={
                            **build_approval_request("temp_cleanup"),
                            "approved": True,
                        },
                    )

                    verification = verify_disk_cleanup(cleanup_result)

                    if (
                        not verification["verified"]
                        or cleanup_result.get("status") == "not_verified"
                    ):
                        verification_status = "not_verified"
                    elif verification["improved"]:
                        verification_status = "improved"
                    else:
                        verification_status = "not_improved"

                    if verification["improved"]:
                        cleanup_reason = (
                            f"Deleted {cleanup_result['deleted_count']} files. "
                            f"Measured net free-space increase: "
                            f"{cleanup_result['recovered_mb']} MB."
                        )
                    elif cleanup_result.get("status") in {"blocked", "failed"}:
                        cleanup_reason = "; ".join(
                            cleanup_result.get("errors") or [
                                "Cleanup could not safely proceed."
                            ]
                        )
                    elif verification["verified"]:
                        cleanup_reason = (
                            f"Deleted {cleanup_result['deleted_count']} files, "
                            "but measured free space did not increase."
                        )
                    else:
                        cleanup_reason = (
                            "Cleanup ran, but actual reclaimed space could not be verified."
                        )

                    result = {

                        "issue": issue,

                        "status": cleanup_result["status"],

                        "action": "temp_cleanup",

                        "reason": cleanup_reason,

                        "verification": verification,

                        "verification_status": verification_status

                    }

                else:

                    result = {

                        "issue": issue,

                        "status": "cancelled",

                        "action": "none",

                        "reason": "User did not authorize cleanup."

                    }

        # ----------------------------------
        # UNSUPPORTED ISSUES
        # ----------------------------------

        else:

            result = {

                "issue": issue,

                "status": "unsupported",

                "action": "none",

                "reason": "No repair handler is available."

            }

        results.append(result)

        print("\nRepair Status:", result["status"])
        print("Reason:", result["reason"])

        if "verification" in result:

            print(
                "Verification:",
                result["verification_status"]
            )

            print(
                "Disk Usage Before:",
                result["verification"]["before"],
                "%"
            )

            print(
                "Disk Usage After:",
                result["verification"]["after"],
                "%"
            )

    return results



def execute_auto_repair(
    action,
    system_data,
    auto_heal_enabled=False,
    target_pid=None,
    target_process=None,
    approval=None,
    target_device=None,
):

    # Read-only mode: nothing may change the PC, even with a valid approval.
    from healing import read_only
    if read_only.read_only_enabled():
        return read_only.blocked_result(action)

    arguments = dict(action=action, system_data=system_data, auto_heal_enabled=auto_heal_enabled,
                     target_pid=target_pid, target_process=target_process, approval=approval,
                     target_device=target_device)
    if approval is None and auto_heal_enabled is not True:
        # Nothing can execute without approval; no lock is needed to say so.
        return _execute_auto_repair_checked(**arguments)
    # One repair at a time on this PC, across all AutoHeal windows.
    from healing.repair_lock import busy_result, machine_repair_lock
    with machine_repair_lock() as acquired:
        if not acquired:
            return busy_result(action)
        return _execute_auto_repair_checked(**arguments)


def _execute_auto_repair_checked(
    action,
    system_data,
    auto_heal_enabled=False,
    target_pid=None,
    target_process=None,
    approval=None,
    target_device=None,
):
    """The repair router (called by execute_auto_repair after the read-only and lock checks)."""

    # A composite network sequence cannot be authorized as one action. Each
    # concrete network repair must be separately approved below.
    if action == "network_heal":
        return {
            "status": "blocked",
            "action": action,
            "reason": "Composite network repair is disabled; approve one specific network action at a time.",
        }

    # Every registered repair (healing/repair_registry.py) needs exact approval.
    if action in REPAIR_CAPABILITIES and not approval_matches(
            approval, action, target_pid, target_process, target_device):
        return awaiting_approval_result(
            action, target_pid, target_process, target_device, approval=approval
        )

    # Approved: the Python safety gate still checks registry, config switches,
    # exact target, protected processes, administrator and remote session.
    gate = safety_gate.execution_preflight(
        action, target_pid=target_pid, target_process=target_process,
        target_device=target_device,
    )
    if gate is not None and not gate["passed"]:
        return safety_gate.blocked_result(gate, action)

    if action == "start_windows_service":
        if not target_process:
            return {
                "status": "blocked",
                "action": action,
                "reason": "Windows service repair target is missing.",
            }
        return os_service_healing.start_approved_service(
            target_process, approval=approval
        )

    if action == "rescan_windows_device":
        return os_device_healing.rescan_approved_device(
            target_device, approval=approval
        )

    # Extended Windows OS repairs (healing/os_extended_repairs.py): each healer
    # re-checks approval, config, admin, cooldown and a live precheck itself.
    if action in EXTENDED_OS_ACTIONS and action in REPAIR_CAPABILITIES:
        return run_extended_repair(
            action, target_process=target_process,
            target_device=target_device, approval=approval
        )

    # Efficiency Mode (EcoQoS): exact PID and name; the healer re-checks both.
    if action in {"enable_efficiency_mode", "disable_efficiency_mode"}:
        if target_pid is None or not target_process:
            return {"status": "blocked", "action": action,
                    "reason": "Efficiency Mode target is missing."}
        from healing import cpu_workload_healing
        if action == "enable_efficiency_mode":
            cpu_now = system_data.get("cpu", system_data.get("cpu_usage", 0))
            if not isinstance(cpu_now, (int, float)) or cpu_now <= CPU_HEAL_THRESHOLD:
                return {"status": "skipped", "action": action,
                        "reason": f"CPU usage has not exceeded {CPU_HEAL_THRESHOLD}%."}
            return cpu_workload_healing.enable_efficiency_mode(target_pid, target_process)
        return cpu_workload_healing.disable_efficiency_mode(target_pid, target_process)

    # Leak / runaway app recovery: exact PID and name; the healer re-reads the
    # sampled evidence, closes normally (never forced) and reopens the app.
    if action in {"restart_leaking_app", "restart_runaway_app"}:
        if target_pid is None or not target_process:
            return {"status": "blocked", "action": action,
                    "reason": "App recovery target is missing."}
        from healing import app_recovery
        healer = (app_recovery.restart_leaking_app if action == "restart_leaking_app"
                  else app_recovery.restart_runaway_app)
        return healer(target_pid, target_process)

    # High-CPU service restart: exact service name; the healer re-measures first.
    if action == "restart_high_cpu_service":
        if not target_process:
            return {"status": "blocked", "action": action,
                    "reason": "Service restart target is missing."}
        from healing import service_cpu_healing
        return service_cpu_healing.restart_high_cpu_service(target_process)

    # App cache cleanup (disk) and browser memory settings: bound to one known app/browser.
    if action == "clean_app_cache":
        from healing import app_cache_cleanup
        return app_cache_cleanup.clean_app_cache(target_device)
    if action in {"apply_browser_memory_settings", "undo_browser_memory_settings"}:
        from healing import browser_memory
        healer = (browser_memory.apply_browser_memory_settings
                  if action == "apply_browser_memory_settings"
                  else browser_memory.undo_browser_memory_settings)
        return healer(target_device)

    # Background apps / scheduled tasks: bound to one exact package or task;
    # each healer re-lists it and re-checks protection before changing anything.
    if action in {"disable_background_app", "allow_background_app"}:
        from healing import background_apps
        healer = (background_apps.disable_background_app if action == "disable_background_app"
                  else background_apps.allow_background_app)
        return healer(target_device)
    if action in {"disable_scheduled_task", "enable_scheduled_task"}:
        from healing import scheduled_tasks
        healer = (scheduled_tasks.disable_scheduled_task if action == "disable_scheduled_task"
                  else scheduled_tasks.enable_scheduled_task)
        return healer(target_device)

    # Startup apps: bound to one exact entry ID; the healer re-reads the entry.
    if action in {"disable_startup_app", "enable_startup_app"}:
        from healing import startup_apps
        healer = (startup_apps.disable_startup_app if action == "disable_startup_app"
                  else startup_apps.enable_startup_app)
        return healer(target_device)

    # Not Responding apps: exact PID and name; the healer re-checks the hung state.
    if action in {"close_not_responding_app", "end_not_responding_app"}:
        if target_pid is None or not target_process:
            return {"status": "blocked", "action": action,
                    "reason": "Not Responding app target is missing."}
        from healing import not_responding_healing
        healer = (not_responding_healing.close_not_responding_app
                  if action == "close_not_responding_app"
                  else not_responding_healing.end_not_responding_app)
        return healer(target_pid, target_process)

    # RAM healing
    if action == "close_approved_brave":

        if auto_heal_enabled is not True:
            return {
                "status": "blocked",
                "reason": "Automatic Brave recovery is disabled."
            }

        if system_data.get("ram", 0) <= RAM_HEAL_THRESHOLD:
            return {
                "status": "skipped",
                "reason": f"RAM usage has not exceeded {RAM_HEAL_THRESHOLD}%."
            }

        return close_approved_brave(system_data)

    # RAM healing for other approved applications
    if action == "close_approved_app":

        if system_data.get("ram", 0) <= RAM_HEAL_THRESHOLD:
            return {
                "status": "skipped",
                "reason": f"RAM usage has not exceeded {RAM_HEAL_THRESHOLD}%."
            }

        if target_pid is None or not target_process:
            return {
                "status": "blocked",
                "reason": "RAM repair target is missing."
            }

        return close_approved_app(
            target_pid,
            target_process,
            system_data
        )

    # RAM healing: restart an approved application
    if action == "restart_approved_app":

        if system_data.get("ram", 0) <= RAM_HEAL_THRESHOLD:
            return {
                "status": "skipped",
                "reason": f"RAM usage has not exceeded {RAM_HEAL_THRESHOLD}%."
            }

        if target_pid is None or not target_process:
            return {
                "status": "blocked",
                "reason": "RAM repair target is missing."
            }

        return restart_approved_app(
            target_pid,
            target_process,
            system_data
        )

    # Execute exactly one AI-selected network action from the fixed allowlist.
    if action in actions_for_domains("network"):
        if action == "reconnect_wifi":
            # The approval is bound to this exact Wi-Fi network.
            return execute_network_repair_action(
                action, approval=approval, target_network=target_device
            )
        return execute_network_repair_action(action, approval=approval)

    # CPU healing
    if action == "reduce_process_priority":

        if system_data.get(
        "cpu",
        system_data.get("cpu_usage", 0)
    ) <= CPU_HEAL_THRESHOLD:
            return {
                "status": "skipped",
                "reason": f"CPU usage has not exceeded {CPU_HEAL_THRESHOLD}%."
            }

        if target_pid is None or not target_process:
            return {
                "status": "blocked",
                "reason": "CPU repair target is missing."
            }

        return reduce_process_priority(
            target_pid,
            target_process
        )

    # Disk healing — approval required
    if action == "temp_cleanup":
        preview = preview_temp_cleanup()
        if preview.get("errors"):
            return {
                "status": "blocked",
                "action": action,
                "reason": "Cleanup preview was incomplete; no files were removed.",
                "errors": preview["errors"],
            }
        if not preview.get("file_count"):
            return {"status": "skipped", "action": action,
                    "reason": "No eligible temporary files were found."}
        return cleanup_temp_files(confirm=True, approval=approval)

    return {
        "status": "blocked",
        "reason": "Unsupported repair action."
    }
# RAM after a repair is read several times and the median is used, so one
# momentary reading cannot make a repair look fixed or failed.
RAM_VERIFY_SAMPLES = 3
RAM_VERIFY_INTERVAL_SECONDS = 0.5


def _settled_ram_percent():
    readings = []
    for index in range(RAM_VERIFY_SAMPLES):
        if index:
            time.sleep(RAM_VERIFY_INTERVAL_SECONDS)
        readings.append(psutil.virtual_memory().percent)
    return statistics.median(readings), readings


def verify_auto_repair(before_ram):

    after_ram, samples = _settled_ram_percent()
    improvement = before_ram - after_ram

    if improvement >= 2:
        return {
            "status": "verified",
            "ram_before": before_ram,
            "ram_after": after_ram,
            "ram_after_samples": samples,
            "improvement": round(improvement, 2),
            "message": "RAM usage decreased successfully."
        }

    return {
        "status": "not_verified",
        "ram_before": before_ram,
        "ram_after": after_ram,
        "ram_after_samples": samples,
        "improvement": round(improvement, 2),
        "message": "Repair did not produce a measurable RAM improvement."
    }

def close_approved_brave(system_data):

    # Only allow this repair above the RAM heal threshold (config.py).
    ram_usage = system_data.get("ram", 0)

    if ram_usage <= RAM_HEAL_THRESHOLD:
        return {
            "status": "skipped",
            "reason": f"RAM usage has not exceeded {RAM_HEAL_THRESHOLD}%."
        }

    # Find Brave processes only.
    brave_pids = {
        process.info["pid"]
        for process in psutil.process_iter(["pid", "name"])
        if (process.info["name"] or "").lower() == "brave.exe"
    }

    if not brave_pids:
        return {
            "status": "skipped",
            "reason": "No Brave processes found."
        }

    # Find visible Brave windows.
    user32 = ctypes.windll.user32
    windows = []

    EnumWindowsProc = ctypes.WINFUNCTYPE(
        ctypes.c_bool,
        ctypes.c_void_p,
        ctypes.c_void_p
    )

    def collect_windows(hwnd, _):
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(
            hwnd,
            ctypes.byref(pid)
        )

        if pid.value in brave_pids and user32.IsWindowVisible(hwnd):
            windows.append(hwnd)

        return True

    callback = EnumWindowsProc(collect_windows)
    user32.EnumWindows(callback, 0)

    if not windows:
        return {
            "status": "skipped",
            "reason": "No visible Brave windows found. No process was force-terminated."
        }

    # Record RAM before attempting recovery.
    before_ram = psutil.virtual_memory().percent

    # Request normal window closure. Do not force-kill processes.
    for hwnd in windows:
        result = user32.PostMessageW(hwnd, 0x0010, 0, 0)

        print(
            f"Close request sent to window {hwnd}. "
            f"Windows API result: {result}"
        )

    # Give Brave time to close normally.
    time.sleep(5)

    remaining_windows = [
        hwnd for hwnd in windows
        if user32.IsWindow(hwnd)
    ]

    after_ram = psutil.virtual_memory().percent

    verification = verify_auto_repair(before_ram)

    return {
        "status": (
            "completed"
            if not remaining_windows and verification["status"] == "verified"
            else "partial"
        ),
        "action": "close_approved_brave",
        "pids": sorted(brave_pids),
        "closed_successfully": not remaining_windows,
        "windows_requested": len(windows),
        "windows_remaining": len(remaining_windows),
        "ram_before": verification["ram_before"],
        "ram_after": verification["ram_after"],
        "verification": verification,
        "message": (
            "Brave windows closed and RAM improvement verified."
            if not remaining_windows and verification["status"] == "verified"
            else "Repair attempted, but successful recovery was not fully verified."
        )
    }
# Seconds used to measure CPU usage before and after a priority change
CPU_MEASURE_SECONDS = 2

# A CPU change of at least this many points counts as significant
CPU_CHANGE_POINTS = 2


def measure_cpu(process, seconds=CPU_MEASURE_SECONDS):
    """
    Measure CPU usage of one process and of the whole system over the
    SAME time window. Returns (process_cpu, system_cpu), or (None, None)
    if the process disappeared or cannot be read.

    Process CPU follows psutil: 100% = one full CPU core, so it can be
    higher than 100% on multi-core PCs.
    """

    try:
        process.cpu_percent(None)
        system_cpu = psutil.cpu_percent(interval=seconds)
        process_cpu = process.cpu_percent(None)

        return round(process_cpu, 1), round(system_cpu, 1)

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None, None


def build_cpu_verification(
    process_before,
    process_after,
    system_before,
    system_after
):
    """
    Compare CPU before and after a priority change.
    Lowering priority does not always lower CPU usage, so this reports
    exactly what was measured.
    """

    if None in (process_before, process_after, system_before, system_after):
        return {
            "status": "not_measured",
            "message": "CPU could not be measured (process may have exited)."
        }

    process_change = round(process_before - process_after, 1)
    system_change = round(system_before - system_after, 1)

    process_better = process_change >= CPU_CHANGE_POINTS
    process_worse = process_change <= -CPU_CHANGE_POINTS
    system_better = system_change >= CPU_CHANGE_POINTS
    system_worse = system_change <= -CPU_CHANGE_POINTS

    if process_better and system_better:
        status = "both_improved"
        message = "Both the process CPU and the total system CPU decreased."

    elif (process_better and system_worse) or (system_better and process_worse):
        status = "mixed_result"
        message = "One CPU value improved but the other got worse."

    elif process_better:
        status = "process_improved"
        message = "Target process CPU decreased significantly."

    elif system_better:
        status = "system_improved"
        message = "Total system CPU decreased significantly."

    elif process_worse or system_worse:
        status = "worsened"
        message = "CPU usage increased after the priority change."

    else:
        status = "no_significant_change"
        message = (
            "CPU usage did not change noticeably. Lowering priority only "
            "lets other programs run first; it does not reduce the "
            "process's work."
        )

    return {
        "status": status,
        "process_cpu_change": process_change,
        "system_cpu_change": system_change,
        "message": message
    }


def reduce_process_priority(pid, expected_name):

    protected_processes = PROTECTED_PROCESSES

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return {
            "status": "blocked",
            "action": "reduce_process_priority",
            "reason": "Invalid process ID; a positive integer PID is required.",
        }

    if not isinstance(expected_name, str) or not expected_name.strip():
        return {
            "status": "blocked",
            "action": "reduce_process_priority",
            "reason": "Invalid process name; a verified process name is required.",
        }

    try:
        if pid == os.getpid():
            return {
                "status": "blocked",
                "reason": "AutoHeal cannot modify its own process priority."
            }

        try:
            process = psutil.Process(pid)
        except (ValueError, OverflowError):
            return {
                "status": "blocked",
                "action": "reduce_process_priority",
                "reason": "The process ID is invalid or no longer refers to a process.",
            }

        actual_name = process.name()

        if actual_name.lower() != expected_name.lower():
            return {
                "status": "blocked",
                "reason": "Process name does not match the investigation result."
            }

        if actual_name.lower() in protected_processes or pid <= 4:
            return {
                "status": "blocked",
                "reason": "Protected Windows process."
            }

        target_priority = psutil.BELOW_NORMAL_PRIORITY_CLASS
        old_priority = process.nice()

        idle_priority = getattr(psutil, "IDLE_PRIORITY_CLASS", None)
        if old_priority == target_priority or (
            idle_priority is not None and old_priority == idle_priority
        ):
            already_message = (
                "Process was already at BELOW_NORMAL priority; no change was made."
                if old_priority == target_priority
                else "Process was already at the lower IDLE priority; no change was made."
            )
            return {
                "status": "already_at_target",
                "pid": pid,
                "process": actual_name,
                "old_priority": str(old_priority),
                "new_priority": str(old_priority),
                "priority_changed": False,
                "priority_change_verified": True,
                "action": "Already at target priority — no change required.",
                "message": already_message
            }

        # CPU usage BEFORE the change
        process_cpu_before, system_cpu_before = measure_cpu(process)

        try:
            process.nice(target_priority)
        except psutil.Error as error:
            try:
                observed_priority = process.nice()
            except psutil.Error:
                observed_priority = None
            return {
                "status": "failed", "pid": pid, "process": actual_name,
                "old_priority": str(old_priority),
                "new_priority": str(observed_priority) if observed_priority is not None else None,
                "priority_changed": False, "priority_change_verified": False,
                "action": "reduce_process_priority",
                "reason": f"Priority change failed: {error}"
                + (f" Actual priority after the failed request: {observed_priority}."
                   if observed_priority is not None else " Actual priority could not be read back.")
            }

        # Verify by reading the process priority back after setting it.
        try:
            new_priority = process.nice()
        except psutil.Error as error:
            return {
                "status": "unverified", "pid": pid, "process": actual_name,
                "old_priority": str(old_priority), "new_priority": None,
                "priority_changed": None, "priority_change_verified": None,
                "action": "reduce_process_priority",
                "reason": f"Priority was set, but its new value could not be verified: {error}"
            }

        if new_priority != target_priority:
            return {
                "status": "failed", "pid": pid, "process": actual_name,
                "old_priority": str(old_priority), "new_priority": str(new_priority),
                "priority_changed": new_priority != old_priority,
                "priority_change_verified": False,
                "action": "reduce_process_priority",
                "reason": "Priority change did not reach the requested BELOW_NORMAL value."
            }

        # CPU usage AFTER the change
        process_cpu_after, system_cpu_after = measure_cpu(process)

        return {
            "status": "completed",
            "pid": pid,
            "process": actual_name,
            "old_priority": str(old_priority),
            "new_priority": str(new_priority),
            "priority_changed": new_priority != old_priority,
            "priority_change_verified": True,
            "action": "reduce_process_priority",
            "process_cpu_before": process_cpu_before,
            "process_cpu_after": process_cpu_after,
            "system_cpu_before": system_cpu_before,
            "system_cpu_after": system_cpu_after,
            "cpu_cores": psutil.cpu_count(),
            "cpu_verification": build_cpu_verification(
                process_cpu_before,
                process_cpu_after,
                system_cpu_before,
                system_cpu_after
            ),
            "message": "Process priority successfully changed to BELOW_NORMAL and verified."
        }

    except psutil.NoSuchProcess as error:
        return {
            "status": "stale_target",
            "action": "reduce_process_priority",
            "pid": pid,
            "reason": f"The target process exited before the repair completed: {error}",
        }
    except psutil.AccessDenied as error:
        return {
            "status": "unverified",
            "action": "reduce_process_priority",
            "pid": pid,
            "reason": f"Permission was denied while checking or changing process priority: {error}",
        }
    except psutil.Error as error:
        return {
            "status": "unverified",
            "action": "reduce_process_priority",
            "pid": pid,
            "reason": str(error)
        }


def close_approved_app(pid, expected_name, system_data):
    """
    Gracefully close ALL visible windows of an approved application.
    Same method as close_approved_brave: a normal window-close request,
    no force-termination. Only apps listed in APPROVED_CLOSE_APPS
    (config.py) are allowed.
    """

    ram_usage = system_data.get("ram", system_data.get("ram_usage", 0))

    if ram_usage <= RAM_HEAL_THRESHOLD:
        return {
            "status": "skipped",
            "reason": f"RAM usage has not exceeded {RAM_HEAL_THRESHOLD}%."
        }

    target_name = (expected_name or "").lower()

    # Safety checks (also enforced earlier in the decision step)
    if target_name not in {name.lower() for name in APPROVED_CLOSE_APPS}:
        return {
            "status": "blocked",
            "reason": f"{expected_name} is not in the approved close list."
        }

    if target_name in PROTECTED_PROCESSES:
        return {
            "status": "blocked",
            "reason": "Protected Windows process."
        }

    if pid <= 4 or pid == os.getpid():
        return {
            "status": "blocked",
            "reason": "This process cannot be closed by AutoHeal."
        }

    try:
        actual_name = psutil.Process(pid).name()

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return {
            "status": "skipped",
            "reason": "The target process is no longer running."
        }

    if actual_name.lower() != target_name:
        return {
            "status": "blocked",
            "reason": "Process name does not match the investigation result."
        }

    if autoheal_runs_inside(target_name):
        return {
            "status": "blocked",
            "reason": f"AutoHeal is running inside {actual_name}; closing it would stop AutoHeal."
        }

    # All processes of this application (apps often use several).
    app_pids = {
        process.info["pid"]
        for process in psutil.process_iter(["pid", "name"])
        if (process.info["name"] or "").lower() == target_name
        and process.info["pid"] != os.getpid()
    }

    # Find visible windows of this application.
    user32 = ctypes.windll.user32
    windows = []

    EnumWindowsProc = ctypes.WINFUNCTYPE(
        ctypes.c_bool,
        ctypes.c_void_p,
        ctypes.c_void_p
    )

    def collect_windows(hwnd, _):
        window_pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(
            hwnd,
            ctypes.byref(window_pid)
        )

        if window_pid.value in app_pids and user32.IsWindowVisible(hwnd):
            windows.append(hwnd)

        return True

    callback = EnumWindowsProc(collect_windows)
    user32.EnumWindows(callback, 0)

    if not windows:
        return {
            "status": "skipped",
            "reason": f"No visible {actual_name} windows found. No process was force-terminated."
        }

    before_ram = psutil.virtual_memory().percent

    # Request normal window closure. Do not force-kill processes.
    for hwnd in windows:
        result = user32.PostMessageW(hwnd, 0x0010, 0, 0)

        print(
            f"Close request sent to {actual_name} window {hwnd}. "
            f"Windows API result: {result}"
        )

    # Give the application time to close normally.
    time.sleep(5)

    remaining_windows = [
        hwnd for hwnd in windows
        if user32.IsWindow(hwnd)
    ]

    verification = verify_auto_repair(before_ram)

    closed_ok = (
        not remaining_windows and verification["status"] == "verified"
    )

    return {
        "status": "completed" if closed_ok else "partial",
        "action": "close_approved_app",
        "process": actual_name,
        "windows_requested": len(windows),
        "windows_remaining": len(remaining_windows),
        "pids": sorted(app_pids),
        "closed_successfully": not remaining_windows,
        "ram_before": verification["ram_before"],
        "ram_after": verification["ram_after"],
        "verification": verification,
        "message": (
            f"{actual_name} windows closed and RAM improvement verified."
            if closed_ok
            else "Repair attempted, but successful recovery was not fully verified."
        )
    }


# ==========================================
# RESTART AN APPROVED APPLICATION
# ==========================================

def get_app_pids(target_name):
    """PIDs of all running processes with this name (never AutoHeal itself)."""

    return {
        process.info["pid"]
        for process in psutil.process_iter(["pid", "name"])
        if (process.info["name"] or "").lower() == target_name
        and process.info["pid"] != os.getpid()
    }


def autoheal_runs_inside(target_name):
    """
    True if AutoHeal was started from inside this application
    (for example from its built-in terminal). Closing that app would
    also stop AutoHeal.
    """

    try:
        for parent in psutil.Process(os.getpid()).parents():
            if (parent.name() or "").lower() == target_name:
                return True

    except Exception:
        pass

    return False


def find_launch_path(target_name, configured_path):
    """
    Decide which program file to start again.
    Returns (path, problem). Exactly one of them is None.
    """

    if configured_path:

        if os.path.isfile(configured_path):
            return configured_path, None

        return None, "the configured launch path does not exist"

    app_processes = [
        process.info
        for process in psutil.process_iter(
            ["pid", "name", "ppid", "create_time", "exe"]
        )
        if (process.info["name"] or "").lower() == target_name
    ]

    if not app_processes:
        return None, "the application is not running"

    # The main process is the one whose parent is not the same app.
    app_pids = {info["pid"] for info in app_processes}

    main_candidates = [
        info for info in app_processes
        if info.get("ppid") not in app_pids
    ] or app_processes

    main_process = min(
        main_candidates,
        key=lambda info: info.get("create_time") or 0
    )

    exe_path = main_process.get("exe")

    if not exe_path:
        return None, "its program path could not be read (access denied)"

    if "\\windowsapps\\" in exe_path.lower():
        return None, (
            "it is a Microsoft Store app and cannot be started from its "
            "file path (set \"launch\" in RESTART_APPS)"
        )

    if not os.path.isfile(exe_path):
        return None, "its program file was not found"

    return exe_path, None


def restart_approved_app(pid, expected_name, system_data):
    """
    Close an approved application normally, wait until it has exited,
    then start it again. Nothing is closed unless AutoHeal already knows
    how to start the app again.
    """

    ram_usage = system_data.get("ram", system_data.get("ram_usage", 0))

    if ram_usage <= RAM_HEAL_THRESHOLD:
        return {
            "status": "skipped",
            "reason": f"RAM usage has not exceeded {RAM_HEAL_THRESHOLD}%."
        }

    target_name = (expected_name or "").lower()

    restart_settings = {
        name.lower(): settings for name, settings in RESTART_APPS.items()
    }.get(target_name)

    # ---- safety checks (also enforced in the decision step) ----
    if restart_settings is None:
        return {
            "status": "blocked",
            "reason": f"{expected_name} is not in RESTART_APPS."
        }

    if target_name not in {name.lower() for name in APPROVED_CLOSE_APPS}:
        return {
            "status": "blocked",
            "reason": f"{expected_name} is not in the approved close list."
        }

    if target_name in PROTECTED_PROCESSES:
        return {
            "status": "blocked",
            "reason": "Protected Windows process."
        }

    if pid <= 4 or pid == os.getpid():
        return {
            "status": "blocked",
            "reason": "This process cannot be restarted by AutoHeal."
        }

    try:
        actual_name = psutil.Process(pid).name()

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return {
            "status": "skipped",
            "reason": "The target process is no longer running."
        }

    if actual_name.lower() != target_name:
        return {
            "status": "blocked",
            "reason": "Process name does not match the investigation result."
        }

    if autoheal_runs_inside(target_name):
        return {
            "status": "blocked",
            "reason": f"AutoHeal is running inside {actual_name}; restarting it would stop AutoHeal."
        }

    # ---- find out how to start the app BEFORE closing anything ----
    launch_path, problem = find_launch_path(
        target_name,
        restart_settings.get("launch")
    )

    if not launch_path:
        return {
            "status": "skipped",
            "action": "restart_approved_app",
            "process": actual_name,
            "pids": [pid],
            "restarted": False,
            "closed_successfully": None,
            "reason": f"Restart skipped because {problem}. The app was not closed."
        }

    ram_before = psutil.virtual_memory().percent

    # ---- step 1: normal close request ----
    close_result = close_approved_app(pid, expected_name, system_data)

    if close_result.get("status") in ("blocked", "failed"):
        return {
            "status": close_result["status"],
            "action": "restart_approved_app",
            "process": actual_name,
            "pids": sorted(remaining),
            "restarted": False,
            "closed_successfully": False,
            "reason": close_result.get("reason", "The app could not be closed.")
        }

    # ---- step 2: wait until every process of the app has exited ----
    remaining = get_app_pids(target_name)
    waited = 0

    while remaining and waited < RESTART_EXIT_WAIT_SECONDS:
        time.sleep(1)
        waited += 1
        remaining = get_app_pids(target_name)

    forced = False

    if remaining and restart_settings.get("force"):

        forced = True

        for remaining_pid in remaining:
            try:
                psutil.Process(remaining_pid).terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        time.sleep(2)
        remaining = get_app_pids(target_name)

        for remaining_pid in remaining:
            try:
                psutil.Process(remaining_pid).kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        time.sleep(1)
        remaining = get_app_pids(target_name)

    if remaining:
        return {
            "status": "partial",
            "action": "restart_approved_app",
            "process": actual_name,
            "pids": [pid],
            "restarted": False,
            "closed_successfully": True,
            "forced": forced,
            "processes_remaining": len(remaining),
            "reason": (
                f"{actual_name} is still running after the close request "
                "(it may be minimized to the tray), so it was not relaunched. "
                "Set \"force\": True for this app in RESTART_APPS only if "
                "ending it abruptly is acceptable."
            )
        }

    ram_after_close = psutil.virtual_memory().percent

    # ---- step 3: start the app again ----
    try:
        subprocess.Popen(
            [launch_path],
            cwd=os.path.dirname(launch_path) or None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=0x00000008 | 0x00000200
        )

    except (OSError, ValueError) as error:
        return {
            "status": "failed",
            "action": "restart_approved_app",
            "process": actual_name,
            "restarted": False,
            "forced": forced,
            "ram_before": ram_before,
            "ram_after_close": ram_after_close,
            "reason": (
                f"{actual_name} was closed but could not be started again: "
                f"{str(error)[:200]}"
            )
        }

    time.sleep(RESTART_SETTLE_SECONDS)

    restarted = bool(get_app_pids(target_name))
    verification = verify_auto_repair(ram_before)

    completed = restarted and verification["status"] == "verified"

    if completed:
        message = f"{actual_name} was restarted and RAM improvement verified."

    elif restarted:
        message = (
            f"{actual_name} was restarted, but RAM did not improve enough "
            "to be verified."
        )

    else:
        message = (
            f"{actual_name} was closed and a relaunch was requested, but no "
            "running process was found afterwards."
        )

    return {
        "status": "completed" if completed else "partial",
        "action": "restart_approved_app",
        "process": actual_name,
        "pids": sorted(get_app_pids(target_name)),
        "restarted": restarted,
        "closed_successfully": not bool(get_app_pids(target_name)) or restarted,
        "forced": forced,
        "launch_path": launch_path,
        "ram_before": ram_before,
        "ram_after_close": ram_after_close,
        "ram_after": verification["ram_after"],
        "verification": verification,
        "message": message
    }
