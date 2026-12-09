"""Opt-in, bounded live CPU-priority test for Windows.

Run interactively from the project root with: py manual_live_cpu_priority.py
This script is intentionally not run by the project test suite.
"""

import json
import subprocess
import sys
import time

import psutil

from config import CPU_HEAL_THRESHOLD
from healing.auto_repair import execute_auto_repair
from healing.repair_approval import build_approval_request


WORKLOAD_SECONDS = 30
MINIMUM_PROCESS_CPU = 30


def main():
    confirmation = input(
        "This starts a temporary 30-second CPU workload and may lower its "
        "priority. Type RUN_CPU_PRIORITY_TEST to continue: "
    ).strip()
    if confirmation != "RUN_CPU_PRIORITY_TEST":
        print("Cancelled. No test process was started.")
        return

    worker = None
    target = None
    original_priority = None

    try:
        workload = (
            f"import time; deadline=time.monotonic()+{WORKLOAD_SECONDS}; "
            "exec('while time.monotonic() < deadline: pass')"
        )
        worker = subprocess.Popen(
            [sys.executable, "-c", workload],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        target = psutil.Process(worker.pid)
        process_name = target.name()
        original_priority = target.nice()

        # Measure this exact process so a wrong or idle target is not changed.
        target.cpu_percent(interval=None)
        time.sleep(1)
        measured_process_cpu = target.cpu_percent(interval=None)

        print(f"Temporary target: {process_name}, PID {worker.pid}")
        print(f"Measured process CPU: {measured_process_cpu}%")
        print(f"Original priority: {original_priority}")

        if process_name.lower() != "python.exe":
            raise RuntimeError(f"Unexpected process name: {process_name}")
        if measured_process_cpu < MINIMUM_PROCESS_CPU:
            raise RuntimeError(
                "The temporary process did not show enough CPU activity; "
                "no repair was attempted."
            )

        target_confirmation = input(
            f"Confirm this exact process, PID {worker.pid} ({process_name}). "
            "Type APPROVE_THIS_PROCESS to continue: "
        ).strip()
        if target_confirmation != "APPROVE_THIS_PROCESS":
            print("Cancelled. The original priority will be retained.")
            return

        approval = build_approval_request(
            "reduce_process_priority",
            target_pid=worker.pid,
            target_process=process_name,
        )
        approval["approved"] = True

        # This value satisfies the dispatcher's configured CPU threshold. The
        # separate per-process measurement above confirms the test workload.
        result = execute_auto_repair(
            action="reduce_process_priority",
            system_data={"cpu": CPU_HEAL_THRESHOLD + 1},
            target_pid=worker.pid,
            target_process=process_name,
            approval=approval,
        )

        print("Repair result:")
        print(json.dumps(result, indent=2, default=str))

    finally:
        if target is not None and original_priority is not None:
            try:
                if target.is_running():
                    target.nice(original_priority)
                    restored_priority = target.nice()
                    if restored_priority == original_priority:
                        print(
                            f"Restored PID {target.pid} to its original "
                            f"priority ({original_priority})."
                        )
                    else:
                        print(
                            f"Priority restoration could not be verified for "
                            f"PID {target.pid}: expected {original_priority}, "
                            f"observed {restored_priority}."
                        )
            except (psutil.NoSuchProcess, psutil.AccessDenied) as error:
                print(f"Could not restore priority automatically: {error}")
                print(
                    "If the process is still running, restore it with: "
                    f"py -c \"import psutil; "
                    f"psutil.Process({worker.pid}).nice({original_priority})\""
                )


if __name__ == "__main__":
    main()
