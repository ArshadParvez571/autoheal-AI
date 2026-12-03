"""Small timing wrapper for synchronous, approval-gated repair stages."""
from __future__ import annotations

import logging
import subprocess
import time


def run_timed_stage(stage, operation, *, progress=None, logger=None, clock=None):
    """Run an operation while logging its running and measured completion state.

    This deliberately does not impose a timeout: callers may wrap only commands
    with a domain-appropriate timeout, and legitimate monitoring can take time.
    """
    logger = logger or logging.getLogger("autoheal.repair")
    clock = clock or time.perf_counter
    started = clock()
    logger.info("repair_stage_started stage=%s state=running", stage, extra={"repair_stage": {
        "stage": stage, "state": "running",
    }})
    if progress:
        progress(stage, "running")
    try:
        result = operation()
    except Exception as error:
        elapsed = max(0.0, clock() - started)
        logger.exception("repair_stage_failed stage=%s state=failed duration_seconds=%.3f error_type=%s",
                         stage, elapsed, type(error).__name__, extra={"repair_stage": {
            "stage": stage, "state": "failed", "duration_seconds": round(elapsed, 3),
            "error_type": type(error).__name__,
            "timed_out": isinstance(error, (TimeoutError, subprocess.TimeoutExpired)),
        }})
        if progress:
            progress(stage, "failed")
        raise
    elapsed = max(0.0, clock() - started)
    logger.info("repair_stage_completed stage=%s state=completed duration_seconds=%.3f",
                stage, elapsed, extra={"repair_stage": {
        "stage": stage, "state": "completed", "duration_seconds": round(elapsed, 3),
    }})
    if progress:
        progress(stage, "completed")
    return result
