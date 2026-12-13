"""Read-only mode: AutoHeal may observe, diagnose and suggest, but never change the PC.

Read-only mode is ON when ANY of these is true (an "on" source can never be
switched off by another one, so a shared copy cannot be unlocked by accident):

- ``READ_ONLY_MODE = True`` in ``config.py``
- the environment variable ``AUTOHEAL_READ_ONLY`` is 1 / true / yes / on
- a file named ``READ_ONLY`` exists in the project folder (the portable
  package builder adds it, so a copy given to another PC is always read-only)

The repair entry points (``execute_auto_repair``, ``execute_network_repair_action``
and ``dispatch_approved_repair``) call ``read_only_enabled()`` first and return
``blocked_result()`` without touching the system. AutoHeal still writes its own
files (history, telemetry, samples) inside its own folder.
"""

import os
from pathlib import Path

import config


ENV_VAR = "AUTOHEAL_READ_ONLY"
MARKER_FILE = Path(__file__).resolve().parents[1] / "READ_ONLY"
REASON = "AutoHeal is in read-only mode; no change was made to this PC."
_TRUE_VALUES = {"1", "true", "yes", "on"}


def read_only_enabled():
    """True when any read-only source is on. Never raises; errors mean read-only."""
    try:
        if getattr(config, "READ_ONLY_MODE", False) is True:
            return True
        if os.environ.get(ENV_VAR, "").strip().lower() in _TRUE_VALUES:
            return True
        return MARKER_FILE.exists()
    except Exception:
        return True


def blocked_result(action):
    """The result every repair entry point returns while read-only mode is on."""
    return {
        "status": "blocked",
        "action": action,
        "execution_attempted": False,
        "attempted": False,
        "read_only": True,
        "reason": REASON,
    }
