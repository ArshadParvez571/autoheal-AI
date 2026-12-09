"""Failure memory for service starts outside the built-in list.

When AutoHeal fails to start a service, or the service does not stay running,
that service is not offered for another AI-evaluated start for
``config.SERVICE_START_FAILURE_MEMORY_HOURS`` (default 24): it goes to manual
review instead. Stored in ``logs/service_start_failures.json`` (not in Git).

This module only records and reads a small JSON file; it never touches services.
"""

import json
import os
import threading
import time
from pathlib import Path

MEMORY_PATH = Path(__file__).resolve().parent.parent / "logs" / "service_start_failures.json"
DEFAULT_HOURS = 24
_MAX_ENTRIES = 500
_LOCK = threading.Lock()


def _hours():
    try:
        import config
        value = float(getattr(config, "SERVICE_START_FAILURE_MEMORY_HOURS", DEFAULT_HOURS))
    except Exception:
        value = DEFAULT_HOURS
    return min(max(value, 1.0), 24.0 * 30)


def memory_window_hours():
    """How long a failed start keeps a service on manual review (hours, clamped)."""
    return _hours()


def _load(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def record_start_failure(service_name, reason, *, now=None, path=None):
    """Remember one failed or unstable start. Never raises (recording must not break a repair)."""
    if not isinstance(service_name, str) or not service_name.strip():
        return False
    path = Path(path or MEMORY_PATH)
    try:
        with _LOCK:
            data = _load(path)
            data[service_name.strip().casefold()] = {
                "service_name": service_name.strip(),
                "failed_at": float(now if now is not None else time.time()),
                "reason": str(reason or "")[:300],
            }
            if len(data) > _MAX_ENTRIES:
                newest = sorted(data.items(), key=lambda item: item[1].get("failed_at", 0))[-_MAX_ENTRIES:]
                data = dict(newest)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(temporary, path)
        return True
    except OSError:
        return False


def recent_start_failures(*, now=None, path=None):
    """Casefolded names with a failed or unstable start inside the memory window."""
    current = time.time() if now is None else now
    window = _hours() * 3600
    names = set()
    for key, entry in _load(path or MEMORY_PATH).items():
        try:
            failed_at = float((entry or {}).get("failed_at"))
        except (TypeError, ValueError, AttributeError):
            continue
        if 0 <= current - failed_at < window:
            names.add(str(key).casefold())
    return names


def start_failure_details(service_name, *, now=None, path=None):
    """The remembered failure for one service, or None when outside the window."""
    if not isinstance(service_name, str):
        return None
    if service_name.casefold() not in recent_start_failures(now=now, path=path):
        return None
    return _load(path or MEMORY_PATH).get(service_name.casefold())
