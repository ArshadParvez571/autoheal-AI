"""Process-local cooldowns for OS recovery proposals."""

import time


COOLDOWN_SECONDS = 15 * 60
_RECORDED = {}


def _key(action, target):
    return str(action), str(target or "").casefold()


def active(action, target, now=None):
    current = time.monotonic() if now is None else now
    recorded = _RECORDED.get(_key(action, target))
    return recorded is not None and current - recorded < COOLDOWN_SECONDS


def record(action, target, now=None):
    _RECORDED[_key(action, target)] = time.monotonic() if now is None else now


def clear():
    """Clear process-local cooldown state, primarily for isolated tests."""
    _RECORDED.clear()
