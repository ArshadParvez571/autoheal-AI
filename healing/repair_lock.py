"""One repair at a time on this PC, across every AutoHeal window.

The dashboard's own lock only covers its process. A normal and an administrator
AutoHeal window (or two copies) can run on the same PC, so approved repairs also
take an OS file lock in the user's temp folder. If the lock cannot be taken -
another window is repairing, or the lock file is unusable - the repair is not
run (fail closed) and the user is told why.
"""

import os
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

try:
    import msvcrt
except ImportError:                      # not Windows: AutoHeal repairs are Windows-only
    msvcrt = None


LOCK_PATH = Path(tempfile.gettempdir()) / "autoheal_repair.lock"
BUSY_REASON = ("Another AutoHeal repair is running on this PC (possibly in another AutoHeal "
               "window). Nothing was changed; try again when it has finished.")

_thread_lock = threading.RLock()
_depth = 0
_handle = None


def _acquire_file():
    if msvcrt is None:
        return None
    handle = open(LOCK_PATH, "a+b")
    try:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        handle.close()
        raise
    return handle


def _release_file(handle):
    if handle is None:
        return
    try:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    except OSError:
        pass
    finally:
        handle.close()


@contextmanager
def machine_repair_lock():
    """Yield True when this caller may repair now, False when it must not.

    Re-entrant in the same thread (a repair may call another repair step).
    """
    global _depth, _handle
    if not _thread_lock.acquire(blocking=False):
        yield False
        return
    try:
        if _depth == 0:
            try:
                _handle = _acquire_file()
            except OSError:
                yield False
                return
        _depth += 1
        try:
            yield True
        finally:
            _depth -= 1
            if _depth == 0:
                handle, _handle = _handle, None
                _release_file(handle)
    finally:
        _thread_lock.release()


def busy_result(action):
    return {"status": "blocked", "action": action, "execution_attempted": False,
            "attempted": False, "repair_lock_busy": True, "reason": BUSY_REASON}
