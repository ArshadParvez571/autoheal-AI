"""Fixed-argument Windows commands for the OS healers.

Only executables in ``ALLOWED_EXECUTABLES`` can run, always as an argument list
(never a shell string), always with a timeout and no console window. Targets
that reach a command (service names, device instance IDs, drive letters) must
first pass the strict validators below. Nothing here accepts AI text.
"""

import os
import platform
import re
import subprocess


CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

ALLOWED_EXECUTABLES = frozenset({
    "sc.exe", "dism.exe", "sfc.exe", "pnputil.exe", "powershell.exe", "netsh.exe",
    "winmgmt.exe",
})

SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# PnP instance IDs: bus\\ids\\instance, letters, digits and a few separators only.
INSTANCE_ID_RE = re.compile(r"^[A-Za-z0-9_&.{}\-#\\]{3,200}$")
DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:$")


class CommandRejected(ValueError):
    """The command is not on the fixed allowlist or is malformed."""


def system_root():
    return os.environ.get("SystemRoot") or r"C:\Windows"


def is_administrator():
    """True only on Windows with an elevated token. Never changes state."""
    if platform.system().lower() != "windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def valid_service_name(value):
    return isinstance(value, str) and bool(SERVICE_NAME_RE.match(value))


def valid_instance_id(value):
    return isinstance(value, str) and bool(INSTANCE_ID_RE.match(value)) and ".." not in value


def normalize_drive(value):
    """Return 'D:' for 'd:' / 'D:' / 'D:\\', else None."""
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip("\\")
    return value.upper() if DRIVE_LETTER_RE.match(value) else None


def powershell_quote(value):
    """Single-quote a value that already passed a strict validator."""
    return "'" + str(value).replace("'", "''") + "'"


def _decode(data):
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    # sfc.exe writes UTF-16LE; most other tools write the OEM code page.
    if data.count(b"\x00") > len(data) // 4:
        return data.decode("utf-16-le", errors="replace").replace("\x00", "")
    for encoding in ("utf-8", "oem", "cp437"):
        try:
            return data.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def run_fixed(argv, *, timeout, runner=None):
    """Run one allowlisted command. Returns ``{"returncode", "stdout", "stderr"}``.

    Raises ``CommandRejected`` for anything off the allowlist and lets
    ``subprocess.TimeoutExpired`` propagate so callers report a timeout.
    """
    if (not isinstance(argv, (list, tuple)) or not argv
            or not all(isinstance(item, str) and item for item in argv)):
        raise CommandRejected("Command must be a non-empty list of strings.")
    executable = os.path.basename(argv[0]).lower()
    if executable not in ALLOWED_EXECUTABLES:
        raise CommandRejected(f"{executable} is not an allowlisted repair command.")
    run = runner or subprocess.run
    completed = run(list(argv), capture_output=True, timeout=timeout, check=False,
                    creationflags=CREATE_NO_WINDOW)
    return {"returncode": completed.returncode,
            "stdout": _decode(completed.stdout).strip(),
            "stderr": _decode(completed.stderr).strip()}


def run_powershell(script, *, timeout, runner=None):
    """Run a fixed PowerShell template (values must be pre-validated and quoted)."""
    return run_fixed(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                     timeout=timeout, runner=runner)


def output_text(result):
    return f"{result.get('stdout') or ''}\n{result.get('stderr') or ''}".strip()
