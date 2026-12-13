"""The drive Windows is installed on, so disk checks work on any PC (not only C:)."""

import os


def system_drive_root():
    """Return the Windows system drive root, e.g. ``"C:\\"`` or ``"D:\\"``.

    Uses the SYSTEMDRIVE environment variable (set by Windows) and falls back to
    ``C:\\`` when it is missing or malformed. Read-only; never raises.
    """
    drive = os.environ.get("SYSTEMDRIVE", "").strip()
    if len(drive) == 2 and drive[0].isalpha() and drive[1] == ":":
        return drive.upper() + "\\"
    return "C:\\"
