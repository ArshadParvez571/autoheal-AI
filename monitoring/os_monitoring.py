"""Read-only operating system information for AutoHeal AI."""

from datetime import datetime
import platform
import struct

import psutil


def _uptime_text(seconds):
    """Format elapsed seconds as whole days, hours, and minutes."""
    seconds = max(0, int(seconds))
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    if hours:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if minutes or not parts:
        parts.append(f"{minutes} minute{'s' if minutes != 1 else ''}")
    return ", ".join(parts)


def get_os_info():
    """Return a best-effort snapshot of Windows OS and uptime information.

    Failed probes are represented by ``None`` values, with their field names
    listed in ``errors``. This function only reads system information.
    """
    errors = []

    def probe(field, function, default=None):
        try:
            return function()
        except Exception:
            errors.append(field)
            return default

    os_name = probe("os_name", platform.system)
    windows_version = probe("windows_version", platform.release)
    version_string = probe("version", platform.version)
    build_number = None
    if version_string:
        build_number = str(version_string).rsplit(".", 1)[-1]

    machine = probe("architecture", platform.machine)
    normalized_machine = str(machine or "").lower()
    if normalized_machine in {"amd64", "x86_64", "arm64", "aarch64"}:
        architecture_bits = 64
    elif normalized_machine in {"x86", "i386", "i486", "i586", "i686", "arm", "arm32"}:
        architecture_bits = 32
    else:
        architecture_bits = probe("architecture", lambda: struct.calcsize("P") * 8)
    architecture = (
        f"{architecture_bits}-bit"
        if architecture_bits in (32, 64)
        else None
    )
    if architecture is None and "architecture" not in errors:
        errors.append("architecture")

    now = probe("current_system_time", lambda: datetime.now().astimezone())
    current_system_time = now.isoformat(timespec="seconds") if now else None

    boot_epoch = probe("system_boot_time", psutil.boot_time)
    boot_time = None
    uptime = None
    if boot_epoch is not None:
        try:
            boot_datetime = datetime.fromtimestamp(boot_epoch).astimezone()
            boot_time = boot_datetime.isoformat(timespec="seconds")
            if now is not None:
                uptime = _uptime_text(now.timestamp() - boot_epoch)
        except Exception:
            errors.append("system_boot_time")
            boot_time = None
            uptime = None

    return {
        "os_name": os_name,
        "windows_version": windows_version,
        "build_number": build_number,
        "architecture": architecture,
        "system_boot_time": boot_time,
        "system_uptime": uptime,
        "current_system_time": current_system_time,
        "errors": sorted(set(errors)),
    }
