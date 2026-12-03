"""Read-only Windows Update status, history, pending updates and events."""

import json
import platform
import re
import subprocess

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_PRODUCT_KEY = re.compile(r"\b(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}\b", re.I)
_RECOVERY_KEY = re.compile(r"(?<!\d)(?:\d{6}-){7}\d{6}(?!\d)|(?<!\d)\d{48}(?!\d)")
_KB = re.compile(r"\bKB\d{6,8}\b", re.I)
_HRESULT = re.compile(r"\b0x[0-9a-f]{8}\b", re.I)


def _format_hresult(value):
    """Render signed or unsigned HRESULT values as an 8-digit uint32 hex."""
    try:
        return f"0x{int(value) & 0xFFFFFFFF:08X}"
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_text(value):
    """Keep update text useful while ensuring key-shaped secrets cannot leak."""
    result = _PRODUCT_KEY.sub("[redacted]", str(value or ""))
    return _RECOVERY_KEY.sub("[redacted sensitive value]", result)[:1200]


def _enrich_record(record):
    if not isinstance(record, dict):
        return None
    message = _safe_text(record.get("message") or record.get("title"))
    result = dict(record)
    if message:
        result["message"] = message
    if not result.get("update_id"):
        result["update_id"] = None
    result["kb_ids"] = sorted(set(_KB.findall(message.upper())))
    if not result.get("error_code"):
        match = _HRESULT.search(message)
        result["error_code"] = match.group(0).upper() if match else None
    return result


def get_windows_update_status(recent_activity_limit=20):
    """Read Windows Update Agent history and pending state without installing.

    The WUA Search call may contact the configured update source to check what
    is applicable; it never downloads or installs updates. Pending state is
    unknown if Windows cannot complete that read-only search.
    """
    errors, activity, pending = [], [], []
    pending_state = None
    try:
        limit = max(1, min(100, int(recent_activity_limit)))
    except (TypeError, ValueError):
        limit = 20
        errors.append("recent_activity_limit must be an integer; using 20.")
    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        is_windows = False
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")
    if not is_windows:
        errors.append("Windows Update monitoring is supported only on Windows.")
        return {"recent_activity": [], "pending_updates": None,
                "pending_update_records": [], "pending_updates_status": "unavailable",
                "last_update": None, "errors": errors}

    script = f"""
$ErrorActionPreference = 'Stop'
$result = [ordered]@{{ recent_activity=@(); pending_updates=@(); last_update=$null; history_errors=@(); pending_errors=@() }}
try {{
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    try {{
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {{
            $history = @($searcher.QueryHistory(0, [Math]::Min($count, {limit})))
            $result.recent_activity = @($history | ForEach-Object {{
                $hresult = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$_.HResult), 0)
                [pscustomobject]@{{
                    timestamp=$_.Date.ToString('o'); title=$_.Title
                    update_id=$_.UpdateIdentity.UpdateID; revision=$_.UpdateIdentity.RevisionNumber
                    operation=[int]$_.Operation; result_code=[int]$_.ResultCode
                    error_code=('0x{{0:X8}}' -f $hresult)
                }}
            }})
        }}
        $result.last_update = $result.recent_activity | Where-Object {{ $_.result_code -in @(2,3) }} | Select-Object -First 1
    }} catch {{ $result.history_errors += $_.Exception.Message }}
    try {{
        $search = $searcher.Search('IsInstalled=0 and IsHidden=0')
        $result.pending_updates = @($search.Updates | ForEach-Object {{
            [pscustomobject]@{{
                title=$_.Title; update_id=$_.Identity.UpdateID; revision=$_.Identity.RevisionNumber
                is_downloaded=[bool]$_.IsDownloaded; reboot_required=[bool]$_.RebootRequired
            }}
        }})
        if ($null -eq $result.pending_updates -or $result.pending_updates.Count -eq 0) {{ $result.pending_updates = @() }}
    }} catch {{ $result.pending_errors += $_.Exception.Message }}
}} catch {{
    $message = $_.Exception.Message
    $result.history_errors += ('Windows Update Agent setup/history: ' + $message)
    $result.pending_errors += ('Windows Update Agent setup/search: ' + $message)
}}
foreach ($log in @('System','Microsoft-Windows-WindowsUpdateClient/Operational')) {{
    try {{
        $records = @(Get-WinEvent -FilterHashtable @{{LogName=$log; ProviderName='Microsoft-Windows-WindowsUpdateClient'}} -MaxEvents {limit} -ErrorAction SilentlyContinue)
        $result.recent_activity += @($records | ForEach-Object {{
            [pscustomobject]@{{timestamp=$_.TimeCreated.ToString('o'); event_id=$_.Id; level=$_.LevelDisplayName; message=$_.Message; log_name=$_.LogName}}
        }})
    }} catch {{ $result.history_errors += ($log + ': ' + $_.Exception.Message) }}
}}
$result | ConvertTo-Json -Depth 5 -Compress
"""
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "PowerShell query failed.").strip()
            errors.append(f"Could not query Windows Update status: {_safe_text(detail)}")
        else:
            data = json.loads((completed.stdout or "{}").strip() or "{}")
            if not isinstance(data, dict):
                raise ValueError("Unexpected Windows Update response format.")
            history_errors = [_safe_text(item) for item in (data.get("history_errors") or []) if item]
            pending_errors = [_safe_text(item) for item in (data.get("pending_errors") or []) if item]
            errors.extend(f"History: {item}" for item in history_errors)
            errors.extend(f"Pending search: {item}" for item in pending_errors)
            pending = data.get("pending_updates") or []
            activity = data.get("recent_activity") or []
            if isinstance(pending, dict): pending = [pending]
            if isinstance(activity, dict): activity = [activity]
            if not isinstance(pending, list): pending = []
            if not isinstance(activity, list): activity = []
            activity = [_enrich_record(item) for item in activity]
            activity = [item for item in activity if item]
            # Deduplicate event/history entries returned by overlapping channels.
            unique, seen = [], set()
            for item in activity:
                key = (item.get("timestamp"), item.get("event_id"), item.get("update_id"),
                       item.get("result_code"), item.get("message"), item.get("title"))
                if key not in seen:
                    seen.add(key); unique.append(item)
            activity = unique
            pending = [dict(item) for item in pending if isinstance(item, dict)]
            pending = list({(item.get("update_id"), item.get("revision")): item for item in pending}.values())
            pending_state = "available" if not pending_errors else "unavailable"
            if pending_state == "unavailable":
                pending = []
    except subprocess.TimeoutExpired:
        errors.append("Windows Update status query timed out.")
    except PermissionError:
        errors.append("Permission denied while reading Windows Update status.")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        errors.append(f"Could not read Windows Update status: {type(error).__name__}: {_safe_text(error)}")
    except Exception as error:
        errors.append(f"Unexpected Windows Update monitoring error: {type(error).__name__}: {_safe_text(error)}")

    return {
        "recent_activity": activity,
        "pending_updates": len(pending) if pending_state == "available" else None,
        "pending_update_records": pending,
        "pending_updates_status": pending_state or "unavailable",
        "last_update": next((item for item in activity if item.get("result_code") in (2, 3)), None),
        "errors": list(dict.fromkeys(errors)),
    }


get_update_status = get_windows_update_status
