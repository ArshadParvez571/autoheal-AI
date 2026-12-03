"""Read-only, bounded Windows System and Application event log queries."""

import json
import platform
import re
import subprocess


_SEVERITIES = {1: "Critical", 2: "Error", 3: "Warning", 4: "Information"}
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _safe_event_message(message):
    """Redact recovery-key-shaped strings before an event enters the report."""
    pattern = r"(?<!\d)(?:\d{48}|(?:\d{6}-){7}\d{6})(?!\d)"
    return re.sub(pattern, "[redacted key material]", str(message or ""))


def get_windows_event_logs(max_events=100):
    """Return recent critical events and selected restart-history records.

    ``max_events`` is the maximum requested from each query (System and
    Application). Selected information-level System restart records are also
    included. No event log settings or records are changed.
    """
    events = []
    errors = []
    summary = {"Critical": 0, "Error": 0, "Warning": 0}

    try:
        limit = int(max_events)
    except (TypeError, ValueError):
        limit = 100
        errors.append("max_events must be an integer; using 100.")
    limit = max(1, min(limit, 1000))

    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")
        is_windows = False

    if not is_windows:
        errors.append("Windows event log monitoring is supported only on Windows.")
        return {"events": events, "summary": summary, "errors": errors}

    # Get-WinEvent is read-only. Keep the try/catch blocks explicit here:
    # PowerShell's brace/parenthesis parsing is sensitive to nested pipeline
    # expressions, and this structure is straightforward to inspect in tests.
    script = f"""
$ErrorActionPreference = 'Stop'
$result = @()
foreach ($log in @('System', 'Application')) {{
    try {{
        $query = @{{ LogName = $log; Level = @(1, 2, 3) }}
        $records = @(Get-WinEvent -FilterHashtable $query -MaxEvents {limit} -ErrorAction Stop)
        foreach ($record in $records) {{
            $result += [pscustomobject]@{{
                TimeCreated = $record.TimeCreated.ToString('o')
                ProviderName = $record.ProviderName
                Id = $record.Id
                Level = $record.Level
                LogName = $record.LogName
                Message = [regex]::Replace([string]$record.Message, '(?<!\\d)(?:\\d{{48}}|(?:\\d{{6}}-){{7}}\\d{{6}})(?!\\d)', '[redacted key material]')
            }}
        }}
        if ($log -eq 'System') {{
            # Read information-level restart records as well as recent errors.
            # Restart classification plus bounded TPM, BitLocker and update context.
            $restartQuery = @{{ LogName = 'System'; Id = @(12, 13, 17, 18, 19, 20, 21, 25, 27, 33, 36, 41, 49, 50, 51, 55, 57, 98, 129, 153, 157, 1001, 1074, 6006, 6008, 7000, 7001, 7009, 7011, 7023, 7031, 7034, 7040, 8193, 8194, 12289, 12290, 24620, 24621, 24622, 24623, 24624, 24625, 24626, 24627, 24628, 24629, 24630, 24631, 24632, 24633, 24634, 24635, 24636, 24637, 24638, 24639, 24640, 24641, 24642, 24643, 24644, 24645) }}
            $restartRecords = @(Get-WinEvent -FilterHashtable $restartQuery -MaxEvents {limit} -ErrorAction SilentlyContinue)
            foreach ($record in $restartRecords) {{
                $result += [pscustomobject]@{{
                    TimeCreated = $record.TimeCreated.ToString('o')
                    ProviderName = $record.ProviderName
                    Id = $record.Id
                    Level = $record.Level
                    LogName = $record.LogName
                    Message = [regex]::Replace([string]$record.Message, '(?<!\\d)(?:\\d{{48}}|(?:\\d{{6}}-){{7}}\\d{{6}})(?!\\d)', '[redacted key material]')
                }}
            }}
        }}
    }} catch {{
        if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') {{
            $result += [pscustomobject]@{{ _query_error = ($log + ': ' + $_.Exception.Message) }}
        }}
    }}
}}
# Wi-Fi connection history can be informational, so query these bounded
# channels separately instead of relying only on Warning/Error events.
foreach ($channel in @('Microsoft-Windows-WLAN-AutoConfig/Operational', 'System')) {{
    try {{
        if ($channel -eq 'System') {{
            $wifiQuery = @{{ LogName = 'System'; ProviderName = @('RTWlanE', 'Realtek') }}
        }} else {{
            $wifiQuery = @{{ LogName = $channel }}
        }}
        $wifiRecords = @(Get-WinEvent -FilterHashtable $wifiQuery -MaxEvents {limit} -ErrorAction SilentlyContinue)
        foreach ($record in $wifiRecords) {{
            if ($channel -eq 'System' -and $record.ProviderName -notmatch 'RTWlanE|Realtek') {{ continue }}
            $result += [pscustomobject]@{{
                TimeCreated = $record.TimeCreated.ToString('o')
                ProviderName = $record.ProviderName
                Id = $record.Id
                Level = $record.Level
                LogName = $record.LogName
                Message = [regex]::Replace([string]$record.Message, '(?<!\\d)(?:\\d{{48}}|(?:\\d{{6}}-){{7}}\\d{{6}})(?!\\d)', '[redacted key material]')
            }}
        }}
    }} catch {{
        $result += [pscustomobject]@{{ _query_error = ($channel + ': ' + $_.Exception.Message) }}
    }}
}}
$result | ConvertTo-Json -Depth 3 -Compress
"""

    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "PowerShell query failed.").strip()
            errors.append(f"Could not query Windows event logs: {detail[:500]}")
            return {"events": events, "summary": summary, "errors": errors}
        output = (completed.stdout or "").strip()
        data = json.loads(output) if output else []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise ValueError("Unexpected event log response format.")
        for item in data:
            if not isinstance(item, dict):
                continue
            if item.get("_query_error"):
                errors.append(str(item["_query_error"]))
                continue
            try:
                level = int(item.get("Level"))
                severity = _SEVERITIES[level]
            except (TypeError, ValueError, KeyError):
                continue
            event = {
                "timestamp": item.get("TimeCreated"),
                "source": item.get("ProviderName"),
                "event_id": item.get("Id"),
                "level": level,
                "severity": severity,
                "log_name": item.get("LogName"),
                "message": _safe_event_message(item.get("Message")),
            }
            events.append(event)
            summary[severity] = summary.get(severity, 0) + 1
        unique_events = []
        seen = set()
        for event in events:
            key = (event.get("timestamp"), event.get("source"), event.get("event_id"),
                   event.get("log_name"), event.get("message"))
            if key not in seen:
                seen.add(key)
                unique_events.append(event)
        events = unique_events
        summary = {
            severity: sum(item.get("severity") == severity for item in events)
            for severity in ("Critical", "Error", "Warning")
        }
        if any(item.get("severity") == "Information" for item in events):
            summary["Information"] = sum(
                item.get("severity") == "Information" for item in events
            )
    except subprocess.TimeoutExpired:
        errors.append("Windows event log query timed out.")
    except PermissionError:
        errors.append("Permission denied while reading Windows event logs.")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        errors.append(f"Could not read Windows event logs: {type(error).__name__}: {error}")
    except Exception as error:
        errors.append(f"Unexpected event log error: {type(error).__name__}: {error}")

    return {"events": events, "summary": summary, "errors": errors}


get_event_logs = get_windows_event_logs
