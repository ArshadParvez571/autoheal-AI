
import os
import json
from datetime import datetime


# Get the main project directory
BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

# Create logs directory if it doesn't exist
LOG_DIR = os.path.join(BASE_DIR, "logs")

os.makedirs(LOG_DIR, exist_ok=True)

# Log file location
LOG_FILE = os.path.join(LOG_DIR, "system_history.json")


_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def archive_path():
    """logs/system_history_archive.jsonl next to LOG_FILE (follows LOG_FILE in tests)."""
    return os.path.splitext(LOG_FILE)[0] + "_archive.jsonl"


def _record_time(record):
    try:
        return datetime.strptime(str(record.get("timestamp"))[:19], _TIME_FORMAT)
    except (AttributeError, TypeError, ValueError):
        return None


def split_for_retention(records, now=None):
    """(kept, archived): records to keep in system_history.json and records to archive.

    - Older than HISTORY_RETENTION_DAYS -> archived.
    - Still more than HISTORY_MAX_RECORDS -> the oldest are archived, but never a
      record inside HISTORY_CONTEXT_WINDOW_DAYS (the history safety rule needs them).
    - A record without a readable timestamp is always kept.
    Order is preserved.
    """
    from datetime import timedelta
    from config import HISTORY_CONTEXT_WINDOW_DAYS, HISTORY_MAX_RECORDS, HISTORY_RETENTION_DAYS

    now = now or datetime.now()
    protected_days = max(HISTORY_CONTEXT_WINDOW_DAYS, 1)
    retention_days = max(HISTORY_RETENTION_DAYS, protected_days)
    retention_start = now - timedelta(days=retention_days)
    protected_start = now - timedelta(days=protected_days)

    move = set()
    for index, record in enumerate(records):
        stamp = _record_time(record)
        if stamp is not None and stamp < retention_start:
            move.add(index)
    excess = (len(records) - len(move)) - max(HISTORY_MAX_RECORDS, 1)
    if excess > 0:
        candidates = sorted(
            (stamp, index) for index, record in enumerate(records)
            if index not in move and (stamp := _record_time(record)) is not None
            and stamp < protected_start)
        move.update(index for _stamp, index in candidates[:excess])
    kept = [record for index, record in enumerate(records) if index not in move]
    archived = [record for index, record in enumerate(records) if index in move]
    return kept, archived


def append_to_archive(records):
    """Append records to the archive as JSON lines (the archive is never rewritten)."""
    with open(archive_path(), "a", encoding="utf-8") as file:
        for record in records:
            file.write(json.dumps(record, default=str) + "\n")


def _project_network_attempts(repair_results, agent_details):
    """Project the aggregate Network result into correctly attributed log rows."""
    from healing.network_reporting import attempt_execution_metadata

    details = agent_details if isinstance(agent_details, dict) else {}
    report = details.get("repair_result")
    if not isinstance(report, dict) or report.get("action") != "network_heal":
        return repair_results
    attempts = report.get("attempts")
    if not isinstance(attempts, list):
        return repair_results
    rows = list(repair_results or [])
    index = next((i for i, item in enumerate(rows)
                  if isinstance(item, dict) and (
                      item.get("issue") == "Network Issue"
                      or item.get("action") == "network_heal"
                      or (item.get("outcome") or {}).get("action") == "network_heal"
                  )), None)
    if index is None:
        return repair_results
    base = rows[index]
    projected = []
    for position, attempt in enumerate(attempts, start=1):
        if not isinstance(attempt, dict):
            continue
        outcome = attempt.get("outcome_details") or attempt.get("outcome") or attempt.get("repair_result") or {}
        outcome = outcome if isinstance(outcome, dict) else {}
        metadata = attempt_execution_metadata(attempt)
        projected.append({
            **base,
            "attempt_number": attempt.get("attempt_number", position),
            "action": attempt.get("action_selected") or attempt.get("action") or base.get("action"),
            "status": outcome.get("status", base.get("status")),
            "reason": attempt.get("reason") or outcome.get("reason") or base.get("reason"),
            "execution_attempted": metadata["attempted"],
            "command_executed": metadata["command_executed"],
            "command_succeeded": metadata["action_succeeded"],
            "problem_resolved": attempt.get("network_recovered"),
            "verification_performed": metadata["verification_performed"],
            "verification_outcome": metadata["verification_result"],
            "outcome": outcome,
        })
    if not projected:
        no_attempts_confirmed = report.get("attempt_count") == 0 or (attempts == [] and "attempt_count" not in report)
        projected = [{
            **base,
            "execution_attempted": False if no_attempts_confirmed else None,
            "command_executed": False if no_attempts_confirmed else None,
            "command_succeeded": False if no_attempts_confirmed else None,
            "verification_performed": False if no_attempts_confirmed else None,
            "verification_outcome": None,
        }]
    return rows[:index] + projected + rows[index + 1:]


def save_system_log(
    cpu,
    ram,
    disk,
    issues,
    diagnosis,
    repair_results,
    agent_details=None
):

    projected_repairs = _project_network_attempts(repair_results, agent_details)
    log_entry = {
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "cpu_usage": cpu,
        "ram_usage": ram,
        "disk_usage": disk,
        "detected_issues": issues,
        "ai_diagnosis": diagnosis,
        "repair_results": projected_repairs
    }
    # Which PC this record belongs to (history is never mixed between PCs).
    try:
        from monitoring.target_pc import pc_id, pc_name
        log_entry["pc_name"] = pc_name()
        log_entry["pc_id"] = pc_id()
    except Exception:
        pass

    # Optional: full agent decision, investigations and repair evidence
    if agent_details:
        log_entry["agent_details"] = agent_details

    # Load existing logs
    if os.path.exists(LOG_FILE):

        with open(LOG_FILE, "r") as file:
            try:
                logs = json.load(file)
            except json.JSONDecodeError:
                logs = None

        # Never overwrite a damaged history: keep a copy first
        if logs is None:
            backup = os.path.join(
                LOG_DIR,
                "system_history.corrupt-"
                + datetime.now().strftime("%Y%m%d-%H%M%S")
                + ".json"
            )
            os.replace(LOG_FILE, backup)
            print("\nHistory file was damaged. Backup saved as:", backup)
            logs = []

    else:
        logs = []

    # Add the latest monitoring record
    logs.append(log_entry)

    # Keep the main history small: move old records to the archive (never delete).
    # If the archive cannot be written, every record stays in the main file.
    kept, archived = split_for_retention(logs)
    if archived:
        try:
            append_to_archive(archived)
            logs = kept
        except OSError as error:
            print("\nHistory archive could not be written; nothing was moved:", error)

    # Save updated history safely: write a temp file, then swap it in
    temp_file = LOG_FILE + ".tmp"

    with open(temp_file, "w") as file:
        json.dump(logs, file, indent=4, default=str)

    os.replace(temp_file, LOG_FILE)

    print("\nSystem log saved successfully.")
