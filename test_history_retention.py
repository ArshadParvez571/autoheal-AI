"""History size limit: old records move to an archive file, never deleted.

Also checks that manual scripts are not collected by pytest (they touch the
real system). All files are temporary; the real logs/ folder is never used.
"""
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from logs import system_logs

NOW = datetime(2026, 12, 9, 12, 0, 0)


def _record(days_ago, label=None):
    stamp = (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
    return {"timestamp": stamp, "label": label or f"{days_ago}d"}


def _labels(records):
    return [record["label"] for record in records]


def _limits(retention=90, max_records=1000, window=30):
    return (patch("config.HISTORY_RETENTION_DAYS", retention),
            patch("config.HISTORY_MAX_RECORDS", max_records),
            patch("config.HISTORY_CONTEXT_WINDOW_DAYS", window))


def _split(records, **limits):
    a, b, c = _limits(**limits)
    with a, b, c:
        return system_logs.split_for_retention(records, now=NOW)


def test_records_older_than_retention_are_archived_in_order():
    kept, archived = _split([_record(200), _record(91), _record(89), _record(1)])
    assert _labels(kept) == ["89d", "1d"]
    assert _labels(archived) == ["200d", "91d"]


def test_record_cap_archives_oldest_first():
    records = [_record(day) for day in (80, 70, 60, 50, 10)]
    kept, archived = _split(records, max_records=3)
    assert _labels(archived) == ["80d", "70d"]
    assert _labels(kept) == ["60d", "50d", "10d"]


def test_records_inside_the_history_window_are_never_archived():
    # Over the cap, but every record is inside the 30-day safety-rule window.
    records = [_record(day) for day in (29, 20, 10, 5, 1)]
    kept, archived = _split(records, max_records=2)
    assert archived == [] and len(kept) == 5


def test_retention_shorter_than_window_still_protects_the_window():
    kept, archived = _split([_record(25), _record(40)], retention=7, window=30)
    assert _labels(kept) == ["25d"] and _labels(archived) == ["40d"]


@pytest.mark.parametrize("bad", [{"timestamp": "not a date", "label": "bad"},
                                 {"label": "bad"}, {"timestamp": None, "label": "bad"}])
def test_records_without_a_readable_time_are_kept(bad):
    kept, archived = _split([bad, _record(300)], max_records=1)
    assert _labels(kept) == ["bad"] and _labels(archived) == ["300d"]


def _save(path):
    with patch.object(system_logs, "LOG_FILE", str(path)):
        system_logs.save_system_log(10, 20, 30, [], "mock", [], None)


def test_save_moves_old_records_to_the_archive(tmp_path):
    history = tmp_path / "system_history.json"
    history.write_text(json.dumps([_record(400, "old"), _record(1, "recent")]), encoding="utf-8")
    a, b, c = _limits()
    with a, b, c, patch.object(system_logs, "datetime", wraps=datetime) as clock:
        clock.now.return_value = NOW
        _save(history)
        _save(history)
    main = json.loads(history.read_text(encoding="utf-8"))
    assert [record.get("label") for record in main] == ["recent", None, None]
    archive = tmp_path / "system_history_archive.jsonl"
    lines = archive.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["label"] for line in lines] == ["old"]    # moved once, not duplicated


def test_archive_failure_keeps_every_record(tmp_path):
    history = tmp_path / "system_history.json"
    history.write_text(json.dumps([_record(400, "old")]), encoding="utf-8")
    with patch.object(system_logs, "append_to_archive", side_effect=OSError("disk full")):
        _save(history)
    main = json.loads(history.read_text(encoding="utf-8"))
    assert main[0]["label"] == "old" and len(main) == 2
    assert not (tmp_path / "system_history_archive.jsonl").exists()


def test_archive_path_follows_the_history_file(tmp_path):
    with patch.object(system_logs, "LOG_FILE", str(tmp_path / "h.json")):
        assert system_logs.archive_path() == str(tmp_path / "h_archive.jsonl")


# ---- manual scripts stay out of pytest ----

ROOT = Path(__file__).resolve().parent


def test_every_test_file_contains_tests():
    """A test_*.py without tests is a manual script and would run during collection."""
    without_tests = [path.name for path in ROOT.glob("test_*.py")
                     if not any(marker in path.read_text(encoding="utf-8", errors="ignore")
                                for marker in ("def test_", "TestCase"))]
    assert without_tests == []


def test_manual_scripts_are_renamed():
    for name in ("manual_network.py", "manual_network_ai.py", "manual_ram_grouping.py",
                 "manual_live_cpu_priority.py"):
        assert (ROOT / name).exists()
    for name in ("test_network.py", "test_network_ai.py", "test_ram_grouping.py",
                 "test_live_cpu_priority.py"):
        assert not (ROOT / name).exists()
