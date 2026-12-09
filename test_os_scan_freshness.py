"""Fix 1: the OS page shows when OS findings were scanned and warns when they are old.

Display only: no scan, repair or approval code is called here.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dashboard import os_repairs

NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)


def scan_at(when):
    return {"report": {"system": {"collected_at": when}}, "issues": [], "proposals": []}


def test_placeholder_scan_is_reported_as_not_scanned():
    placeholder = {"report": {}, "issues": [], "proposals": [], "errors": [], "scan_status": "not_scanned"}
    for scan in (placeholder, {}, None):
        view = os_repairs.os_scan_freshness(scan, now=NOW)
        assert view["state"] == "not_scanned" and view["scanned_at"] is None
        assert "Scan OS health" in view["text"]


def test_recent_scan_shows_exact_time_and_age():
    view = os_repairs.os_scan_freshness(scan_at((NOW - timedelta(minutes=3)).isoformat()), now=NOW)
    assert view["state"] == "fresh" and view["level"] == "info"
    assert view["scanned_at"] == "2026-12-07 11:57:00"
    assert "2026-12-07 11:57:00" in view["text"] and "3 minutes ago" in view["text"]


@pytest.mark.parametrize("age, words", [
    (timedelta(minutes=16), "16 minutes"),
    (timedelta(hours=2, minutes=5), "2 h 5 min"),
    (timedelta(days=1, hours=3), "1 day 3 h"),
])
def test_old_scan_is_warned_as_possibly_stale(age, words):
    view = os_repairs.os_scan_freshness(scan_at((NOW - age).isoformat()), now=NOW)
    assert view["state"] == "stale" and view["level"] == "warning"
    assert words in view["text"] and "may be out of date" in view["text"]


def test_threshold_boundary_is_still_fresh():
    limit = timedelta(minutes=os_repairs.OS_SCAN_STALE_AFTER_MINUTES)
    assert os_repairs.os_scan_freshness(scan_at((NOW - limit).isoformat()), now=NOW)["state"] == "fresh"


@pytest.mark.parametrize("collected", [None, "", "not a date", (NOW + timedelta(hours=1)).isoformat()])
def test_missing_bad_or_future_timestamp_is_unknown_never_fresh(collected):
    view = os_repairs.os_scan_freshness(scan_at(collected), now=NOW)
    assert view["state"] == "unknown" and view["level"] == "warning"


def test_every_message_says_refresh_dashboard_does_not_refresh_os_data():
    for scan in ({}, scan_at(NOW.isoformat()), scan_at((NOW - timedelta(days=2)).isoformat()), scan_at(None)):
        assert "does not refresh OS health data" in os_repairs.os_scan_freshness(scan, now=NOW)["text"]


def test_os_page_and_sidebar_show_the_freshness_messages():
    source = (Path(__file__).parent / "dashboard" / "app.py").read_text(encoding="utf-8")
    page = source[source.index('if active_page == "OS Repairs":'):]
    assert "os_scan_freshness(scan)" in page
    assert "Refresh Dashboard updates CPU, RAM, disk and network only" in source
