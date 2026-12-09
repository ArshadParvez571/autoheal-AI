"""Service Control Manager failures of services AutoHeal does not monitor.

They used to be dropped together with the monitored services' events. They are
now shown as diagnosis-only historical "Event log" findings. Synthetic events
only: nothing queries Windows and nothing is started or repaired.
"""

from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard import os_repairs
from healing import event_log_healing, os_service_healing


def _event(message, event_id=7031, day=1):
    return {"source": "Service Control Manager", "event_id": event_id, "severity": "Error",
            "timestamp": f"2026-12-0{day}T10:00:00", "message": message}


AUDIOSRV = {"name": "Audiosrv", "display_name": "Windows Audio", "status": "Running",
            "start_type": "automatic", "healthy": True, "state_expectation": "should_run"}

EVENTS = [
    _event("The Windows Search service terminated unexpectedly.  It has done this 1 time(s).", day=1),
    _event("The Windows Search service terminated unexpectedly.  It has done this 2 time(s).", day=2),
    _event("The Downloaded Maps Manager service failed to start due to the following error:", 7000, day=3),
    _event("The Windows Audio service terminated unexpectedly.", day=4),                 # monitored
    _event("The start type of the Background Intelligent Transfer Service service was changed "
           "from auto start to demand start.", 7040, day=5),                                 # not a failure
]


def _scan(events=EVENTS, services=(AUDIOSRV,)):
    return os_repairs.collect_os_repair_scan(report={
        "services": {"services": list(services)}, "event_logs": {"events": list(events)}})


def _event_findings(scan):
    return {item["target"]: item for item in scan["issues"] if item["category"] == "Event log"}


def test_unmonitored_service_failures_become_historical_findings():
    findings = _event_findings(_scan())
    assert set(findings) == {"Windows Search", "Downloaded Maps Manager"}
    search = findings["Windows Search"]
    assert search["status"] == "2 historical occurrence(s)" and search["event_ids"] == [7031]
    assert len(search["records"]) == 2
    assert all("Windows Search" in record["message"] for record in search["records"])
    assert "does not monitor this service's current state" in search["issue"]
    assert findings["Downloaded Maps Manager"]["event_ids"] == [7000]


def test_monitored_service_and_start_type_events_stay_excluded():
    findings = _event_findings(_scan())
    assert "Windows Audio" not in findings and "Audiosrv" not in findings
    assert not any(7040 in item["event_ids"] for item in findings.values())


def test_unmonitored_findings_are_diagnosis_only_and_never_proposed():
    scan = _scan()
    for finding in _event_findings(scan).values():
        assert finding["proposed_action"] is None
    assert scan["proposals"] == []
    assert os_service_healing.ALLOWED_SERVICE_NAMES == frozenset(
        {"wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time"})
    # The repair classifier still finds no target for an unlisted service.
    assert event_log_healing.classify_event(EVENTS[0])["proposed_action"] is None


def test_unmonitored_findings_land_in_the_historical_bucket():
    register = os_repairs.build_unified_issue_register(_scan())
    by_component = {item["affected_component"]: item for item in register}
    for name in ("Windows Search", "Downloaded Maps Manager"):
        assert by_component[name]["finding_bucket"] == "historical"
        assert by_component[name]["approval_requirements"]["required"] is False


def test_two_services_with_the_same_event_id_get_distinct_findings():
    events = [_event("The Windows Search service terminated unexpectedly."),
              _event("The Print Spooler service terminated unexpectedly.")]
    findings = _event_findings(_scan(events))
    assert set(findings) == {"Windows Search", "Print Spooler"}
    ids = {agent_controller._os_finding_id(item) for item in findings.values()}
    groups = {item["group_id"] for item in findings.values()}
    assert len(ids) == 2 and len(groups) == 2


def test_events_are_kept_when_the_service_monitor_returned_nothing():
    findings = _event_findings(_scan(services=()))
    assert {"Windows Search", "Downloaded Maps Manager", "Windows Audio"} <= set(findings)


@pytest.mark.parametrize("message, expected", [
    ("The Windows Search service terminated unexpectedly.", "Windows Search"),
    ("A timeout was reached (30000 milliseconds) while waiting for the Windows Search service to connect.",
     "Windows Search"),
    ("The Windows Search service depends on the Remote Procedure Call service which failed.",
     "Windows Search"),
    ("Service failure without a recognizable name.", "Unidentified service"),
])
def test_service_label_is_read_from_the_event_text(message, expected):
    assert os_repairs._failed_service_label({"message": message}) == expected


def test_ai_cannot_start_an_unmonitored_service_from_this_finding():
    scan = _scan()
    finding = _event_findings(scan)["Windows Search"]
    decision = {
        "issue_id": agent_controller._os_finding_id(finding), "diagnosis": "WSearch crashed.",
        "supporting_evidence": [], "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "candidate_id": "invented",
        "target": {"service_name": "WSearch"}, "parameters": {}, "reason": "Start it.",
        "confidence": "high", "manual_review": {"required": False, "recommendation": ""}}
    with patch("healing.os_service_healing._is_administrator", return_value=True):
        result = agent_controller.validate_os_decision(
            decision, {"os_findings": [finding], "os_proposals": scan["proposals"]}, [])
    assert result["selected_action"] == "manual_review"
