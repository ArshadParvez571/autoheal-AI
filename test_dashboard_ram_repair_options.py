"""RAM repair options shown independently of the AI recommendation (all mocked).

The AI may recommend manual review; Python still lists the currently eligible
RAM repairs (validation + history rule + safety gate) and the blocked ones.
Nothing runs without the user's exact approval and a fresh re-check.
"""
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from dashboard.analysis import analyze_subsystem, ram_repair_options
from test_dashboard_workload_repairs import APP_PATH, NETWORK

CHROME = {"name": "chrome.exe", "total_ram": 25.0, "process_count": 2,
          "processes": [{"pid": 5010, "ram": 15.0}, {"pid": 5011, "ram": 10.0}]}
SLACK = {"name": "slack.exe", "total_ram": 9.0, "process_count": 1,
         "processes": [{"pid": 6100, "ram": 9.0}]}
UNLISTED = {"name": "unlisted.exe", "total_ram": 12.0, "process_count": 1,
            "processes": [{"pid": 5020, "ram": 12.0}]}
HIGH_RAM = {"issues": ["High RAM Usage"], "ram": 90.0}


def _inv(apps):
    return [{"status": "completed", "tool": "analyze_high_ram", "result": apps}]


def _keys(option):
    return option["action"], option["target_process"], option["target_pid"]


def _failed_runs(action, count=4):
    stamp = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    return [{"timestamp": stamp, "repair_results": [
        {"issue": "High RAM Usage", "action": action, "status": "failed"}]} for _ in range(count)]


# ---- ram_repair_options (real validation, history rule and safety gate) ----

def test_allowlisted_apps_become_exact_eligible_options():
    restart_only_chrome = {"chrome.exe": {"launch": None, "force": False}}
    with patch("config.RESTART_APPS", restart_only_chrome),          patch("agent.agent_controller.RESTART_APPS", restart_only_chrome):
        options = ram_repair_options(_inv([CHROME, UNLISTED, SLACK]), HIGH_RAM)
    assert {_keys(item) for item in options["eligible"]} == {
        ("close_approved_app", "chrome.exe", 5010),
        ("restart_approved_app", "chrome.exe", 5010),
        ("close_approved_app", "slack.exe", 6100),
    }
    # Not allowlisted -> never offered; restart only where RESTART_APPS allows it.
    assert all(item["target_process"] != "unlisted.exe" for item in options["eligible"] + options["blocked"])
    assert all(item["decision_source"] == "deterministic_rule" for item in options["eligible"])
    assert options["blocked"] == [] and options["checked_at"]


def test_below_threshold_blocks_every_option_with_reason():
    options = ram_repair_options(_inv([CHROME]), {"issues": [], "ram": 50.0})
    assert options["eligible"] == []
    assert len(options["blocked"]) == 2
    assert all("below the repair threshold" in item["reason"] for item in options["blocked"])


def test_history_block_for_repeatedly_ineffective_repair_is_kept():
    with patch("agent.history_context.load_records", return_value=_failed_runs("close_approved_app")):
        options = ram_repair_options(_inv([CHROME]), HIGH_RAM)
    assert [_keys(item) for item in options["eligible"]] == [("restart_approved_app", "chrome.exe", 5010)]
    assert [item["action"] for item in options["blocked"]] == ["close_approved_app"]
    assert options["blocked"][0]["reason"].startswith("History check:")


def test_protected_process_is_blocked():
    with patch("agent.agent_controller.PROTECTED_PROCESSES", {"chrome.exe"}):
        options = ram_repair_options(_inv([CHROME]), HIGH_RAM)
    assert options["eligible"] == []
    assert all("protected" in item["reason"] for item in options["blocked"])


def test_low_system_pid_is_blocked():
    app = {"name": "chrome.exe", "total_ram": 5.0, "process_count": 1, "processes": [{"pid": 4, "ram": 5.0}]}
    options = ram_repair_options(_inv([app]), HIGH_RAM)
    assert options["eligible"] == [] and len(options["blocked"]) == 2


@pytest.mark.parametrize("investigations", [
    [], [{"status": "failed", "tool": "analyze_high_ram", "reason": "x"}], _inv([UNLISTED]), _inv(None)])
def test_missing_or_unusable_evidence_offers_nothing(investigations):
    options = ram_repair_options(investigations, HIGH_RAM)
    assert options["eligible"] == [] and options["blocked"] == []


def test_ai_manual_review_does_not_hide_eligible_options():
    snapshot = {"ram": 90.0, "ram_available_gb": 1.0, "issues": ["High RAM Usage"]}
    evidence = {"analyze_high_ram": [CHROME],
                "analyze_ram_workload": {"startup_apps": [], "background_apps": [], "browsers": [], "errors": []}}
    ai = {"issue": "High RAM Usage", "selected_action": "manual_review",
          "root_cause": "RAM is within this PC's usual range", "reason": "History says usual."}
    with patch("agent.agent_controller.execute_investigation",
               side_effect=lambda tool: {"status": "completed", "tool": tool, "result": evidence[tool]}), \
         patch("agent.agent_controller.decide_healing_actions", return_value=[ai]):
        result = analyze_subsystem(snapshot, "RAM")
    # The AI result is unchanged; it is not forced to recommend a repair.
    assert result["decisions"][0]["selected_action"] == "manual_review"
    eligible = result["evidence"]["ram_repair_options"]["eligible"]
    assert ("close_approved_app", "chrome.exe", 5010) in {_keys(item) for item in eligible}


def test_options_failure_does_not_break_the_analysis():
    snapshot = {"ram": 90.0, "issues": []}
    with patch("agent.agent_controller.execute_investigation",
               side_effect=lambda tool: {"status": "completed", "tool": tool, "result": [CHROME]}), \
         patch("dashboard.analysis.ram_repair_options", side_effect=RuntimeError("boom")):
        result = analyze_subsystem(snapshot, "RAM")
    options = result["evidence"]["ram_repair_options"]
    assert options["eligible"] == [] and "RuntimeError" in options["error"]


# ---- Dashboard (AppTest) ----

def _analysis(ai_action="manual_review", eligible=None, blocked=None):
    eligible = eligible if eligible is not None else [
        {"action": "close_approved_app", "target_process": "chrome.exe", "target_pid": 5010,
         "memory_percent": 25.0, "decision_source": "deterministic_rule"}]
    ai = {"issue": "High RAM Usage", "selected_action": ai_action, "decision_source": "ai",
          "reason": "RAM is within this PC's usual range.",
          "target_process": "chrome.exe" if ai_action != "manual_review" else None,
          "target_pid": 5010 if ai_action != "manual_review" else None}
    return {"subsystem": "RAM", "snapshot": {"ram": 90.0}, "issues": ["High RAM Usage"],
            "investigations": [], "decisions": [ai], "diagnosis": "Mocked diagnosis",
            "analysis_error_traceback": None,
            "evidence": {"top_memory_applications": [CHROME],
                         "ram_repair_options": {"eligible": eligible, "blocked": blocked or [],
                                                "checked_at": "t1"}}}


@pytest.fixture
def dashboard():
    gib = 1024 ** 3
    services = {"services": [], "summary": {"running": 0, "stopped": 0, "unhealthy": 0}, "errors": []}
    with patch("psutil.cpu_percent", return_value=10), \
         patch("psutil.virtual_memory", return_value=SimpleNamespace(percent=90, available=1 * gib,
                                                                    total=8 * gib)), \
         patch("psutil.disk_usage", return_value=SimpleNamespace(percent=40, total=500 * gib,
                                                                used=200 * gib, free=300 * gib)), \
         patch("monitoring.network_monitor.check_network", return_value=NETWORK), \
         patch("monitoring.os_monitoring.get_os_info", return_value={"os_name": "Mock OS"}), \
         patch("monitoring.os_services.get_windows_services_status", return_value=services), \
         patch("agent.agent_controller.analyze_high_ram", return_value=[CHROME]) as fresh, \
         patch("healing.auto_repair.execute_auto_repair") as execute, \
         patch("logs.system_logs.save_system_log") as save:
        yield SimpleNamespace(fresh=fresh, execute=execute, save=save)


def _page(analysis):
    app = AppTest.from_file(str(APP_PATH))
    app.session_state["active_dashboard_page"] = "RAM Management"
    app.session_state["analysis"] = analysis
    return app.run(timeout=30)


def _text(app):
    return " ".join(str(item.value) for item in [*app.markdown, *app.info, *app.success,
                                                 *app.warning, *app.error, *app.caption])


def test_manual_review_and_eligible_repairs_are_shown_separately(dashboard):
    app = _page(_analysis(blocked=[{"action": "restart_approved_app", "target_process": "chrome.exe",
                                    "target_pid": None, "reason": "History check: worked in 0 of 4"}]))
    assert not app.exception
    text = _text(app)
    for heading in ("AI recommendation", "AI recommends manual review", "Available eligible repairs",
                    "Repairs blocked by Python safety rules"):
        assert heading in text
    assert "ram_option_approve" in {button.key for button in app.button}
    dashboard.execute.assert_not_called()


def test_ai_recommended_repair_is_labelled_as_ai(dashboard):
    app = _page(_analysis(ai_action="close_approved_app"))
    assert "AI recommended repair" in _text(app)
    assert "AI recommends manual review" not in _text(app)


def test_no_eligible_repairs_shows_no_approve_button(dashboard):
    app = _page(_analysis(eligible=[]))
    assert "No RAM repair is currently eligible" in _text(app)
    assert "ram_option_approve" not in {button.key for button in app.button}


def test_approve_runs_exact_target_once_and_logs_rule_source(dashboard):
    dashboard.execute.return_value = {"status": "completed", "message": "chrome.exe closed"}
    app = _page(_analysis())
    app.button(key="ram_option_approve").click().run(timeout=30)
    assert not app.exception
    kwargs = dashboard.execute.call_args.kwargs
    assert (kwargs["action"], kwargs["target_pid"], kwargs["target_process"]) == \
        ("close_approved_app", 5010, "chrome.exe")
    assert kwargs["approval"]["approved"] is True
    entry = dashboard.save.call_args.args[5][0]
    assert entry["decision_source"] == "deterministic_rule"
    # Replaying the same approval does not run the repair again.
    app.button(key="ram_option_approve").click().run(timeout=30)
    assert dashboard.execute.call_count == 1
    assert "already used" in _text(app)


def test_stale_pid_on_fresh_recheck_runs_nothing(dashboard):
    dashboard.fresh.return_value = [{**CHROME, "processes": [{"pid": 7777, "ram": 25.0}]}]
    app = _page(_analysis())
    app.button(key="ram_option_approve").click().run(timeout=30)
    dashboard.execute.assert_not_called()
    assert "no longer eligible" in _text(app)


def test_fresh_recheck_below_threshold_runs_nothing(dashboard):
    with patch("psutil.virtual_memory", return_value=SimpleNamespace(
            percent=40, available=5 * 1024 ** 3, total=8 * 1024 ** 3)):
        app = _page(_analysis())
        app.button(key="ram_option_approve").click().run(timeout=30)
    dashboard.execute.assert_not_called()
    assert "below the repair threshold" in _text(app)
