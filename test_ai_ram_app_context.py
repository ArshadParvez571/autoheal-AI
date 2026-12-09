"""RAM AI context: app details, the eligible-options rule and its dashboard warning.

All Windows readers, AI calls and repairs are mocked. The AI must recommend a
Python-eligible RAM repair whenever one exists; manual review stays possible
only with no eligible option, and Python validation still has the last word.
"""
import json
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent import agent_controller
from dashboard.analysis import analyze_subsystem
from monitoring import app_identity

NOW = 1_800_000_000.0
EXE = "C:\\Users\\someone\\AppData\\Local\\Chrome\\chrome.exe"
CHROME = {"name": "chrome.exe", "total_ram": 25.0, "process_count": 2,
          "processes": [{"pid": 5010, "ram": 15.0}, {"pid": 5011, "ram": 10.0}]}
CHROME_DETAILS = {"chrome.exe": {"rss": 1536 * 1024 * 1024, "create_times": {5010: NOW - 3600, 5011: NOW - 600},
                                 "exes": [EXE]}}
WORKLOAD = {"startup_apps": [{"entry_id": "HKCU:Run:Contoso", "name": "Contoso", "ram_mb": 300,
                              "running_now": True, "requires_admin": False}],
            "background_apps": [], "browsers": [], "errors": []}
HIGH_RAM = {"ram": 90.0, "ram_available_gb": 1.0, "issues": ["High RAM Usage"]}


def _readers(windows=(), foreground=None, version=None):
    return (patch.object(app_identity, "_window_pids", return_value=list(windows)),
            patch.object(app_identity, "_foreground_pid", return_value=foreground),
            patch.object(app_identity, "_file_version_info", return_value=version or {}))


def _describe(apps=(CHROME,), details=CHROME_DETAILS, samples=None, **readers):
    a, b, c = _readers(**readers)
    with a, b, c, patch.object(app_identity, "_recent_samples", return_value=samples or []):
        return app_identity.describe_apps(list(apps), details, now=NOW)


# ---- monitoring.app_identity ---------------------------------------------------

def test_app_details_say_what_the_app_is_and_how_it_is_used():
    [app] = _describe(windows=[5010, 5010, 9999], foreground=5011,
                      version={"FileDescription": "Google Chrome\x00", "CompanyName": "Google LLC"})
    assert (app["description"], app["publisher"]) == ("Google Chrome", "Google LLC")
    assert app["visible_windows"] == 2 and app["in_foreground"] is True
    assert app["memory_mb"] == 1536.0 and app["running_minutes"] == 60
    assert app["memory_trend"] == "unknown"
    # Original evidence is kept unchanged.
    assert {key: app[key] for key in CHROME} == CHROME


def test_exe_paths_and_window_titles_never_leave_the_module():
    [app] = _describe(windows=[5010], version={"FileDescription": "Google Chrome"})
    text = json.dumps(app)
    assert "AppData" not in text and "someone" not in text and "exe\"" not in text.replace("chrome.exe\"", "")


def test_unreadable_details_become_unknown_without_failing():
    def boom(*_args):
        raise OSError("denied")
    with patch.object(app_identity, "_window_pids", side_effect=boom), \
         patch.object(app_identity, "_foreground_pid", side_effect=boom), \
         patch.object(app_identity, "_file_version_info", side_effect=boom), \
         patch.object(app_identity, "_recent_samples", side_effect=boom):
        [app] = app_identity.describe_apps([CHROME], {}, now=NOW)
    assert app["description"] is None and app["publisher"] is None
    assert app["visible_windows"] is None and app["in_foreground"] is None
    assert app["memory_mb"] is None and app["running_minutes"] is None
    assert app["memory_trend"] == "unknown"


def test_long_or_unprintable_text_is_cleaned():
    [app] = _describe(version={"FileDescription": "A\x00B\n" + "x" * 200, "CompanyName": 7})
    assert app["description"].startswith("AB") and len(app["description"]) == 80
    assert app["publisher"] is None


def _samples(pid, create_time, start_mb, step_mb):
    return [{"t": NOW - 1200 + i * 150, "processes": [
        {"pid": pid, "name": "chrome.exe", "ct": create_time, "cpu": 1.0, "rss_mb": 1.0,
         "private_mb": start_mb + i * step_mb}]} for i in range(8)]


@pytest.mark.parametrize("step, expected", [(60.0, "growing"), (0.0, "not_growing")])
def test_memory_trend_comes_from_recent_samples(step, expected):
    [app] = _describe(samples=_samples(5010, NOW - 3600, 500.0, step))
    assert app["memory_trend"] == expected
    assert (app["growth_mb_per_hour"] is not None) == (expected == "growing")


def test_trend_ignores_a_reused_pid_from_another_process():
    [app] = _describe(samples=_samples(5010, NOW - 99999, 500.0, 60.0))
    assert app["memory_trend"] == "unknown"


# ---- analyze_high_ram -------------------------------------------------------------

def _proc(pid, name, percent, rss, exe):
    return SimpleNamespace(info={"pid": pid, "name": name, "memory_percent": percent,
                                 "memory_info": SimpleNamespace(rss=rss), "create_time": time.time() - 120,
                                 "exe": exe})


def test_analyze_high_ram_adds_details_but_keeps_its_shape():
    procs = [_proc(5010, "chrome.exe", 15.0, 1024 ** 3, EXE), _proc(5011, "chrome.exe", 10.0, 512 * 1024 ** 2, EXE)]
    with patch("psutil.process_iter", return_value=procs), \
         patch.object(app_identity, "_file_version_info", return_value={"FileDescription": "Google Chrome"}) as ver:
        [app] = agent_controller.analyze_high_ram()
    assert (app["name"], app["total_ram"], app["process_count"]) == ("chrome.exe", 25.0, 2)
    assert app["processes"] == [{"pid": 5010, "ram": 15.0}, {"pid": 5011, "ram": 10.0}]
    assert app["description"] == "Google Chrome" and app["memory_mb"] == 1536.0
    assert app["running_minutes"] == 2
    ver.assert_called_once_with(EXE)               # read once per exe path
    assert "AppData" not in json.dumps(app)


def test_analyze_high_ram_still_works_when_details_fail():
    procs = [_proc(5010, "chrome.exe", 15.0, 1024 ** 3, EXE)]
    with patch("psutil.process_iter", return_value=procs), \
         patch("monitoring.app_identity.describe_apps", side_effect=RuntimeError("x")):
        [app] = agent_controller.analyze_high_ram()
    assert app == {"name": "chrome.exe", "total_ram": 15.0, "process_count": 1,
                   "processes": [{"pid": 5010, "ram": 15.0}]}


# ---- prompt -------------------------------------------------------------------------

def _prompt(system_data):
    captured = {}

    def fake_request(_client, messages, **_kwargs):
        captured["prompt"] = messages[1]["content"]
        return {"status": "completed", "data": {"decisions": []}}
    with patch.object(agent_controller.ai_engine, "request_json", side_effect=fake_request):
        agent_controller.decide_healing_actions(system_data, [])
    return captured["prompt"]


def test_rule_section_is_added_only_with_eligible_options():
    options = [{"action": "close_approved_app", "target_process": "chrome.exe", "target_pid": 5010}]
    with_options = _prompt({"issues": ["High RAM Usage"], "ram": 90, "eligible_repair_options": options})
    assert "ELIGIBLE RAM REPAIRS" in with_options
    assert "Do not select manual_review for \"High RAM Usage\" while this list has options." in with_options
    assert "NOT a reason for manual_review" in with_options


@pytest.mark.parametrize("system_data", [
    {"issues": ["High CPU Usage"], "cpu": 95},
    {"issues": ["Network Issue"], "network": {}},
    {"issues": ["High RAM Usage"], "ram": 90},
    {"issues": ["High RAM Usage"], "ram": 90, "eligible_repair_options": []},
])
def test_other_prompts_are_unchanged(system_data):
    prompt = _prompt(system_data)
    assert "ELIGIBLE RAM REPAIRS" not in prompt
    assert "Use no_action only when nothing needs repair.\n\nRULES:" in prompt


# ---- dashboard analysis -----------------------------------------------------------

def _analyze(ai_decision, apps=(CHROME,)):
    evidence = {"analyze_high_ram": list(apps), "analyze_ram_workload": WORKLOAD}
    with patch("agent.agent_controller.execute_investigation",
               side_effect=lambda tool: {"status": "completed", "tool": tool, "result": evidence[tool]}), \
         patch("agent.agent_controller.decide_healing_actions", return_value=[ai_decision]) as decide, \
         patch("agent.ai_engine.record_telemetry") as telemetry:
        result = analyze_subsystem(HIGH_RAM, "RAM")
    return result, decide.call_args.args[0], telemetry


def _ai(action, **fields):
    return {"issue": "High RAM Usage", "selected_action": action, "decision_source": "ai",
            "root_cause": "mocked", "reason": "mocked", **fields}


def test_ai_receives_python_eligible_options():
    _result, system_data, _telemetry = _analyze(_ai("manual_review"))
    options = system_data["eligible_repair_options"]
    assert {(item["action"], item.get("target_process"), item.get("target_pid"), item.get("target_device"))
            for item in options} == {
        ("close_approved_app", "chrome.exe", 5010, None),
        ("restart_approved_app", "chrome.exe", 5010, None),
        ("disable_startup_app", None, None, "HKCU:Run:Contoso"),
    }


def test_ai_manual_review_with_options_is_flagged_not_replaced():
    result, _system_data, telemetry = _analyze(_ai("manual_review"))
    decision = result["decisions"][0]
    assert decision["selected_action"] == "manual_review"      # never rewritten
    assert decision["ai_ignored_eligible_options"] == 3
    events = [call.args[0] for call in telemetry.call_args_list]
    assert {"event": "ram_rule_not_followed", "domain": "console", "eligible_options": 3} in events
    # The user's own choices are still listed.
    assert result["evidence"]["ram_repair_options"]["eligible"]


def test_ai_pick_from_the_list_is_kept_and_not_flagged():
    result, _system_data, _telemetry = _analyze(
        _ai("restart_approved_app", target_process="chrome.exe", target_pid=5010))
    decision = result["decisions"][0]
    assert (decision["selected_action"], decision["target_pid"]) == ("restart_approved_app", 5010)
    assert "ai_ignored_eligible_options" not in decision


def test_invalid_ai_pick_is_still_rejected_by_python():
    result, _system_data, _telemetry = _analyze(
        _ai("close_approved_app", target_process="chrome.exe", target_pid=9999))
    decision = result["decisions"][0]
    assert decision["selected_action"] == "manual_review"
    assert "PID does not belong" in decision["reason"]
    assert "ai_ignored_eligible_options" not in decision      # the AI did pick a repair


def test_no_eligible_option_keeps_plain_manual_review():
    unlisted = {"name": "unlisted.exe", "total_ram": 40.0, "process_count": 1,
                "processes": [{"pid": 5020, "ram": 40.0}]}
    with patch("dashboard.analysis.ram_workload_options", return_value=[]):
        result, system_data, telemetry = _analyze(_ai("manual_review"), apps=[unlisted])
    assert "eligible_repair_options" not in system_data
    assert "ai_ignored_eligible_options" not in result["decisions"][0]
    assert all(call.args[0].get("event") != "ram_rule_not_followed" for call in telemetry.call_args_list)


# ---- dashboard warning ------------------------------------------------------------

def test_dashboard_shows_warning_when_ai_ignored_options():
    from test_dashboard_ram_repair_options import _analysis, _page, _text, dashboard  # noqa: F401
    analysis = _analysis()
    analysis["decisions"][0]["ai_ignored_eligible_options"] = 3
    with patch("psutil.cpu_percent", return_value=10), \
         patch("psutil.virtual_memory", return_value=SimpleNamespace(percent=90, available=1024 ** 3,
                                                                    total=8 * 1024 ** 3)), \
         patch("psutil.disk_usage", return_value=SimpleNamespace(percent=40, total=500 * 1024 ** 3,
                                                                used=200 * 1024 ** 3, free=300 * 1024 ** 3)), \
         patch("monitoring.network_monitor.check_network",
               return_value=__import__("test_dashboard_workload_repairs").NETWORK), \
         patch("monitoring.os_monitoring.get_os_info", return_value={"os_name": "Mock OS"}), \
         patch("monitoring.os_services.get_windows_services_status",
               return_value={"services": [], "summary": {}, "errors": []}), \
         patch("healing.auto_repair.execute_auto_repair") as execute:
        app = _page(analysis)
    assert not app.exception
    assert "although 3 repair(s) are eligible" in _text(app)
    assert "ram_option_approve" in {button.key for button in app.button}   # manual choice stays
    execute.assert_not_called()
