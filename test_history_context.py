"""History context for AI decisions: baseline, persistence, past repair outcomes,
and the Python rule that blocks repeatedly ineffective repairs (never allows more).

All history here is synthetic; conftest.py points the real reader at an empty temp path.
"""

import inspect
import json
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

from agent import agent_controller, decision_engine, history_context as hc

NOW = datetime(2026, 12, 9, 12, 0, 0)


def record(hours_ago, issues=(), ram=None, cpu=None, repairs=()):
    return {"timestamp": (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%d %H:%M:%S"),
            "detected_issues": list(issues), "ram_usage": ram, "cpu_usage": cpu,
            "repair_results": [{"issue": issue, "action": action, "status": status}
                               for issue, action, status in repairs]}


def ram_runs(statuses, action="close_approved_brave", issue="High RAM Usage"):
    return [record(i + 1, [issue], ram=85, repairs=[(issue, action, status)])
            for i, status in enumerate(statuses)]


# ---------- loading ----------

def test_missing_corrupt_or_wrong_shape_history_is_empty(tmp_path):
    assert hc.load_records(tmp_path / "missing.json") == []
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert hc.load_records(bad) == []
    obj = tmp_path / "obj.json"
    obj.write_text('{"a": 1}', encoding="utf-8")
    assert hc.load_records(obj) == []
    good = tmp_path / "good.json"
    good.write_text(json.dumps([{"timestamp": "x"}, "junk"]), encoding="utf-8")
    assert hc.load_records(good) == [{"timestamp": "x"}]


def test_tests_never_read_the_real_history():
    assert not hc.HISTORY_PATH.exists()


# ---------- baseline ----------

def _ctx(records, **system):
    system.setdefault("issues", ["High RAM Usage"])
    return hc.build_history_context(records, system, now=NOW)


def test_baseline_marks_value_inside_this_pcs_usual_range():
    records = [record(i, ["High RAM Usage"], ram=v) for i, v in enumerate([80, 82, 84, 86, 88])]
    baseline = _ctx(records, ram=85)["issues"]["High RAM Usage"]["baseline"]
    assert baseline["median"] == 84 and baseline["samples"] == 5
    assert baseline["assessment"] == "within_this_pc_usual_range"


def test_baseline_marks_value_above_usual_range():
    records = [record(i, ram=v) for i, v in enumerate([40, 42, 44, 46, 48])]
    assert _ctx(records, ram=95)["issues"]["High RAM Usage"]["baseline"]["assessment"] == \
        "above_this_pc_usual_range"


@pytest.mark.parametrize("values,current,expected", [
    ([80, 81], 85, "not_enough_history"),
    ([80, 81, 82], None, "current_value_unavailable"),
    ([80, 81, 82], "n/a", "current_value_unavailable"),
])
def test_baseline_never_guesses(values, current, expected):
    records = [record(i, ram=v) for i, v in enumerate(values)]
    assert _ctx(records, ram=current)["issues"]["High RAM Usage"]["baseline"]["assessment"] == expected


def test_records_outside_the_window_or_undated_are_ignored():
    records = [record(24 * 40, ram=10), {"timestamp": "garbage", "ram_usage": 10},
               record(1, ram=80), record(2, ram=82), record(3, ram=84)]
    context = _ctx(records, ram=83)
    assert context["records_in_window"] == 3
    assert context["issues"]["High RAM Usage"]["baseline"]["median"] == 82


# ---------- persistence ----------

def test_persistence_counts_recent_checks():
    records = [record(i, ["High RAM Usage"] if i < 7 else []) for i in range(12)]
    persistence = _ctx(records)["issues"]["High RAM Usage"]["persistence"]
    assert persistence["recent_checks"] == 10
    assert persistence["flagged_in_recent_checks"] == 7
    assert persistence["last_seen_before_now"] == "2026-12-09 12:00:00"


def test_network_issue_has_persistence_but_no_metric_baseline():
    context = hc.build_history_context([record(1, ["Network Issue"])],
                                       {"issues": ["Network Issue"]}, now=NOW)
    entry = context["issues"]["Network Issue"]
    assert "baseline" not in entry and entry["persistence"]["flagged_in_recent_checks"] == 1


def test_no_history_gives_an_honest_empty_summary():
    context = _ctx([], ram=90)
    entry = context["issues"]["High RAM Usage"]
    assert context["records_in_window"] == 0
    assert entry["past_repairs"] == {}
    assert entry["baseline"]["assessment"] == "not_enough_history"


# ---------- past repairs ----------

def test_past_repairs_group_real_outcomes_and_scope_by_issue():
    records = ram_runs(["completed", "partial", "partial", "rejected", "failed"])
    records.append(record(9, ["High CPU Usage"], repairs=[
        ("High CPU Usage", "close_approved_brave", "completed")]))
    records.append(record(10, repairs=[("High RAM Usage", "start_windows_service", "failed")]))
    stats = _ctx(records)["issues"]["High RAM Usage"]["past_repairs"]
    assert set(stats) == {"close_approved_brave"}          # OS actions are not included
    brave = stats["close_approved_brave"]
    assert (brave["worked"], brave["did_not_work"], brave["not_run"], brave["runs"]) == (1, 3, 1, 4)
    assert brave["success_rate"] == 0.25


def test_combined_issue_strings_count_for_each_issue():
    records = [record(1, repairs=[("High CPU Usage, High RAM Usage", "close_approved_brave", "partial")])]
    for issue in ("High CPU Usage", "High RAM Usage"):
        stats = hc.build_history_context(records, {"issues": [issue]}, now=NOW)
        assert stats["issues"][issue]["past_repairs"]["close_approved_brave"]["did_not_work"] == 1


@pytest.mark.parametrize("statuses,expected", [
    (["partial"] * 4, True),                       # 0 of 4 worked
    (["partial"] * 3, False),                      # too few runs to judge
    (["completed"] + ["partial"] * 3, False),      # exactly 25% is not below the limit
    (["completed"] + ["partial"] * 4, True),       # 20%
    (["rejected"] * 6, False),                     # never ran: no evidence it fails
    (["completed"] * 5, False),
])
def test_repeatedly_ineffective_boundaries(statuses, expected):
    stats = _ctx(ram_runs(statuses))["issues"]["High RAM Usage"]["past_repairs"]
    assert stats["close_approved_brave"]["repeatedly_ineffective"] is expected


# ---------- the Python rule ----------

def _decision(action="close_approved_brave", issue="High RAM Usage"):
    return {"issue": issue, "selected_action": action, "target_process": "brave.exe",
            "reason": "AI reason"}


def test_rule_blocks_a_repeatedly_ineffective_repair():
    result = hc.apply_ineffective_rule(_decision(), ram_runs(["partial"] * 5), now=NOW)
    assert result["selected_action"] == "manual_review"
    assert result["blocked_action"] == "close_approved_brave"
    assert "0 of 5" in result["reason"]
    assert result["history_block"]["runs"] == 5


def test_rule_keeps_a_repair_that_works():
    decision = _decision()
    assert hc.apply_ineffective_rule(decision, ram_runs(["completed"] * 5), now=NOW) is decision


def test_rule_ignores_failures_for_a_different_issue():
    records = ram_runs(["partial"] * 5, issue="High CPU Usage")
    assert hc.apply_ineffective_rule(_decision(), records, now=NOW)["selected_action"] == \
        "close_approved_brave"


def test_rule_matches_by_action_when_issue_is_unknown():
    result = hc.apply_ineffective_rule(_decision(issue="Unknown"), ram_runs(["partial"] * 5), now=NOW)
    assert result["selected_action"] == "manual_review"


@pytest.mark.parametrize("action", ["manual_review", "no_action", "start_windows_service",
                                    "rescan_windows_device"])
def test_rule_never_touches_non_resource_actions(action):
    records = ram_runs(["partial"] * 6, action=action)
    decision = _decision(action=action)
    assert hc.apply_ineffective_rule(decision, records, now=NOW) is decision


def test_rule_ignores_old_failures_outside_the_window():
    old = [record(24 * 40 + i, ["High RAM Usage"], repairs=[
        ("High RAM Usage", "close_approved_brave", "partial")]) for i in range(6)]
    assert hc.apply_ineffective_rule(_decision(), old, now=NOW)["selected_action"] == \
        "close_approved_brave"


def test_rule_handles_bad_input():
    assert hc.apply_ineffective_rule(None, []) is None
    assert hc.apply_ineffective_rule(_decision(), [])["selected_action"] == "close_approved_brave"


# ---------- integration with the decision engine ----------

def _recent(statuses, action="close_approved_brave"):
    """Like ram_runs but relative to the real clock (the engine uses datetime.now())."""
    now = datetime.now()
    return [{"timestamp": (now - timedelta(hours=i + 1)).strftime("%Y-%m-%d %H:%M:%S"),
             "detected_issues": ["High RAM Usage"], "ram_usage": 85,
             "repair_results": [{"issue": "High RAM Usage", "action": action, "status": s}]}
            for i, s in enumerate(statuses)]


@pytest.fixture
def identity_validation():
    with patch.object(agent_controller, "validate_decision", side_effect=lambda d, *a, **k: d), \
         patch("healing.safety_gate._is_admin", new=lambda: True):
        yield


def test_review_blocks_before_any_approval_request(identity_validation):
    [entry] = decision_engine.review("console", [_decision()], {"issues": ["High RAM Usage"]}, [],
                                     history_records=_recent(["partial"] * 5), admin=True,
                                     remote_session=False)
    assert entry["decision"]["selected_action"] == "manual_review"
    assert entry["validation"]["changed"] is True
    assert entry["approval_request"] is None and entry["executed"] is False


def test_review_reads_the_history_file_when_not_given(identity_validation, tmp_path):
    path = tmp_path / "system_history.json"
    path.write_text(json.dumps(_recent(["partial"] * 5)), encoding="utf-8")
    with patch.object(hc, "HISTORY_PATH", path):
        [entry] = decision_engine.review("console", [_decision()], {"issues": ["High RAM Usage"]}, [],
                                         admin=True, remote_session=False)
    assert entry["decision"]["selected_action"] == "manual_review"


def test_review_without_bad_history_is_unchanged(identity_validation):
    [entry] = decision_engine.review("console", [_decision()], {"issues": ["High RAM Usage"]}, [],
                                     history_records=[], admin=True, remote_session=False)
    assert entry["decision"]["selected_action"] == "close_approved_brave"


def test_os_domain_is_not_affected():
    proposal = {"issue": "High RAM Usage", "selected_action": "close_approved_brave"}
    with patch.object(agent_controller, "validate_os_decision", side_effect=lambda d, *a, **k: d), \
         patch.object(hc, "apply_ineffective_rule") as rule:
        decision_engine.review("os", [proposal], {}, [], history_records=_recent(["partial"] * 5))
    rule.assert_not_called()


def test_decide_gives_the_ai_history_and_python_still_blocks(identity_validation, tmp_path):
    path = tmp_path / "system_history.json"
    path.write_text(json.dumps(_recent(["partial"] * 5)), encoding="utf-8")
    with patch.object(hc, "HISTORY_PATH", path), \
         patch.object(agent_controller, "decide_healing_actions",
                      return_value=[_decision()]) as ai:
        result = decision_engine.decide("console", {"issues": ["High RAM Usage"], "ram": 86}, [],
                                        admin=True, remote_session=False)
    sent = ai.call_args.args[0]
    past = sent["history_context"]["issues"]["High RAM Usage"]["past_repairs"]
    assert past["close_approved_brave"]["repeatedly_ineffective"] is True
    [entry] = result["decisions"]
    assert entry["proposal"]["selected_action"] == "close_approved_brave"   # what the AI said
    assert entry["decision"]["selected_action"] == "manual_review"         # what Python allowed
    assert entry["status"] != "awaiting_approval"


def test_decide_still_works_if_the_summary_fails(identity_validation):
    with patch.object(hc, "build_history_context", side_effect=RuntimeError("boom")), \
         patch.object(agent_controller, "decide_healing_actions",
                      return_value=[_decision()]) as ai:
        decision_engine.decide("console", {"issues": ["High RAM Usage"]}, [],
                               admin=True, remote_session=False)
    assert "history_context" not in ai.call_args.args[0]


def test_os_decide_gets_no_history_context():
    with patch.object(agent_controller, "decide_os_healing_actions", return_value=[]) as ai:
        decision_engine.decide("os", {"issues": []}, [])
    assert "history_context" not in ai.call_args.args[0]


def test_prompt_tells_the_ai_how_to_use_history():
    source = inspect.getsource(agent_controller.decide_healing_actions)
    assert "history_context" in source
    assert "Never select an action marked repeatedly_ineffective" in source
    assert "within_this_pc_usual_range" in source


# ---------- CPU repairs count only a measured improvement ----------

def cpu_record(hours_ago, cpu_status=None, where="entry"):
    entry = {"issue": "High CPU Usage", "action": "reduce_process_priority", "status": "completed"}
    rec = record(hours_ago, ["High CPU Usage"], cpu=40)
    rec["repair_results"] = [entry]
    if cpu_status is None:
        return rec
    verification = {"cpu_verification": {"status": cpu_status}}
    if where == "entry":
        entry.update(verification)
    elif where == "repairs":            # agent_details.repairs[i].repair_result
        rec["agent_details"] = {"repairs": [{"repair_result": verification}]}
    else:                               # legacy agent_details.repair_result without "action"
        rec["agent_details"] = {"repair_result": verification}
    return rec


def _cpu_stats(records):
    context = hc.build_history_context(records, {"issues": ["High CPU Usage"]}, now=NOW)
    return context["issues"]["High CPU Usage"]["past_repairs"]["reduce_process_priority"]


@pytest.mark.parametrize("where", ["entry", "repairs", "legacy"])
@pytest.mark.parametrize("cpu_status,bucket", [
    ("both_improved", "worked"), ("process_improved", "worked"), ("system_improved", "worked"),
    ("improved", "worked"), ("worsened", "did_not_work"), ("no_significant_change", "did_not_work"),
    ("mixed_result", "did_not_work"), ("not_measured", "unverified"),
])
def test_priority_change_counts_by_measured_cpu(where, cpu_status, bucket):
    stats = _cpu_stats([cpu_record(1, cpu_status, where)])
    assert stats[bucket] == 1
    assert stats["worked"] + stats["did_not_work"] + stats["unverified"] == 1


def test_priority_change_without_measurement_is_unverified_not_success():
    stats = _cpu_stats([cpu_record(i + 1) for i in range(10)])
    assert (stats["worked"], stats["unverified"], stats["runs"]) == (0, 10, 0)
    assert stats["success_rate"] is None and stats["repeatedly_ineffective"] is False


def test_priority_change_that_never_lowers_cpu_is_blocked():
    records = [cpu_record(i + 1, "worsened") for i in range(4)] + [cpu_record(9)]
    assert _cpu_stats(records)["repeatedly_ineffective"] is True
    decision = {"issue": "High CPU Usage", "selected_action": "reduce_process_priority"}
    assert hc.apply_ineffective_rule(decision, records, now=NOW)["selected_action"] == "manual_review"


def test_failed_priority_change_still_counts_as_did_not_work():
    rec = cpu_record(1)
    rec["repair_results"][0]["status"] = "failed"
    assert _cpu_stats([rec])["did_not_work"] == 1
