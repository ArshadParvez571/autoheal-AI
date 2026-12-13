"""'Propose repair' reuses a recent 'Analyze' result instead of a second AI call."""

import ast
import time
import uuid
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import config
from dashboard.analysis import reusable_analysis


APP_PATH = Path(__file__).parent / "dashboard" / "app.py"
APP_TREE = ast.parse(APP_PATH.read_text(encoding="utf-8"), filename=str(APP_PATH))
NOW = 1_000_000.0


class _State(dict):
    """Minimal stand-in for st.session_state (dict + attribute access)."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as error:
            raise AttributeError(name) from error

    def __setattr__(self, name, value):
        self[name] = value


def _state(**overrides):
    state = {
        "subsystem": "RAM", "issues": ["High RAM Usage"], "analyzed_at": NOW - 30,
        "decisions": [{"issue": "High RAM Usage", "selected_action": "close_approved_app",
                       "target_pid": 4321, "target_process": "slack.exe",
                       "decision_source": "ai"}],
        "snapshot": {"ram": 91.0}, "investigations": [{"tool": "analyze_high_ram"}],
        "diagnosis": "Slack uses the most memory.", "analysis_error_traceback": None,
    }
    state.update(overrides)
    return state


def _app_functions(*names, **namespace):
    nodes = [node for node in APP_TREE.body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == set(names)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(APP_PATH), "exec"), namespace)
    return namespace


# ---------- reusable_analysis (pure rule) ----------

def test_recent_analysis_of_same_subsystem_is_reused():
    state = _state()
    assert reusable_analysis(state, "RAM", NOW, 120) is state


def test_analysis_at_exact_age_limit_is_reused():
    assert reusable_analysis(_state(analyzed_at=NOW - 120), "RAM", NOW, 120) is not None


@pytest.mark.parametrize("overrides, subsystem, reason", [
    ({}, "CPU", "other subsystem"),
    ({"analyzed_at": NOW - 121}, "RAM", "too old"),
    ({"analyzed_at": NOW + 5}, "RAM", "clock went backwards"),
    ({"analyzed_at": None}, "RAM", "no timestamp (older session state)"),
    ({"analyzed_at": "recent"}, "RAM", "bad timestamp type"),
    ({"analyzed_at": True}, "RAM", "bool is not a timestamp"),
    ({"analysis_error_traceback": "Traceback ..."}, "RAM", "AI/decision failed: retry"),
    ({"issues": []}, "RAM", "no active issue at analysis time"),
    ({"decisions": []}, "RAM", "no decision to reuse"),
])
def test_analysis_is_not_reused(overrides, subsystem, reason):
    assert reusable_analysis(_state(**overrides), subsystem, NOW, 120) is None, reason


@pytest.mark.parametrize("state", [None, "RAM", [], {}])
def test_missing_or_malformed_state_is_not_reused(state):
    assert reusable_analysis(state, "RAM", NOW, 120) is None


def test_reuse_window_is_configured():
    assert config.ANALYSIS_REUSE_SECONDS == 120


# ---------- dashboard wiring ----------

def test_analyze_records_when_it_ran():
    state = _State()
    ns = _app_functions("analyze", st=MagicMock(session_state=state), time=time,
                        collect_snapshot=lambda: {"ram": 91.0},
                        build_subsystem_analysis=lambda snap, sub: {"subsystem": sub})
    before = time.time()
    result = ns["analyze"]("RAM")
    assert before <= result["analyzed_at"] <= time.time()
    assert state.analysis is result


def _stage(session_state, analyze):
    ns = _app_functions("stage_heal", st=MagicMock(session_state=session_state),
                        time=MagicMock(time=lambda: NOW), uuid=uuid, analyze=analyze)
    ns["stage_heal"]("RAM")
    return session_state.pending_heal


def test_propose_reuses_recent_analysis_without_new_ai_call():
    analyze = MagicMock(side_effect=AssertionError("analysis must not run again"))
    pending = _stage(_State(analysis=_state()), analyze)
    analyze.assert_not_called()
    assert pending["decisions"][0]["target_process"] == "slack.exe"
    assert pending["reused_analysis_age"] == 30
    # The exact-target approval is still built for the reused decision.
    assert pending["approval_request"]["action"] == "close_approved_app"
    assert pending["approval_request"]["target_pid"] == 4321


@pytest.mark.parametrize("old_state", [
    None,
    _state(analyzed_at=NOW - 600),
    _state(subsystem="CPU"),
    _state(analysis_error_traceback="Traceback ..."),
])
def test_propose_runs_fresh_analysis_when_nothing_reusable(old_state):
    fresh = _state(analyzed_at=NOW, diagnosis="fresh")
    analyze = MagicMock(return_value=fresh)
    pending = _stage(_State(analysis=old_state), analyze)
    analyze.assert_called_once_with("RAM")
    assert pending["diagnosis"] == "fresh"
    assert pending["reused_analysis_age"] is None


def test_approval_still_revalidates_with_fresh_evidence():
    """Reuse is safe only because execution re-investigates and re-reviews."""
    source = ast.get_source_segment(APP_PATH.read_text(encoding="utf-8"), next(
        node for node in APP_TREE.body
        if isinstance(node, ast.FunctionDef) and node.name == "execute_pending"))
    assert 'timed("fresh_investigation"' in source
    assert "decision_engine.review(" in source
