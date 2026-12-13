"""Phase 3: running as a separate app on another PC (all mocked, nothing changes this PC)."""

import json
import re
import shutil
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import config
from agent import ai_engine
from healing import auto_repair, read_only, repair_lock, safety_gate
from healing.repair_approval import build_approval_request
from monitoring import target_pc as tp
from tools import build_portable as bp


PROJECT_ROOT = Path(__file__).resolve().parent


@pytest.fixture(autouse=True)
def isolated_lock(monkeypatch, tmp_path):
    monkeypatch.setattr(repair_lock, "LOCK_PATH", tmp_path / "autoheal_repair.lock")


@pytest.fixture
def healing_on(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "READ_ONLY_MODE", False)
    monkeypatch.delenv(read_only.ENV_VAR, raising=False)
    monkeypatch.setattr(read_only, "MARKER_FILE", tmp_path / "READ_ONLY")


@pytest.fixture(scope="module")
def packages(tmp_path_factory):
    return bp.build_all(tmp_path_factory.mktemp("app_editions"))


def _approval(action, **target):
    return {**build_approval_request(action, **target), "approved": True}


# ---------- one repair at a time on this PC ----------

def test_lock_is_reentrant_in_the_same_thread():
    with repair_lock.machine_repair_lock() as outer:
        with repair_lock.machine_repair_lock() as inner:
            assert outer is True and inner is True
    with repair_lock.machine_repair_lock() as again:
        assert again is True                                      # released afterwards


def test_lock_busy_for_another_thread():
    results = []
    with repair_lock.machine_repair_lock():
        worker = threading.Thread(target=lambda: results.append(
            repair_lock.machine_repair_lock().__enter__()))
        worker.start()
        worker.join()
    assert results == [False]


def test_lock_busy_when_another_window_holds_the_file(tmp_path):
    import msvcrt
    other = open(repair_lock.LOCK_PATH, "a+b")                    # simulates a second AutoHeal process
    try:
        other.seek(0)
        msvcrt.locking(other.fileno(), msvcrt.LK_NBLCK, 1)
        with repair_lock.machine_repair_lock() as acquired:
            assert acquired is False
    finally:
        other.seek(0)
        msvcrt.locking(other.fileno(), msvcrt.LK_UNLCK, 1)
        other.close()
    with repair_lock.machine_repair_lock() as acquired:
        assert acquired is True


def test_unusable_lock_file_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(repair_lock, "LOCK_PATH", tmp_path / "missing-folder" / "x.lock")
    with repair_lock.machine_repair_lock() as acquired:
        assert acquired is False


def test_approved_repair_is_refused_while_another_repair_runs(healing_on, monkeypatch):
    gate = MagicMock(side_effect=AssertionError("must not reach the gate while busy"))
    monkeypatch.setattr(safety_gate, "execution_preflight", gate)
    outcome = []
    with repair_lock.machine_repair_lock():
        worker = threading.Thread(target=lambda: outcome.append(auto_repair.execute_auto_repair(
            "temp_cleanup", {}, approval=_approval("temp_cleanup"))))
        worker.start()
        worker.join()
    result = outcome[0]
    assert result["status"] == "blocked" and result["repair_lock_busy"] is True
    assert result["execution_attempted"] is False and "Another AutoHeal repair" in result["reason"]


def test_unapproved_calls_do_not_need_the_lock(healing_on):
    with repair_lock.machine_repair_lock():
        holder = []
        worker = threading.Thread(target=lambda: holder.append(auto_repair.execute_auto_repair(
            "reduce_process_priority", {"cpu": 99}, target_pid=4321, target_process="notepad.exe")))
        worker.start()
        worker.join()
    assert holder[0]["status"] == "awaiting_approval"


def test_lock_is_released_after_a_failed_repair(healing_on, monkeypatch):
    monkeypatch.setattr(safety_gate, "execution_preflight", MagicMock(side_effect=RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        auto_repair.execute_auto_repair("temp_cleanup", {}, approval=_approval("temp_cleanup"))
    with repair_lock.machine_repair_lock() as acquired:
        assert acquired is True


def test_read_only_still_wins_before_the_lock(monkeypatch):
    monkeypatch.setattr(config, "READ_ONLY_MODE", True)
    monkeypatch.setattr(repair_lock, "machine_repair_lock", MagicMock(side_effect=AssertionError))
    result = auto_repair.execute_auto_repair("temp_cleanup", {}, approval=_approval("temp_cleanup"))
    assert result["read_only"] is True


def test_approved_repair_still_goes_through_the_gate_with_the_lock(healing_on, monkeypatch):
    gate = MagicMock(return_value={"passed": False, "repair": True, "checks": [],
                                   "blocked_reasons": ["needs administrator"]})
    monkeypatch.setattr(safety_gate, "execution_preflight", gate)
    result = auto_repair.execute_auto_repair("start_windows_service", {},
                                             approval=_approval("start_windows_service", target_device="Audiosrv"),
                                             target_device="Audiosrv")
    gate.assert_called_once()
    assert result["status"] == "blocked"


# ---------- administrator rights ----------

def _identity(**overrides):
    return {"mode": "healing", "is_admin": False, **overrides}


def test_admin_hint_only_in_healing_mode_without_admin(monkeypatch, tmp_path):
    (tmp_path / tp.ADMIN_START_SCRIPT).write_text("x", encoding="utf-8")
    monkeypatch.setattr(tp, "PROJECT_ROOT", tmp_path)
    needs = {"start_windows_service": tp.NEEDS_ADMIN, "temp_cleanup": tp.AVAILABLE}
    hint = tp.admin_start_hint(_identity(), needs)
    assert tp.ADMIN_START_SCRIPT in hint and "approval" in hint
    assert tp.admin_start_hint(_identity(is_admin=True), needs) is None
    assert tp.admin_start_hint(_identity(mode="read-only"), needs) is None
    assert tp.admin_start_hint(_identity(mode="development"), needs) is None
    assert tp.admin_start_hint(_identity(), {"temp_cleanup": tp.AVAILABLE}) is None


def test_no_admin_hint_without_the_start_file(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "PROJECT_ROOT", tmp_path)
    assert tp.admin_start_hint(_identity(), {"x": tp.NEEDS_ADMIN}) is None


def test_admin_start_file_name_matches_the_builder():
    assert bp.ADMIN_START_SCRIPT == tp.ADMIN_START_SCRIPT


def test_admin_start_file_only_in_the_healing_package(packages):
    assert (packages["healing"][0] / bp.ADMIN_START_SCRIPT).is_file()
    assert not (packages["read-only"][0] / bp.ADMIN_START_SCRIPT).exists()


def test_admin_start_file_asks_windows_and_never_bypasses_approval(packages):
    text = (packages["healing"][0] / bp.ADMIN_START_SCRIPT).read_text(encoding="utf-8")
    assert "-Verb RunAs" in text and "net session" in text           # UAC prompt, only if not admin
    assert "$env:AH_SELF" in text                                    # no path pasted into PowerShell code
    assert "AUTOHEAL_READ_ONLY" not in text
    assert "approval" in text and "dashboard\\app.py" in text
    assert b"\r\n" in (packages["healing"][0] / bp.ADMIN_START_SCRIPT).read_bytes()


@pytest.mark.parametrize("edition", ["read-only", "healing"])
def test_normal_start_never_asks_for_admin(packages, edition):
    text = (packages[edition][0] / "Start AutoHeal.bat").read_text(encoding="utf-8").lower()
    assert "runas" not in text and "net session" not in text
    assert "import streamlit" in text                                # detects a moved/broken environment


def test_dashboard_shows_the_admin_hint():
    source = (PROJECT_ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert "admin_start_hint(identity, availability)" in source


# ---------- setup on another PC ----------

@pytest.mark.parametrize("edition", ["read-only", "healing"])
def test_setup_finds_python_and_runs_the_self_check(packages, edition):
    text = (packages[edition][0] / "Setup.bat").read_text(encoding="utf-8")
    assert "for %%V in (3.15 3.14 3.13 3.12)" in text and "set \"PYCMD=python\"" in text
    assert "self_check.py" in text and "rmdir /s /q \".venv\"" in text
    assert "tested with Python 3.15" in text


def test_self_check_passes_in_the_package(packages, monkeypatch):
    import runpy, sys
    package_dir = packages["healing"][0]
    monkeypatch.setattr(sys, "path", list(sys.path))
    namespace = runpy.run_path(str(package_dir / "self_check.py"))
    assert namespace["main"]() == 0


def test_self_check_reports_broken_code(packages, tmp_path, capsys):
    import runpy
    copy = tmp_path / "copy"
    shutil.copytree(packages["healing"][0], copy)
    (copy / "healing" / "broken.py").write_text("def x(:\n", encoding="utf-8")
    namespace = runpy.run_path(str(copy / "self_check.py"))
    assert namespace["main"]() == 1
    assert "broken.py" in capsys.readouterr().out


@pytest.mark.parametrize("edition, sabotage, message", [
    ("read-only", lambda d: (d / bp.ADMIN_START_SCRIPT).write_text("x", encoding="utf-8"),
     "must not contain an administrator start file"),
    ("healing", lambda d: (d / bp.ADMIN_START_SCRIPT).unlink(), "missing"),
    ("healing", lambda d: (d / "self_check.py").unlink(), "self_check.py missing"),
    ("healing", lambda d: (d / "Start AutoHeal.bat").write_text("powershell -Verb RunAs", encoding="utf-8"),
     "must never ask for administrator"),
])
def test_verify_package_enforces_the_new_files(packages, tmp_path, edition, sabotage, message):
    copy = tmp_path / "copy"
    shutil.copytree(packages[edition][0], copy)
    sabotage(copy)
    with pytest.raises(RuntimeError, match=re.escape(message)):
        bp.verify_package(copy, edition)


# ---------- nothing tied to the development laptop ----------

def test_no_laptop_specific_text_in_app_code():
    folders = ("agent", "monitoring", "detection", "diagnosis", "healing", "dashboard", "logs")
    for path in [p for folder in folders for p in (PROJECT_ROOT / folder).rglob("*.py")] + [PROJECT_ROOT / "config.py"]:
        text = path.read_text(encoding="utf-8")
        assert "Lenovo Vantage" not in text, path
        assert not re.search(r"C:\\\\Users\\\\|LENOVO\\\\", text), path


def test_telemetry_lines_carry_this_pc(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_engine, "TELEMETRY_PATH", tmp_path / "t.jsonl")
    monkeypatch.setattr(tp, "pc_id", lambda: "pc0000000001")
    ai_engine.record_telemetry({"event": "test"})
    line = json.loads((tmp_path / "t.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert line["pc_id"] == "pc0000000001" and line["event"] == "test"
