"""Read-only mode and the portable package: nothing may change the PC."""

import ast
import re
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil
import pytest

import config
from dashboard import approval_dispatch
from healing import auto_repair, network_repair, read_only, safety_gate
from healing.repair_approval import build_approval_request
from healing.repair_registry import REPAIR_CAPABILITIES
from monitoring.system_drive import system_drive_root
from tools import build_portable


PROJECT_ROOT = Path(__file__).resolve().parent
APP_PATH = PROJECT_ROOT / "dashboard" / "app.py"
APP_SOURCE = APP_PATH.read_text(encoding="utf-8")


def _boom(*args, **kwargs):
    raise AssertionError("read-only mode reached code that can change the PC")


@pytest.fixture
def read_only_on(monkeypatch):
    monkeypatch.setattr(config, "READ_ONLY_MODE", True)


@pytest.fixture
def read_only_off(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "READ_ONLY_MODE", False)
    monkeypatch.delenv(read_only.ENV_VAR, raising=False)
    monkeypatch.setattr(read_only, "MARKER_FILE", tmp_path / "READ_ONLY")


@pytest.fixture
def nothing_may_run(monkeypatch):
    """Any attempt to run a command, touch a process or pass the gate fails the test."""
    monkeypatch.setattr(subprocess, "run", _boom)
    monkeypatch.setattr(subprocess, "Popen", _boom)
    monkeypatch.setattr(psutil, "Process", _boom)
    monkeypatch.setattr(safety_gate, "execution_preflight", _boom)
    monkeypatch.setattr(network_repair, "check_network", _boom)


# ---------- which sources switch read-only on ----------

def test_off_by_default_in_the_development_copy(read_only_off):
    assert read_only.read_only_enabled() is False
    assert not (PROJECT_ROOT / "READ_ONLY").exists(), "v2 itself must not contain the package marker"


def test_config_default_is_false():
    source = (PROJECT_ROOT / "config.py").read_text(encoding="utf-8")
    assert re.search(r"^READ_ONLY_MODE = False$", source, flags=re.MULTILINE)


def test_config_switch_turns_it_on(read_only_off, monkeypatch):
    monkeypatch.setattr(config, "READ_ONLY_MODE", True)
    assert read_only.read_only_enabled() is True


@pytest.mark.parametrize("value", ["1", "true", "TRUE", " yes ", "on"])
def test_environment_variable_turns_it_on(read_only_off, monkeypatch, value):
    monkeypatch.setenv(read_only.ENV_VAR, value)
    assert read_only.read_only_enabled() is True


@pytest.mark.parametrize("value", ["0", "false", "", "no"])
def test_other_environment_values_do_not(read_only_off, monkeypatch, value):
    monkeypatch.setenv(read_only.ENV_VAR, value)
    assert read_only.read_only_enabled() is False


def test_marker_file_turns_it_on_and_cannot_be_overridden(read_only_off, monkeypatch, tmp_path):
    (tmp_path / "READ_ONLY").write_text("x", encoding="utf-8")
    monkeypatch.setenv(read_only.ENV_VAR, "0")          # an "off" value never unlocks it
    assert read_only.read_only_enabled() is True


def test_errors_count_as_read_only(read_only_off, monkeypatch):
    monkeypatch.setattr(read_only, "MARKER_FILE", MagicMock(exists=MagicMock(side_effect=OSError)))
    assert read_only.read_only_enabled() is True


# ---------- backend blocks ----------

def _approval(action):
    request = build_approval_request(action)
    return {**(request or {}), "approved": True}


@pytest.mark.parametrize("action", sorted(REPAIR_CAPABILITIES) + ["network_heal", "unknown_action"])
def test_every_repair_is_blocked_even_with_approval(read_only_on, nothing_may_run, action):
    result = auto_repair.execute_auto_repair(action, {"cpu": 99, "ram": 99}, approval=_approval(action),
                                             target_pid=1234, target_process="notepad.exe",
                                             target_device="device")
    assert result["status"] == "blocked" and result["read_only"] is True
    assert result["execution_attempted"] is False
    assert result["reason"] == read_only.REASON


@pytest.mark.parametrize("action", sorted(network_repair.NETWORK_REPAIR_ACTIONS))
def test_network_executor_blocks_directly(read_only_on, nothing_may_run, action):
    result = network_repair.execute_network_repair_action(action, approval=_approval(action))
    assert result["status"] == "blocked" and result["read_only"] is True


@pytest.mark.parametrize("subsystem, action", [
    ("CPU", "reduce_process_priority"), ("RAM", "close_approved_app"),
    ("Network", "flush_dns"), ("OS", "start_windows_service"), ("Disk", "temp_cleanup"),
])
def test_dashboard_dispatch_blocks_before_any_healing_module(read_only_on, nothing_may_run, monkeypatch,
                                                            subsystem, action):
    monkeypatch.setattr(auto_repair, "execute_auto_repair", _boom)
    decision = {"selected_action": action, "target_pid": 1234, "target_process": "notepad.exe"}
    result = approval_dispatch.dispatch_approved_repair(decision, {}, _approval(action), subsystem)
    assert result["status"] == "blocked" and result["read_only"] is True


@pytest.mark.parametrize("action", ["enable_startup_app", "allow_background_app", "enable_scheduled_task",
                                    "undo_browser_memory_settings", "disable_efficiency_mode"])
def test_undo_and_setting_actions_are_blocked(read_only_on, nothing_may_run, action):
    result = auto_repair.execute_auto_repair(action, {}, approval=_approval(action), target_device="x")
    assert result["status"] == "blocked" and result["read_only"] is True


def test_switch_off_keeps_normal_behaviour(read_only_off):
    # Unchanged path: a registered repair without approval still waits for approval.
    result = auto_repair.execute_auto_repair("reduce_process_priority", {"cpu": 99},
                                             target_pid=1234, target_process="notepad.exe")
    assert result["status"] == "awaiting_approval"
    assert "read_only" not in result


def test_switch_off_network_still_requires_approval(read_only_off):
    result = network_repair.execute_network_repair_action("flush_dns")
    assert result["status"] == "awaiting_approval"


# ---------- dashboard buttons ----------

def _action_button():
    node = next(n for n in ast.parse(APP_SOURCE).body
                if isinstance(n, ast.FunctionDef) and n.name == "action_button")
    namespace = {"READ_ONLY_BUTTON_HELP": "help", "read_only_enabled": None}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(APP_PATH), "exec"), namespace)
    return namespace


def test_action_button_is_disabled_and_never_clicks_in_read_only():
    ns = _action_button()
    ns["read_only_enabled"] = lambda: True
    container = MagicMock()
    container.button.return_value = True                  # even a "click" is ignored
    assert ns["action_button"](container, "Approve: Close x", key="k", type="primary") is False
    kwargs = container.button.call_args.kwargs
    assert kwargs["disabled"] is True and kwargs["key"] == "k" and kwargs["help"] == "help"


def test_action_button_unchanged_when_off():
    ns = _action_button()
    ns["read_only_enabled"] = lambda: False
    container = MagicMock()
    container.button.return_value = True
    assert ns["action_button"](container, "Approve", key="k") is True
    assert "disabled" not in container.button.call_args.kwargs


def test_every_change_button_uses_action_button():
    """No Approve / Undo / Execute button may bypass action_button."""
    risky = re.findall(r"\b\w+\.button\(\s*f?[\"'](Approve|Undo|Execute)[^\"']*", APP_SOURCE)
    assert risky == []
    assert APP_SOURCE.count("action_button(") >= 19


def test_dashboard_shows_read_only_banner():
    assert "if read_only_enabled():" in APP_SOURCE and "**Read-only mode**" in APP_SOURCE


# ---------- system drive ----------

@pytest.mark.parametrize("env, expected", [
    ({"SYSTEMDRIVE": "D:"}, "D:\\"), ({"SYSTEMDRIVE": "c:"}, "C:\\"),
    ({}, "C:\\"), ({"SYSTEMDRIVE": "weird"}, "C:\\"), ({"SYSTEMDRIVE": "1:"}, "C:\\"),
])
def test_system_drive_root(monkeypatch, env, expected):
    monkeypatch.delenv("SYSTEMDRIVE", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert system_drive_root() == expected


def test_no_hardcoded_c_drive_in_monitoring():
    for name in ("system_monitoring.py", "system_health_report.py"):
        source = (PROJECT_ROOT / "monitoring" / name).read_text(encoding="utf-8")
        assert 'disk_usage("C:' not in source


# ---------- portable package builder ----------

@pytest.fixture(scope="module")
def package(tmp_path_factory):
    output = tmp_path_factory.mktemp("portable")
    package_dir, archive, py_count = build_portable.build(output)
    return package_dir, archive, py_count


def test_package_is_read_only_and_portable(package):
    package_dir, archive, py_count = package
    assert archive.is_file() and py_count > 50
    assert (package_dir / "READ_ONLY").is_file()
    config_text = (package_dir / "config.py").read_text(encoding="utf-8")
    assert re.search(r"^READ_ONLY_MODE = True", config_text, flags=re.MULTILINE)
    assert re.search(r'^NETWORK_ADAPTER_NAME = ""', config_text, flags=re.MULTILINE)
    for name in ("Setup.bat", "Start AutoHeal.bat", "START_HERE.txt", ".env.example", "requirements.txt"):
        assert (package_dir / name).is_file(), name
    assert b"\r\n" in (package_dir / "Setup.bat").read_bytes()
    assert "AUTOHEAL_READ_ONLY=1" in (package_dir / "Start AutoHeal.bat").read_text(encoding="utf-8")


def test_package_never_contains_secrets_tests_or_data(package):
    package_dir = package[0]
    names = {path.relative_to(package_dir).as_posix() for path in package_dir.rglob("*")}
    assert ".env" not in names and not any(name.startswith(".git") for name in names)
    assert not any(Path(name).name.startswith(("test_", "manual_")) for name in names)
    assert not any(name.endswith((".json", ".jsonl", ".zip")) for name in names)
    assert not any("__pycache__" in name for name in names)
    for developer_file in ("CLAUDE.md", "conftest.py", "pytest.ini", "LIVE_TEST_CHECKLIST.md"):
        assert developer_file not in names
    assert "OPENROUTER_API_KEY=\n" in (package_dir / ".env.example").read_text(encoding="utf-8")
    requirements = (package_dir / "requirements.txt").read_text(encoding="utf-8")
    assert "streamlit" in requirements and "pytest" not in requirements


def test_package_marker_makes_backend_read_only(package, monkeypatch):
    monkeypatch.setattr(config, "READ_ONLY_MODE", False)
    monkeypatch.setattr(read_only, "MARKER_FILE", package[0] / "READ_ONLY")
    assert read_only.read_only_enabled() is True


def test_builder_refuses_to_delete_a_folder_that_is_not_a_package(tmp_path):
    (tmp_path / build_portable.PACKAGE_NAME).mkdir()
    (tmp_path / build_portable.PACKAGE_NAME / "important.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(RuntimeError, match="refusing to delete"):
        build_portable.build(tmp_path)
    assert (tmp_path / build_portable.PACKAGE_NAME / "important.txt").exists()


@pytest.mark.parametrize("folder", ["", "agent", "healing/sub"])
def test_builder_refuses_project_or_code_folders(folder):
    with pytest.raises(RuntimeError, match="outside"):
        build_portable.build(PROJECT_ROOT / folder)


def test_config_edit_requires_each_line_exactly_once():
    with pytest.raises(RuntimeError, match="READ_ONLY_MODE"):
        build_portable._edit_config('NETWORK_ADAPTER_NAME = "Wi-Fi"\n')
    edited = build_portable._edit_config(
        'READ_ONLY_MODE = False\r\nNETWORK_ADAPTER_NAME = "Wi-Fi"\r\nAPP_EDITION = "development"\r\n')
    assert "READ_ONLY_MODE = True" in edited and 'APP_EDITION = "read-only"' in edited and "\r\n" in edited


def test_verify_package_rejects_a_leaked_env_file(package, tmp_path):
    import shutil
    copy = tmp_path / "copy"
    shutil.copytree(package[0], copy)
    (copy / ".env").write_text("OPENROUTER_API_KEY=secret", encoding="utf-8")
    with pytest.raises(RuntimeError, match=".env"):
        build_portable.verify_package(copy)
