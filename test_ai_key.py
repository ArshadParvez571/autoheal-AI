"""AI key setting (agent/ai_key.py), dashboard AI status and installer prompt. All mocked."""

import ast
import io
import os
import subprocess
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agent import agent_controller, ai_key
from diagnosis import ai_diagnosis
from tools import build_installer as bi
from tools import build_portable as bp


PROJECT_ROOT = Path(__file__).resolve().parent
APP_SOURCE = (PROJECT_ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
GOOD_KEY = "sk-or-v1-" + "a1b2c3d4" * 8


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    monkeypatch.setattr(ai_key, "ENV_PATH", path)
    monkeypatch.setenv(ai_key.KEY_NAME, "x")                     # records the original value,
    monkeypatch.delenv(ai_key.KEY_NAME)                          # so it is restored afterwards
    # Keep the real module clients untouched after each test.
    for module in (agent_controller, ai_diagnosis):
        monkeypatch.setattr(module, "client", module.client)
        monkeypatch.setattr(module, "api_key", module.api_key)
    return path


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _opener_ok(request, timeout):
    assert request.full_url == ai_key.CHECK_URL
    assert request.get_header("Authorization") == f"Bearer {GOOD_KEY}"
    return _Response(b'{"data": {}}')


def _opener_http(code):
    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, code, "x", {}, None)
    return opener


# ---------- format ----------

@pytest.mark.parametrize("key, ok", [
    (GOOD_KEY, True), ("  " + GOOD_KEY + "  ", True), ("short", False), ("", False), (None, False),
    (GOOD_KEY + "\nOTHER=1", False), (GOOD_KEY + " x", False), ("a" * 301, False), ("ключ" * 10, False),
])
def test_key_format(key, ok):
    assert ai_key.valid_key_format(key) is ok


# ---------- save / remove ----------

def test_save_creates_env_and_turns_ai_on(env_file):
    assert ai_key.save_key(GOOD_KEY) is True
    assert env_file.read_text(encoding="utf-8") == f"{ai_key.KEY_NAME}={GOOD_KEY}\n"
    assert ai_key.saved_key_present() is True
    assert agent_controller.client is not None and ai_diagnosis.client is not None
    assert agent_controller.api_key == GOOD_KEY                       # used to redact errors
    assert os.environ[ai_key.KEY_NAME] == GOOD_KEY


def test_save_keeps_other_lines_and_replaces_old_key(env_file):
    env_file.write_text("# comment\nOTHER=1\nOPENROUTER_API_KEY=old\nexport OPENROUTER_API_KEY=old2\n",
                        encoding="utf-8")
    ai_key.save_key(GOOD_KEY)
    lines = env_file.read_text(encoding="utf-8").splitlines()
    assert lines == ["# comment", "OTHER=1", f"OPENROUTER_API_KEY={GOOD_KEY}"]


def test_save_rejects_bad_keys_without_touching_the_file(env_file):
    env_file.write_text("OPENROUTER_API_KEY=keep\n", encoding="utf-8")
    with pytest.raises(ValueError):
        ai_key.save_key("bad key\nINJECT=1")
    assert env_file.read_text(encoding="utf-8") == "OPENROUTER_API_KEY=keep\n"


def test_remove_turns_ai_off(env_file):
    ai_key.save_key(GOOD_KEY)
    ai_key.remove_key()
    assert ai_key.saved_key_present() is False
    assert agent_controller.client is None and ai_diagnosis.client is None
    assert ai_key.KEY_NAME not in os.environ
    assert GOOD_KEY not in env_file.read_text(encoding="utf-8")


@pytest.mark.parametrize("content, present", [
    ("", False), ("OPENROUTER_API_KEY=\n", False), ('OPENROUTER_API_KEY=""\n', False),
    ("OPENROUTER_API_KEY=abc\n", True), ("# OPENROUTER_API_KEY=abc\n", False),
])
def test_saved_key_present(env_file, content, present):
    env_file.write_text(content, encoding="utf-8")
    assert ai_key.saved_key_present() is present


def test_missing_env_file_means_no_key(env_file):
    assert ai_key.saved_key_present() is False


# ---------- checking with OpenRouter (mocked) ----------

def test_check_valid():
    assert ai_key.check_key(GOOD_KEY, opener=_opener_ok)["status"] == "valid"


@pytest.mark.parametrize("code", [401, 403])
def test_check_rejected(code):
    assert ai_key.check_key(GOOD_KEY, opener=_opener_http(code))["status"] == "invalid"


@pytest.mark.parametrize("opener", [_opener_http(500), MagicMock(side_effect=urllib.error.URLError("offline")),
                                    MagicMock(side_effect=TimeoutError())])
def test_check_unreachable(opener):
    assert ai_key.check_key(GOOD_KEY, opener=opener)["status"] == "unreachable"


def test_bad_format_is_never_sent():
    opener = MagicMock(side_effect=AssertionError("must not contact OpenRouter"))
    assert ai_key.check_key("not a key", opener=opener)["status"] == "invalid"


def test_rejected_key_is_not_saved(env_file):
    result = ai_key.check_and_save(GOOD_KEY, opener=_opener_http(401))
    assert result["saved"] is False and not env_file.exists()


def test_valid_key_is_saved(env_file):
    result = ai_key.check_and_save(GOOD_KEY, opener=_opener_ok)
    assert result["saved"] is True and ai_key.saved_key_present()


def test_unreachable_key_is_saved_with_a_note(env_file):
    result = ai_key.check_and_save(GOOD_KEY, opener=MagicMock(side_effect=urllib.error.URLError("x")))
    assert result["saved"] is True and "checked on first use" in result["message"]


def test_messages_never_contain_the_key(env_file):
    for opener in (_opener_ok, _opener_http(401), _opener_http(500)):
        assert GOOD_KEY not in str(ai_key.check_and_save(GOOD_KEY, opener=opener))


# ---------- dashboard ----------

def test_dashboard_shows_ai_status_and_settings():
    assert "\nrender_ai_settings()\n" in APP_SOURCE.replace("\r\n", "\n")
    assert "**AI is off**" in APP_SOURCE and 'type="password"' in APP_SOURCE
    assert "clear_on_submit=True" in APP_SOURCE


def _render(monkeypatch, *, ai_on, saved):
    from streamlit.testing.v1 import AppTest
    func = next(n for n in ast.parse(APP_SOURCE).body
                if isinstance(n, ast.FunctionDef) and n.name == "render_ai_settings")
    script = f'''
import streamlit as st
from unittest.mock import MagicMock
ai_key = MagicMock()
ai_key.ai_enabled.return_value = {ai_on!r}
ai_key.saved_key_present.return_value = {saved!r}
{ast.get_source_segment(APP_SOURCE, func)}
render_ai_settings()
'''
    return AppTest.from_string(script, default_timeout=30).run()


def test_ai_off_shows_red_banner_and_open_settings(monkeypatch):
    app = _render(monkeypatch, ai_on=False, saved=False)
    assert not app.exception
    assert any("AI is off" in item.value for item in app.error)
    assert app.text_input[0].proto.type == app.text_input[0].proto.PASSWORD


def test_ai_on_shows_status_and_remove_button(monkeypatch):
    app = _render(monkeypatch, ai_on=True, saved=True)
    assert not app.exception and not app.error
    assert any("AI: **on**" in item.value for item in app.caption)
    assert any(button.label == "Remove saved key" for button in app.button)


# ---------- installer and packages ----------

def test_installer_asks_for_the_key_only_when_needed():
    script = bi.INSTALL_PS1
    assert "Read-ApiKey" in script and "UseSystemPasswordChar = $true" in script
    assert "if (-not $aiReady -and -not $Quiet)" in script                 # never asks on reinstall with a key
    assert "$KeyPattern" in script and "Save-ApiKey $envFile $key" in script
    assert "AI is off until you add your OpenRouter key" in script
    assert "Write-Host $key" not in script and "Show-Message $key" not in script


def test_installer_and_python_use_the_same_key_rule():
    assert r"$KeyPattern = '^[A-Za-z0-9_\-.]{20,300}$'" in bi.INSTALL_PS1
    assert ai_key.KEY_PATTERN.pattern == r"^[A-Za-z0-9_\-.]{20,300}$"


@pytest.mark.parametrize("name, script", [("install.ps1", bi.INSTALL_PS1), ("uninstall.ps1", bi.UNINSTALL_PS1)])
def test_powershell_scripts_parse(tmp_path, name, script):
    path = tmp_path / name
    path.write_text(script, encoding="utf-8")
    command = ("$errors = $null; [System.Management.Automation.Language.Parser]::ParseFile("
               f"'{path}', [ref]$null, [ref]$errors) | Out-Null; $errors.Count")
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                            capture_output=True, text=True, timeout=60)
    assert result.stdout.strip() == "0", result.stdout + result.stderr


def test_package_texts_call_ai_the_main_feature():
    assert "AI is AutoHeal's main feature" in bp.ENV_EXAMPLE and "OPENROUTER_API_KEY=\n" in bp.ENV_EXAMPLE
    assert "AI settings" in bi.COMMON_ABOUT and "AI settings" in bp.COMMON_STEPS
