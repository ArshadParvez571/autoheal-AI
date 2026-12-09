"""Setup checks: a fresh clone must contain the code it needs, and the dashboard stays local."""

import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent


def test_dashboard_only_listens_on_this_pc():
    config = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert config["server"]["address"] == "127.0.0.1"


def test_requirements_list_every_runtime_library():
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    names = {line.split(">=")[0].strip().lower() for line in lines
             if line.strip() and not line.lstrip().startswith("#")}
    assert {"psutil", "openai", "python-dotenv", "streamlit", "pytest"} <= names


def _ignored(path):
    # Read-only git query; it does not change the repository.
    result = subprocess.run(["git", "check-ignore", "-q", path], cwd=ROOT,
                            capture_output=True, check=False)
    assert result.returncode in (0, 1), result.stderr
    return result.returncode == 0


@pytest.mark.skipif(shutil.which("git") is None or not (ROOT / ".git").exists(),
                    reason="git repository not available")
def test_logs_code_is_tracked_but_runtime_history_is_ignored():
    assert not _ignored("logs/system_logs.py")
    assert not _ignored("logs/logs_viewer.py")
    assert _ignored("logs/system_history.json")
    assert _ignored(".env")
