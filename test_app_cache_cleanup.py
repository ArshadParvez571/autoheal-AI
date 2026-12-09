"""App cache cleanup: runs against a fake app-data folder inside pytest's temp dir.

LOCALAPPDATA/APPDATA point to the temp folder and the process list is mocked,
so no real cache and no real app is touched.
"""
import os
from types import SimpleNamespace

import pytest

from agent import agent_controller
from healing import app_cache_cleanup as cache, auto_repair
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability


def write(path, size=1024):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(b"x" * size)


@pytest.fixture
def appdata(tmp_path, monkeypatch):
    local, roaming = tmp_path / "Local", tmp_path / "Roaming"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("APPDATA", str(roaming))
    monkeypatch.setattr(cache.config, "APP_CACHE_CLEANUP_ENABLED", True)
    running = []
    monkeypatch.setattr(cache.psutil, "process_iter",
                        lambda attrs: [SimpleNamespace(info={"pid": 1, "name": name}) for name in running])
    chrome = local / "Google" / "Chrome" / "User Data"
    write(str(chrome / "Default" / "Cache" / "Cache_Data" / "f_000001"), 4096)
    write(str(chrome / "Profile 1" / "Code Cache" / "js" / "abc"), 2048)
    write(str(chrome / "Default" / "Cookies"), 100)                      # not cache: must survive
    write(str(chrome / "Default" / "Login Data"), 100)
    write(str(chrome / "System Profile" / "Cache" / "x"), 100)          # not a user profile
    firefox = local / "Mozilla" / "Firefox" / "Profiles" / "abc.default"
    write(str(firefox / "cache2" / "entries" / "E1"), 1024)
    write(str(roaming / "Mozilla" / "places.sqlite"), 10)
    return SimpleNamespace(local=local, roaming=roaming, chrome=chrome, firefox=firefox, running=running)


def test_preview_counts_only_cache_folders(appdata):
    preview = cache.preview_app_cache("chrome")
    assert preview["installed"] is True and preview["file_count"] == 2
    assert preview["size_mb"] == round(6144 / (1024 * 1024), 1)
    names = {os.path.basename(folder) for folder in preview["folders"]}
    assert names == {"Cache", "Code Cache"}


def test_preview_all_lists_only_installed_apps(appdata):
    assert {row["key"] for row in cache.preview_all()} == {"chrome", "firefox"}


def test_clean_deletes_cache_files_and_keeps_profile_data(appdata):
    result = cache.clean_app_cache("chrome")
    assert result["status"] == "completed" and result["deleted_files"] == 2
    assert result["frees"] == "disk" and result["ram_effect"] == "none"
    assert "RAM is not affected" in result["message"]
    assert (appdata.chrome / "Default" / "Cookies").exists()
    assert (appdata.chrome / "Default" / "Login Data").exists()
    assert (appdata.chrome / "System Profile" / "Cache" / "x").exists()
    assert (appdata.chrome / "Default" / "Cache").is_dir()               # folders stay
    assert cache.preview_app_cache("chrome")["file_count"] == 0


def test_firefox_cache2_only(appdata):
    assert cache.clean_app_cache("firefox")["status"] == "completed"
    assert (appdata.roaming / "Mozilla" / "places.sqlite").exists()


def test_running_app_is_never_cleaned(appdata):
    appdata.running.append("chrome.exe")
    result = cache.clean_app_cache("chrome")
    assert result["status"] == "blocked" and "Close Google Chrome" in result["reason"]
    assert cache.preview_app_cache("chrome")["file_count"] == 2


def test_empty_cache_is_skipped(appdata):
    cache.clean_app_cache("firefox")
    assert cache.clean_app_cache("firefox")["status"] == "skipped"


def test_not_installed_and_unknown_apps(appdata):
    assert cache.clean_app_cache("discord")["status"] == "stale_target"
    assert cache.clean_app_cache("system32")["status"] == "blocked"


def test_switch_off_blocks(appdata, monkeypatch):
    monkeypatch.setattr(cache.config, "APP_CACHE_CLEANUP_ENABLED", False)
    assert cache.clean_app_cache("chrome")["status"] == "blocked"
    assert cache.preview_app_cache("chrome")["file_count"] == 2


def test_locked_files_make_the_result_partial(appdata, monkeypatch):
    real_remove = os.remove
    calls = []

    def remove(path):
        calls.append(path)
        if len(calls) == 1:
            raise PermissionError(13, "in use")
        real_remove(path)
    monkeypatch.setattr(cache.os, "remove", remove)
    result = cache.clean_app_cache("chrome")
    assert result["status"] == "partial" and result["failed_files"] == 1 and result["deleted_files"] == 1


def test_reparse_points_are_never_followed(appdata, monkeypatch):
    target = str(appdata.chrome / "Default" / "Cache")
    real = auto_repair._is_reparse_path
    monkeypatch.setattr(auto_repair, "_is_reparse_path",
                        lambda path: os.path.normcase(path) == os.path.normcase(target) or real(path))
    preview = cache.preview_app_cache("chrome")
    assert all(os.path.basename(folder) != "Cache" for folder in preview["folders"])
    cache.clean_app_cache("chrome")
    assert (appdata.chrome / "Default" / "Cache" / "Cache_Data" / "f_000001").exists()


def test_redirected_base_folder_is_not_trusted(appdata, monkeypatch):
    monkeypatch.setattr(cache.os.path, "realpath", lambda path: r"D:\elsewhere")
    assert cache.preview_app_cache("chrome")["installed"] is False


# ---- router / approval / gate / AI --------------------------------------------------

def approved(key):
    return {**build_approval_request("clean_app_cache", target_device=key), "approved": True}


def test_router_needs_exact_app_approval(appdata):
    result = auto_repair.execute_auto_repair("clean_app_cache", {}, target_device="chrome",
                                             approval=approved("firefox"))
    assert result["status"] == "awaiting_approval"
    assert cache.preview_app_cache("chrome")["file_count"] == 2


def test_router_runs_approved_cleanup(appdata):
    result = auto_repair.execute_auto_repair("clean_app_cache", {}, target_device="chrome",
                                             approval=approved("chrome"))
    assert result["status"] == "completed"


@pytest.mark.parametrize("bad", [None, "", "C:\\Windows", "../chrome"])
def test_gate_rejects_unknown_apps(appdata, bad):
    result = auto_repair.execute_auto_repair("clean_app_cache", {}, target_device=bad, approval=approved(bad))
    assert result["status"] == "blocked"
    assert cache.preview_app_cache("chrome")["file_count"] == 2


def test_registry_and_ai_validator():
    capability = get_capability("clean_app_cache")
    assert capability.domain == "workload" and "not RAM" in capability.side_effects
    proposal = {"issue": "Low Disk Space", "selected_action": "clean_app_cache", "target_device": "chrome",
                "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"disk": 95}, [])["selected_action"] == "manual_review"
