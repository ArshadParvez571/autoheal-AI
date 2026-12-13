"""Setup .exe builder (tools/build_installer.py). Mocked: no pip, no IExpress, no real install."""

import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from monitoring import target_pc as tp
from tools import build_installer as bi
from tools import build_portable as bp


RO, HEAL = bp.READ_ONLY_EDITION, bp.HEALING_EDITION


@pytest.fixture(scope="module")
def fake_embed(tmp_path_factory):
    """A tiny stand-in for the embeddable Python zip, with its own pinned hash."""
    path = tmp_path_factory.mktemp("embed") / bi.EMBED_NAME
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("python.exe", b"MZ fake")
        archive.writestr("python315.zip", b"PK")
        archive.writestr(bi.PTH_NAME, "python315.zip\n.\n\n#import site\n")
    return path


@pytest.fixture(scope="module")
def fake_packages(tmp_path_factory):
    folder = tmp_path_factory.mktemp("site")
    (folder / "streamlit").mkdir()
    (folder / "streamlit" / "__init__.py").write_text("", encoding="utf-8")
    (folder / "streamlit" / "data.json").write_text("{}", encoding="utf-8")   # third-party json is fine
    (folder / ".complete").write_text("ok", encoding="utf-8")
    return folder


@pytest.fixture(scope="module")
def apps(tmp_path_factory, fake_embed, fake_packages):
    built = {}
    for edition in (RO, HEAL):
        work = tmp_path_factory.mktemp(f"work-{edition}")
        app_dir = bi.prepare_app(work, edition, fake_embed, fake_packages)
        stage = bi.write_installer_files(work / "stage", app_dir, edition)
        built[edition] = (app_dir, stage)
    return built


# ---------- embedded Python ----------

def test_pinned_hash_is_checked(fake_embed):
    assert bi.verified_embed_zip(fake_embed, expected=bi._sha256(fake_embed)) == fake_embed
    with pytest.raises(RuntimeError, match="refusing to use it"):
        bi.verified_embed_zip(fake_embed)                 # real pinned hash does not match the fake


def test_missing_embed_zip_explains_where_to_get_it(tmp_path):
    with pytest.raises(RuntimeError, match="python.org"):
        bi.verified_embed_zip(tmp_path / "nope.zip")


def test_pinned_values_are_the_official_ones():
    assert bi.EMBED_URL == "https://www.python.org/ftp/python/3.15.2/python-3.15.2-embed-amd64.zip"
    assert re.fullmatch(r"[0-9a-f]{64}", bi.EMBED_SHA256)


def test_runtime_finds_the_app_and_packages(apps):
    pth = (apps[HEAL][0] / "python" / bi.PTH_NAME).read_text(encoding="utf-8")
    assert pth.splitlines() == ["python315.zip", ".", "Lib\\site-packages", "..", "import site"]
    assert (apps[HEAL][0] / "python" / "Lib" / "site-packages" / "streamlit" / "__init__.py").is_file()
    assert not (apps[HEAL][0] / "python" / "Lib" / "site-packages" / ".complete").exists()


def test_site_packages_uses_wheels_only_and_reports_failures(monkeypatch, tmp_path):
    monkeypatch.setattr(bi, "CACHE_DIR", tmp_path)
    runner = MagicMock(return_value=subprocess.CompletedProcess([], 1, "", "no wheel"))
    with pytest.raises(RuntimeError, match="no wheel"):
        bi.site_packages(runner=runner)
    command = runner.call_args.args[0]
    assert "--only-binary=:all:" in command and "--target" in command
    requirements = (tmp_path / "app-requirements.txt").read_text(encoding="utf-8")
    assert "streamlit" in requirements and "pytest" not in requirements


def test_site_packages_cache_is_reused(monkeypatch, tmp_path):
    monkeypatch.setattr(bi, "CACHE_DIR", tmp_path)
    target = tmp_path / f"site-packages-{bi._requirements_key()}"
    target.mkdir()
    (target / ".complete").write_text("ok", encoding="utf-8")
    runner = MagicMock(side_effect=AssertionError("pip must not run again"))
    assert bi.site_packages(runner=runner) == target


# ---------- installed app contents ----------

@pytest.mark.parametrize("edition", [RO, HEAL])
def test_app_has_launchers_and_no_zip_only_files(apps, edition):
    app_dir = apps[edition][0]
    for name in ("AutoHeal.cmd", "Uninstall.cmd", "uninstall.ps1", "ABOUT.txt", "self_check.py", ".env.example"):
        assert (app_dir / name).is_file(), name
    for name in bi.ZIP_ONLY_FILES:
        assert not (app_dir / name).exists(), name
    assert not (app_dir / ".env").exists()
    launcher = (app_dir / "AutoHeal.cmd").read_text(encoding="utf-8")
    assert '"python\\python.exe" -m streamlit run dashboard\\app.py' in launcher


def test_read_only_app_rules(apps):
    app_dir = apps[RO][0]
    assert (app_dir / "READ_ONLY").is_file()
    launcher = (app_dir / "AutoHeal.cmd").read_text(encoding="utf-8")
    assert "set AUTOHEAL_READ_ONLY=1" in launcher
    assert "runas" not in launcher.lower()                    # read-only never asks for admin
    assert not list(app_dir.glob("AutoHeal (*).cmd"))


def test_healing_app_rules(apps):
    app_dir = apps[HEAL][0]
    assert not (app_dir / "READ_ONLY").exists()
    main = (app_dir / "AutoHeal.cmd").read_text(encoding="utf-8")
    assert "AUTOHEAL_READ_ONLY" not in main
    # Main shortcut: asks Windows (UAC) every start; already admin -> runs directly.
    assert "net session" in main and "if not errorlevel 1 goto run" in main
    assert "-Verb RunAs" in main and "$env:AH_SELF" in main
    # Declined or impossible -> starts WITHOUT admin (never silently retried another way).
    assert "if not errorlevel 1 exit /b" in main and "Administrator rights were not granted" in main
    assert main.index("Administrator rights were not granted") < main.index(":run")
    assert main.count("streamlit run") == 1
    no_admin = (app_dir / bi.INSTALLER[HEAL]["no_admin_launcher"]).read_text(encoding="utf-8")
    assert "runas" not in no_admin.lower() and "net session" not in no_admin
    assert "title AutoHeal AI (without admin)" in no_admin and "AUTOHEAL_READ_ONLY" not in no_admin
    assert not (app_dir / "AutoHeal (Administrator).cmd").exists()


def test_no_admin_launcher_name_matches_the_dashboard_hint():
    assert bi.INSTALLER[HEAL]["no_admin_launcher"] == tp.INSTALLED_NO_ADMIN_LAUNCHER
    assert bi.INSTALLER[HEAL]["display_name"] == tp.INSTALLED_MAIN_SHORTCUT


def test_dashboard_hint_says_to_reopen_and_click_yes(monkeypatch, tmp_path):
    (tmp_path / tp.INSTALLED_NO_ADMIN_LAUNCHER).write_text("x", encoding="utf-8")
    monkeypatch.setattr(tp, "PROJECT_ROOT", tmp_path)
    hint = tp.admin_start_hint({"mode": "healing", "is_admin": False}, {"a": tp.NEEDS_ADMIN})
    assert "click Yes" in hint and tp.INSTALLED_MAIN_SHORTCUT in hint


def test_installer_adds_the_without_admin_shortcut():
    assert "' (without admin).lnk'" in bi.INSTALL_PS1 and "$info.no_admin_launcher" in bi.INSTALL_PS1
    assert "(Administrator).lnk" not in bi.INSTALL_PS1


@pytest.mark.parametrize("edition, sabotage, message", [
    (HEAL, lambda d: (d / ".env").write_text("OPENROUTER_API_KEY=secret", encoding="utf-8"), ".env"),
    (HEAL, lambda d: (d / "READ_ONLY").write_text("", encoding="utf-8"), "must not contain the READ_ONLY"),
    (RO, lambda d: (d / "READ_ONLY").unlink(), "READ_ONLY marker missing"),
    (RO, lambda d: (d / "AutoHeal (Administrator).cmd").write_text("x", encoding="utf-8"), "only its one"),
    (RO, lambda d: (d / "AutoHeal.cmd").write_text("set AUTOHEAL_READ_ONLY=1 powershell -Verb RunAs",
                                                   encoding="utf-8"), "never ask"),
    (HEAL, lambda d: (d / "Setup.bat").write_text("x", encoding="utf-8"), "zip package only"),
    (HEAL, lambda d: (d / "AutoHeal.cmd").write_text("echo no elevation", encoding="utf-8"), "fall back"),
    (HEAL, lambda d: (d / "AutoHeal (without admin).cmd").unlink(), "missing"),
    (HEAL, lambda d: (d / "AutoHeal (without admin).cmd").write_text("powershell -Verb RunAs", encoding="utf-8"),
     "never ask"),
    (HEAL, lambda d: (d / "python" / bi.PTH_NAME).write_text("x", encoding="utf-8"), "not configured"),
    (HEAL, lambda d: (d / "logs" / "system_history.json").write_text("[]", encoding="utf-8"), "unexpected file"),
])
def test_verify_app_catches_mistakes(apps, tmp_path, edition, sabotage, message):
    copy = tmp_path / "copy"
    shutil.copytree(apps[edition][0], copy)
    sabotage(copy)
    with pytest.raises(RuntimeError, match=re.escape(message)):
        bi.verify_app(copy, edition)


# ---------- installer files ----------

@pytest.mark.parametrize("edition", [RO, HEAL])
def test_installer_files(apps, edition):
    app_dir, stage = apps[edition]
    info = json.loads((stage / "installer.json").read_text(encoding="utf-8"))
    assert info["edition"] == edition and info["folder"] == bi.INSTALLER[edition]["folder"]
    with zipfile.ZipFile(stage / "payload.zip") as archive:
        names = archive.namelist()
    root = bi.INSTALLER[edition]["folder"]
    assert f"{root}/AUTOHEAL_EDITION" in names and f"{root}/python/python.exe" in names
    assert not any(name.endswith("/.env") for name in names)
    assert (stage / "install.cmd").read_bytes().count(b"\r\n") >= 3


def test_install_script_is_per_user_and_protects_existing_data():
    script = bi.INSTALL_PS1
    assert "$env:LOCALAPPDATA 'Programs'" in script and "HKCU:" in script and "HKLM" not in script
    assert "is not an AutoHeal installation. Nothing was changed." in script     # never deletes other folders
    assert "AutoHeal is running" in script                                        # no deleting a running app
    assert "'.json', '.jsonl'" in script and "'.env'" in script                    # history and key kept
    assert "self_check.py" in script
    assert "RunAs" not in script                                                   # installer never elevates


def test_update_removes_the_previous_versions_shortcuts():
    script = bi.INSTALL_PS1
    assert "Remove the previous version's shortcuts" in script
    assert script.index("$oldRecord") < script.index("Remove-Item -LiteralPath $dest -Recurse -Force")
    assert "EndsWith('.lnk')" in script.split("$oldRecord", 1)[1].split("Remove-Item -LiteralPath $dest", 1)[0]


def test_uninstall_script_only_removes_its_own_things():
    script = bi.UNINSTALL_PS1
    assert "AUTOHEAL_EDITION" in script and "Nothing was removed" in script
    assert "EndsWith('.lnk')" in script
    assert "Uninstall\\AutoHeal-" in script                                       # only AutoHeal's registry key
    assert "AutoHeal is running" in script
    assert bi.UNINSTALL_CMD.count("\n") == 1 and bi.UNINSTALL_CMD.startswith('@cd /d "%TEMP%"')


def test_sed_file_lists_the_four_installer_files(tmp_path):
    text = bi.sed_text(tmp_path / "stage", tmp_path / "Setup.exe", "AutoHeal AI Setup")
    assert "AppLaunched=cmd /c install.cmd" in text and "RebootMode=N" in text
    for name in ("install.cmd", "install.ps1", "installer.json", "payload.zip"):
        assert f'"{name}"' in text
    assert f"SourceFiles0={tmp_path / 'stage'}\\" in text


def test_make_setup_exe_reports_iexpress_failure(tmp_path):
    runner = MagicMock(return_value=subprocess.CompletedProcess([], 1, "", ""))
    stage = tmp_path / "stage"
    stage.mkdir()
    with pytest.raises(RuntimeError, match="IExpress"):
        bi.make_setup_exe(stage, tmp_path / "Setup.exe", "x", runner)
    assert runner.call_args.args[0][:3] == ["iexpress.exe", "/N", "/Q"]


def test_build_installer_end_to_end_with_mocked_iexpress(tmp_path, fake_embed, fake_packages, monkeypatch):
    monkeypatch.setattr(bi, "EMBED_SHA256", bi._sha256(fake_embed))
    def fake_iexpress(command, **kwargs):
        sed = Path(command[-1]).read_text(encoding="mbcs")
        target = re.findall(r"^TargetName=(.+)$", sed, flags=re.MULTILINE)[-1].strip()   # [Strings] value
        Path(target).write_bytes(b"MZ setup")
        return subprocess.CompletedProcess(command, 0, "", "")
    setup = bi.build_installer(HEAL, tmp_path / "out", embed_zip=fake_embed, packages_dir=fake_packages,
                               runner=fake_iexpress)
    assert setup.name == "AutoHeal-Healing-Setup.exe" and setup.read_bytes() == b"MZ setup"


def test_unknown_edition(tmp_path):
    with pytest.raises(ValueError):
        bi.build_installer("everything", tmp_path)
