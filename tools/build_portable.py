"""Build portable AutoHeal packages that can be copied to another Windows PC.

Usage (from the project folder):

    py -3.15 tools/build_portable.py                     # both editions into dist/
    py -3.15 tools/build_portable.py --edition read-only
    py -3.15 tools/build_portable.py --edition healing --output D:\\out

Two editions, built from the same code (one repair engine, no copies of it):

- read-only  -> AutoHeal-ReadOnly(.zip): monitoring, diagnosis and AI suggestions.
  Contains a READ_ONLY marker and READ_ONLY_MODE = True, so every repair entry
  point is blocked (healing/read_only.py).
- healing    -> AutoHeal-Healing(.zip): the same, plus repairs on that PC through
  the existing pipeline (exact-target approval, Python validation, safety gate,
  execution, verification). No READ_ONLY marker. Read-only can still be forced
  there with AUTOHEAL_READ_ONLY=1 or by adding a READ_ONLY file.

Both: config.py edited for other PCs (network adapter auto-detected, APP_EDITION
label), an AUTOHEAL_EDITION file, Setup.bat, Start AutoHeal.bat, START_HERE.txt,
.env.example (empty key = offline) and the app requirements.

Never copied (allowlist): .env (API key), .git, tests, manual_*.py scripts,
logs/history/telemetry data, caches, zips, hostname reports, CLAUDE.md and other
developer files. This script only reads the project and writes inside the
output folder.
"""

import argparse
import py_compile
import re
import shutil
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
INCLUDE_DIRS = ("agent", "monitoring", "detection", "diagnosis", "healing", "dashboard", "logs", ".streamlit")
INCLUDE_FILES = ("config.py", "README.md")
ALLOWED_SUFFIXES = {".py", ".toml"}
SKIP_PREFIXES = ("test_", "manual_")
EDITION_FILE = "AUTOHEAL_EDITION"
READ_ONLY_EDITION = "read-only"
HEALING_EDITION = "healing"

READ_ONLY_TEXT = (
    "This AutoHeal copy is READ-ONLY.\n"
    "While this file exists, AutoHeal monitors, diagnoses and suggests repairs,\n"
    "but never changes anything on this PC (no repairs, setting changes or cleanups).\n"
)

ENV_EXAMPLE = (
    "# Your own OpenRouter API key. AI is AutoHeal's main feature; you can also set the key\n"
    "# in AutoHeal > AI settings. Empty = AI off (built-in offline rules only).\n"
    "# Never share this file once it contains a key.\n"
    "OPENROUTER_API_KEY=\n"
)

SETUP_BAT = r"""@echo off
setlocal
cd /d "%~dp0"
echo AutoHeal AI ({label}) - setup
echo.
set "PYCMD="
for %%V in (3.15 3.14 3.13 3.12) do (
  if not defined PYCMD (
    py -%%V -c "import sys" >nul 2>&1 && set "PYCMD=py -%%V"
  )
)
if not defined PYCMD (
  python -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>&1 && set "PYCMD=python"
)
if not defined PYCMD (
  echo Python 3.12 or newer was not found. Python 3.15 is recommended.
  echo Install it from https://www.python.org/downloads/windows/
  echo ^(tick "Add python.exe to PATH" during installation^), then run Setup.bat again.
  pause
  exit /b 1
)
%PYCMD% -c "import sys; sys.exit(0 if sys.version_info[:2] == (3, 15) else 1)" >nul 2>&1
if errorlevel 1 (
  echo Note: AutoHeal was tested with Python 3.15. Another version was found; the self-check below
  echo will tell you whether it works. If it fails, install Python 3.15 and run Setup.bat again.
  echo.
)
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -c "import sys" >nul 2>&1
  if errorlevel 1 (
    echo The existing Python environment does not work on this PC; creating a new one.
    rmdir /s /q ".venv"
  )
)
if not exist ".venv\Scripts\python.exe" (
  %PYCMD% -m venv .venv
  if errorlevel 1 (
    echo Could not create the Python environment.
    pause
    exit /b 1
  )
)
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo Package installation failed. Check the internet connection and try again.
  pause
  exit /b 1
)
if not exist ".env" copy ".env.example" ".env" >nul
".venv\Scripts\python.exe" self_check.py
if errorlevel 1 (
  echo.
  echo The self-check failed. Install Python 3.15, delete the .venv folder and run Setup.bat again.
  pause
  exit /b 1
)
echo.
echo Setup complete. Double-click "Start AutoHeal.bat" to open the dashboard.
pause
"""

START_BAT = r"""@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run Setup.bat first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -c "import streamlit" >nul 2>&1
if errorlevel 1 (
  echo The Python environment is missing or was copied from another PC. Run Setup.bat again.
  pause
  exit /b 1
)
{env_line}".venv\Scripts\python.exe" -m streamlit run dashboard\app.py --browser.gatherUsageStats false
"""

ADMIN_START_SCRIPT = "Start AutoHeal (Administrator).bat"

# Healing package only. The user starts it on purpose and confirms the Windows
# (UAC) prompt; the normal start file never asks for administrator rights.
ADMIN_START_BAT = r"""@echo off
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
  echo AutoHeal is asking Windows for administrator rights.
  echo Close any other AutoHeal window first. Confirm the Windows prompt to continue.
  set "AH_SELF=%~f0"
  powershell -NoProfile -Command "Start-Process -FilePath $env:AH_SELF -Verb RunAs"
  if errorlevel 1 (
    echo Administrator rights were not granted. Repairs that need them stay in manual review.
    pause
  )
  exit /b
)
if not exist ".venv\Scripts\python.exe" (
  echo Run Setup.bat first.
  pause
  exit /b 1
)
echo AutoHeal is running WITH administrator rights. Every repair still needs your approval.
".venv\Scripts\python.exe" -m streamlit run dashboard\app.py --browser.gatherUsageStats false
"""

# Run by Setup.bat with the package's own Python: proves this PC's Python can
# compile and import AutoHeal, without changing anything.
SELF_CHECK_PY = """\
import importlib
import pathlib
import py_compile
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
MODULES = ("config", "healing.read_only", "healing.repair_registry", "healing.auto_repair",
           "monitoring.target_pc", "monitoring.system_monitoring", "logs.system_logs",
           "dashboard.healing_results", "streamlit", "psutil", "openai", "dotenv")


def main():
    print(f"Self-check with Python {sys.version.split()[0]}")
    problems = []
    with tempfile.TemporaryDirectory() as temp:
        for index, path in enumerate(sorted(ROOT.rglob("*.py"))):
            if ".venv" in path.parts:
                continue
            try:
                py_compile.compile(str(path), cfile=str(pathlib.Path(temp) / f"{index}.pyc"), doraise=True)
            except py_compile.PyCompileError as error:
                problems.append(f"{path.relative_to(ROOT)}: {error.msg.splitlines()[-1][:120]}")
    for name in MODULES:
        try:
            importlib.import_module(name)
        except Exception as error:
            problems.append(f"import {name}: {type(error).__name__}: {error}"[:200])
    if problems:
        print("Self-check FAILED:")
        for problem in problems:
            print(" -", problem)
        return 1
    print("Self-check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""

COMMON_STEPS = """Requirements
- Windows 10 or 11
- Python 3.15 recommended (https://www.python.org/downloads/windows/).
  Setup.bat also accepts 3.12-3.14 if its self-check passes; only 3.15 was tested.
- Internet once, to install the Python packages

Steps
1. Double-click Setup.bat (one time only; again if you move this folder).
2. Double-click "Start AutoHeal.bat". The dashboard opens in your browser.
   It is only reachable from this PC (127.0.0.1).
3. Close the black window to stop AutoHeal.

AI (AutoHeal's main feature)
- Add your OWN OpenRouter key in AutoHeal > AI settings (create one at openrouter.ai/keys).
  It is saved only in the .env file of THIS folder.
- Without a key AI is off and AutoHeal uses its built-in offline rules.
- Privacy: with a key, system measurements and process/app names are sent to
  OpenRouter. Window titles and file paths are not sent. Without a key nothing
  leaves this PC.

Data
- Configuration, API key, history, logs and telemetry are kept only inside this
  folder (.env, config.py, logs\\). Nothing is shared with other PCs.
- Some checks (BitLocker, TPM, some event logs) need administrator rights;
  without them they show as unavailable. That is normal.
"""

START_HERE = {
    READ_ONLY_EDITION: """AutoHeal AI - READ-ONLY edition
================================

This copy only LOOKS at the PC. It monitors CPU, RAM, disk, network and Windows
health, explains problems and suggests repairs, but it never changes anything:
repair buttons are disabled and every repair is blocked in the code.

""" + COMMON_STEPS,
    HEALING_EDITION: """AutoHeal AI - HEALING edition
==============================

This copy monitors THIS PC, explains problems, recommends repairs and can carry
them out on THIS PC - but only after you approve each exact repair (which app,
process, service, device or network action). Before anything runs, AutoHeal
measures again and re-checks its safety rules; protected Windows processes and
services are never touched, and after a repair it measures whether it worked.

Administrator rights: "Start AutoHeal.bat" runs AutoHeal as a normal user.
Repairs that need administrator rights (for example Windows services, network
adapters, DNS or devices) are then blocked with a clear reason and left for
manual review. To allow them, close AutoHeal and double-click
"Start AutoHeal (Administrator).bat" instead; Windows asks you to confirm.
Every repair still needs your approval, and only one repair runs at a time
on this PC, even with two AutoHeal windows open.

To use it without any repairs, set AUTOHEAL_READ_ONLY=1 before starting it, or
put an empty file named READ_ONLY in this folder.

""" + COMMON_STEPS,
}

EDITIONS = {
    READ_ONLY_EDITION: {
        "package": "AutoHeal-ReadOnly",
        "label": "read-only",
        "read_only": True,
        "start_env": "set AUTOHEAL_READ_ONLY=1\n",
    },
    HEALING_EDITION: {
        "package": "AutoHeal-Healing",
        "label": "healing",
        "read_only": False,
        "start_env": "",
    },
}
PACKAGE_NAME = EDITIONS[READ_ONLY_EDITION]["package"]          # kept for older callers
HEALING_PACKAGE_NAME = EDITIONS[HEALING_EDITION]["package"]


def _config_edits(edition):
    """Exact config.py lines rewritten in the package copy (each must match once)."""
    read_only = EDITIONS[edition]["read_only"]
    return (
        (r"^READ_ONLY_MODE = .*$",
         "READ_ONLY_MODE = True  # read-only package: never change this PC" if read_only
         else "READ_ONLY_MODE = False  # healing package: repairs only after local approval"),
        (r"^NETWORK_ADAPTER_NAME = .*$",
         'NETWORK_ADAPTER_NAME = ""  # portable package: auto-detect the single physical adapter'),
        (r"^APP_EDITION = .*$", f'APP_EDITION = "{edition}"  # set by tools/build_portable.py'),
    )


def _app_requirements():
    """requirements.txt without the test-only section."""
    lines = []
    for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if line.strip().lower().startswith("# tests"):
            break
        lines.append(line)
    return "\n".join(lines).rstrip() + "\n"


def _should_copy(path):
    return (path.suffix in ALLOWED_SUFFIXES
            and "__pycache__" not in path.parts
            and not path.name.startswith(SKIP_PREFIXES))


def _edit_config(text, edition=READ_ONLY_EDITION):
    newline = "\r\n" if "\r\n" in text else "\n"
    body = text.replace("\r\n", "\n")
    for pattern, replacement in _config_edits(edition):
        body, count = re.subn(pattern, replacement, body, flags=re.MULTILINE)
        if count != 1:
            raise RuntimeError(f"config.py: expected one line matching {pattern!r}, found {count}")
    return body.replace("\n", newline)


def _write_text(path, text, *, crlf=False):
    data = text.replace("\r\n", "\n")
    if crlf:
        data = data.replace("\n", "\r\n")
    path.write_bytes(data.encode("utf-8"))


def _prepare_output(package_dir, output):
    output.mkdir(parents=True, exist_ok=True)
    if package_dir.exists():
        # Only ever delete a previous build of an AutoHeal package, never anything else.
        if not ((package_dir / EDITION_FILE).is_file() or (package_dir / "READ_ONLY").is_file()):
            raise RuntimeError(f"{package_dir} exists but is not an AutoHeal package; refusing to delete it.")
        shutil.rmtree(package_dir)


def _check_output_folder(output):
    protected = [PROJECT_ROOT / folder for folder in INCLUDE_DIRS]
    if output == PROJECT_ROOT or any(output == folder or folder in output.parents for folder in protected):
        raise RuntimeError("Choose an output folder outside the project root and the app code folders.")


def verify_package(package_dir, edition=READ_ONLY_EDITION):
    """Raise if the package is unsafe, incomplete or the wrong edition; return the .py count."""
    package_dir = Path(package_dir)
    problems = []
    for forbidden in (".env", ".git", "conftest.py", "pytest.ini", "CLAUDE.md"):
        if (package_dir / forbidden).exists():
            problems.append(f"{forbidden} must not be in the package")
    for path in package_dir.rglob("*"):
        if path.is_file() and (path.name.startswith(SKIP_PREFIXES)
                               or path.name.startswith("os_health_report")
                               or path.suffix in {".json", ".jsonl", ".zip"}):
            problems.append(f"unexpected file {path.relative_to(package_dir)}")

    edition_file = package_dir / EDITION_FILE
    if not edition_file.is_file() or edition_file.read_text(encoding="utf-8").strip() != edition:
        problems.append(f"{EDITION_FILE} must say {edition!r}")
    config_text = (package_dir / "config.py").read_text(encoding="utf-8")
    start_text = (package_dir / "Start AutoHeal.bat").read_text(encoding="utf-8")
    if not re.search(rf'^APP_EDITION = "{re.escape(edition)}"', config_text, flags=re.MULTILINE):
        problems.append("config.py has the wrong APP_EDITION")
    if not re.search(r'^NETWORK_ADAPTER_NAME = ""', config_text, flags=re.MULTILINE):
        problems.append("config.py must auto-detect the network adapter")
    for required in ("Setup.bat", "Start AutoHeal.bat", "START_HERE.txt", "self_check.py",
                     ".env.example", "requirements.txt"):
        if not (package_dir / required).is_file():
            problems.append(f"{required} missing")
    if "runas" in start_text.lower():
        problems.append("Start AutoHeal.bat must never ask for administrator rights")
    if EDITIONS[edition]["read_only"]:
        if (package_dir / ADMIN_START_SCRIPT).exists():
            problems.append("the read-only package must not contain an administrator start file")
        if not (package_dir / "READ_ONLY").is_file():
            problems.append("READ_ONLY marker missing")
        if not re.search(r"^READ_ONLY_MODE = True", config_text, flags=re.MULTILINE):
            problems.append("config.py is not in read-only mode")
        if "AUTOHEAL_READ_ONLY=1" not in start_text:
            problems.append("Start AutoHeal.bat must force read-only mode")
    else:
        if (package_dir / "READ_ONLY").exists():
            problems.append("the healing package must not contain the READ_ONLY marker")
        if not re.search(r"^READ_ONLY_MODE = False", config_text, flags=re.MULTILINE):
            problems.append("config.py must not force read-only mode in the healing package")
        if "AUTOHEAL_READ_ONLY" in start_text:
            problems.append("Start AutoHeal.bat must not change the read-only setting")
        admin_start = package_dir / ADMIN_START_SCRIPT
        if not admin_start.is_file():
            problems.append(f"{ADMIN_START_SCRIPT} missing")
        elif "AUTOHEAL_READ_ONLY" in admin_start.read_text(encoding="utf-8"):
            problems.append(f"{ADMIN_START_SCRIPT} must not change the read-only setting")

    py_files = list(package_dir.rglob("*.py"))
    for path in py_files:
        check = Path(str(path) + ".check")
        try:
            py_compile.compile(str(path), doraise=True, cfile=str(check))
        except py_compile.PyCompileError as error:
            problems.append(f"does not compile: {path.relative_to(package_dir)} ({error.msg[:80]})")
        finally:
            check.unlink(missing_ok=True)
    if problems:
        raise RuntimeError("Package check failed:\n- " + "\n- ".join(problems))
    return len(py_files)


def build(output, edition=READ_ONLY_EDITION):
    """Build one edition. Returns (package_dir, zip_path, python_file_count)."""
    if edition not in EDITIONS:
        raise ValueError(f"Unknown edition {edition!r}; use one of {sorted(EDITIONS)}")
    settings = EDITIONS[edition]
    output = Path(output).resolve()
    _check_output_folder(output)
    package_dir = output / settings["package"]
    _prepare_output(package_dir, output)
    package_dir.mkdir()

    for folder in INCLUDE_DIRS:
        for path in sorted((PROJECT_ROOT / folder).rglob("*")):
            if path.is_file() and _should_copy(path):
                target = package_dir / path.relative_to(PROJECT_ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
    for name in INCLUDE_FILES:
        shutil.copy2(PROJECT_ROOT / name, package_dir / name)

    config_path = package_dir / "config.py"
    config_path.write_bytes(_edit_config(config_path.read_bytes().decode("utf-8"), edition).encode("utf-8"))
    if settings["read_only"]:
        _write_text(package_dir / "READ_ONLY", READ_ONLY_TEXT)
    _write_text(package_dir / EDITION_FILE, edition + "\n")
    _write_text(package_dir / ".env.example", ENV_EXAMPLE)
    _write_text(package_dir / "requirements.txt", _app_requirements())
    _write_text(package_dir / "Setup.bat", SETUP_BAT.replace("{label}", settings["label"]), crlf=True)
    _write_text(package_dir / "Start AutoHeal.bat",
                START_BAT.replace("{env_line}", settings["start_env"]), crlf=True)
    _write_text(package_dir / "START_HERE.txt", START_HERE[edition], crlf=True)
    _write_text(package_dir / "self_check.py", SELF_CHECK_PY)
    if not settings["read_only"]:
        _write_text(package_dir / ADMIN_START_SCRIPT, ADMIN_START_BAT, crlf=True)

    py_count = verify_package(package_dir, edition)
    archive = shutil.make_archive(str(output / settings["package"]), "zip",
                                  root_dir=output, base_dir=settings["package"])
    return package_dir, Path(archive), py_count


def build_all(output):
    """Build both editions; returns {edition: (package_dir, zip_path, py_count)}."""
    return {edition: build(output, edition) for edition in EDITIONS}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build the portable AutoHeal packages.")
    parser.add_argument("--output", default=str(PROJECT_ROOT / "dist"), help="output folder (default: dist)")
    parser.add_argument("--edition", choices=sorted(EDITIONS) + ["all"], default="all",
                        help="which package to build (default: all)")
    args = parser.parse_args(argv)
    editions = list(EDITIONS) if args.edition == "all" else [args.edition]
    try:
        for edition in editions:
            package_dir, archive, py_count = build(args.output, edition)
            print(f"[{edition}] package folder: {package_dir}")
            print(f"[{edition}] zip to copy to another PC: {archive}")
            print(f"[{edition}] {py_count} Python files compile; edition settings checked.")
    except Exception as error:
        print(f"Build failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
