"""Build Windows installers (setup .exe) for AutoHeal, with a private Python inside.

Usage (from the project folder, needs internet the first time for the packages):

    py -3.15 tools/build_installer.py                    # both editions
    py -3.15 tools/build_installer.py --edition healing

Output: dist/AutoHeal-Healing-Setup.exe and dist/AutoHeal-ReadOnly-Setup.exe.

How it works (no new tools; IExpress is part of Windows):
1. tools/build_portable.py builds and checks the edition (same app code, same
   read-only rules, never .env/tests/history).
2. The official Python embeddable package (pinned version and SHA-256 from
   python.org) is unpacked into python/, and the app's requirements are
   installed into python/Lib/site-packages, so the target PC needs nothing.
3. Launchers, installer.ps1 / uninstall.ps1 and a payload zip are written, and
   IExpress wraps them into one setup .exe.

The installer is per-user (no administrator rights): it installs to
%LOCALAPPDATA%\\Programs\\<edition folder>, adds Start menu and Desktop
shortcuts and an "Installed apps" entry with Uninstall. Each installation keeps
its own .env (API key), history, logs and telemetry; reinstalling keeps them.
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import build_portable as bp


PROJECT_ROOT = bp.PROJECT_ROOT
CACHE_DIR = PROJECT_ROOT / "build_cache"
APP_VERSION = "2.0.0"
PYTHON_VERSION = "3.15.2"
EMBED_NAME = f"python-{PYTHON_VERSION}-embed-amd64.zip"
EMBED_URL = f"https://www.python.org/ftp/python/{PYTHON_VERSION}/{EMBED_NAME}"
# From python.org's SPDX file for this download (python-3.15.2-embed-amd64.zip.spdx.json).
EMBED_SHA256 = "d012f3aa29cf07436dae8aea1fec0fd195c2612a0b059b1f915ae0afb9ad1f62"
PTH_NAME = "python315._pth"

INSTALLER = {
    bp.READ_ONLY_EDITION: {"folder": "AutoHeal-ReadOnly", "display_name": "AutoHeal AI (Read-Only)",
                           "setup": "AutoHeal-ReadOnly-Setup.exe", "elevate": False,
                           "no_admin_launcher": ""},
    bp.HEALING_EDITION: {"folder": "AutoHeal-Healing", "display_name": "AutoHeal AI",
                         "setup": "AutoHeal-Healing-Setup.exe", "elevate": True,
                         "no_admin_launcher": "AutoHeal (without admin).cmd"},
}

# Files of the zip edition that the installed app replaces with its own launchers.
ZIP_ONLY_FILES = ("Setup.bat", "Start AutoHeal.bat", bp.ADMIN_START_SCRIPT, "START_HERE.txt")

PTH_TEXT = "python315.zip\n.\nLib\\site-packages\n..\nimport site\n"

LAUNCHER_CMD = r"""@echo off
title AutoHeal AI
cd /d "%~dp0"
{env_line}echo AutoHeal AI is starting on this PC. The dashboard opens in your browser.
echo Keep this window open while you use AutoHeal; close it to stop AutoHeal.
"python\python.exe" -m streamlit run dashboard\app.py --browser.gatherUsageStats false
if errorlevel 1 pause
"""

# Healing app main launcher: always asks Windows (UAC) for administrator rights.
# If the user says No (or cannot elevate), AutoHeal starts without them and
# admin-only repairs stay in manual review. Approval and safety checks are unchanged.
ELEVATED_LAUNCHER_CMD = r"""@echo off
title AutoHeal AI
cd /d "%~dp0"
net session >nul 2>&1
if not errorlevel 1 goto run
echo AutoHeal asks Windows for administrator rights so it can carry out every approved repair.
echo Click Yes in the Windows prompt. Every repair still needs your approval in AutoHeal.
set "AH_SELF=%~f0"
powershell -NoProfile -Command "Start-Process -FilePath $env:AH_SELF -Verb RunAs"
if not errorlevel 1 exit /b
echo.
echo Administrator rights were not granted. AutoHeal starts WITHOUT them;
echo repairs that need them stay in manual review.
:run
echo AutoHeal AI is starting on this PC. The dashboard opens in your browser.
echo Keep this window open while you use AutoHeal; close it to stop AutoHeal.
"python\python.exe" -m streamlit run dashboard\app.py --browser.gatherUsageStats false
if errorlevel 1 pause
"""

# One line on purpose: cmd parses the whole line before the folder is deleted.
UNINSTALL_CMD = ('@cd /d "%TEMP%" & powershell -NoProfile -ExecutionPolicy Bypass '
                 '-File "%~dp0uninstall.ps1" & exit /b\n')

INSTALL_CMD = ('@echo off\r\necho Installing AutoHeal AI for this Windows user...\r\n'
               'powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"\r\n'
               'exit /b %errorlevel%\r\n')

ABOUT_TEXT = {
    bp.READ_ONLY_EDITION: (
        "AutoHeal AI (Read-Only)\n\nMonitors this PC, explains problems and suggests repairs.\n"
        "It never changes anything: repair buttons are disabled and repairs are blocked in the code.\n"),
    bp.HEALING_EDITION: (
        "AutoHeal AI\n\nMonitors THIS PC, explains problems, recommends repairs and carries them out\n"
        "only after you approve each exact repair. Repairs that need administrator rights stay in\n"
        "manual review unless AutoHeal runs as administrator. \"AutoHeal AI\" asks Windows for\n"
        "administrator rights each time it starts (click Yes). \"AutoHeal AI (without admin)\" never does.\n"
        "To use it without repairs, create an empty file named READ_ONLY in this folder.\n"),
}
COMMON_ABOUT = (
    "\nOpen it from the Start menu or the Desktop shortcut. Your browser shows the dashboard\n"
    "(only reachable from this PC). Keep the black window open; close it to stop AutoHeal.\n\n"
    "AI is AutoHeal's main feature. Add or change your OWN OpenRouter key in AutoHeal > AI settings\n"
    "(the installer also asks for it). It is saved only in this folder's .env file, on this PC.\n"
    "Without a key AI is off and AutoHeal falls back to its built-in offline rules. With a key,\n"
    "measurements and process/app names are sent to OpenRouter (no window titles or file paths).\n\n"
    "Data: settings, API key, history, logs and telemetry stay in this folder, on this PC only.\n"
    "Uninstall: Settings > Apps > Installed apps, or the Uninstall shortcut in the Start menu.\n"
    "Uninstalling removes this folder, including its history and API key file.\n"
)

INSTALL_PS1 = r"""# AutoHeal AI installer (per user, no administrator rights). Generated by tools/build_installer.py.
param(
  [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'Programs'),
  [string]$StartMenuRoot = [Environment]::GetFolderPath('Programs'),
  [string]$DesktopDir = [Environment]::GetFolderPath('Desktop'),
  [switch]$NoRegistry,
  [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$info = Get-Content -LiteralPath (Join-Path $here 'installer.json') -Raw | ConvertFrom-Json

function Show-Message([string]$text, [int]$icon) {
  Write-Host $text
  if (-not $Quiet) { $null = (New-Object -ComObject WScript.Shell).Popup($text, 0, $info.display_name, $icon) }
}

$KeyPattern = '^[A-Za-z0-9_\-.]{20,300}$'

function Test-SavedKey([string]$envFile) {
  if (-not (Test-Path -LiteralPath $envFile)) { return $false }
  foreach ($line in Get-Content -LiteralPath $envFile) {
    if ($line -match '^\s*(export\s+)?OPENROUTER_API_KEY\s*=\s*(.*)$' -and $Matches[2].Trim().Trim('"', "'")) { return $true }
  }
  return $false
}

function Read-ApiKey {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  $form = New-Object Windows.Forms.Form
  $form.Text = $info.display_name + ' - AI key'
  $form.Size = New-Object Drawing.Size(540, 240)
  $form.StartPosition = 'CenterScreen'
  $form.FormBorderStyle = 'FixedDialog'
  $form.MaximizeBox = $false; $form.MinimizeBox = $false; $form.TopMost = $true
  $label = New-Object Windows.Forms.Label
  $label.Location = New-Object Drawing.Point(12, 12); $label.Size = New-Object Drawing.Size(500, 80)
  $label.Text = "AI is AutoHeal's main feature. Paste your OpenRouter API key (create one at openrouter.ai/keys).`r`n`r`nIt is saved only on this PC, in AutoHeal's own folder. You can also add or change it later in AutoHeal > AI settings."
  $box = New-Object Windows.Forms.TextBox
  $box.Location = New-Object Drawing.Point(12, 100); $box.Size = New-Object Drawing.Size(500, 24)
  $box.UseSystemPasswordChar = $true
  $ok = New-Object Windows.Forms.Button
  $ok.Text = 'Save key'; $ok.Location = New-Object Drawing.Point(336, 145); $ok.DialogResult = 'OK'
  $later = New-Object Windows.Forms.Button
  $later.Text = 'Later'; $later.Location = New-Object Drawing.Point(436, 145); $later.DialogResult = 'Cancel'
  $form.Controls.AddRange(@($label, $box, $ok, $later))
  $form.AcceptButton = $ok; $form.CancelButton = $later
  $answer = $form.ShowDialog()
  $value = $box.Text.Trim()
  $form.Dispose()
  if ($answer -eq 'OK') { return $value }
  return ''
}

function Save-ApiKey([string]$envFile, [string]$key) {
  $lines = @()
  if (Test-Path -LiteralPath $envFile) {
    $lines = @(Get-Content -LiteralPath $envFile | Where-Object { $_ -notmatch '^\s*(export\s+)?OPENROUTER_API_KEY\s*=' })
  }
  $lines += 'OPENROUTER_API_KEY=' + $key
  Set-Content -LiteralPath $envFile -Value $lines -Encoding ASCII
}

function Test-AppRunning([string]$folder) {
  $prefix = (Join-Path $folder '').ToLower()
  foreach ($process in Get-Process -ErrorAction SilentlyContinue) {
    try { if ($process.Path -and $process.Path.ToLower().StartsWith($prefix)) { return $true } } catch { }
  }
  return $false
}

$stage = Join-Path ([IO.Path]::GetTempPath()) ('autoheal-install-' + [guid]::NewGuid().ToString('N'))
try {
  $dest = Join-Path $InstallRoot $info.folder
  New-Item -ItemType Directory -Path $stage | Out-Null
  Write-Host 'Unpacking AutoHeal (this can take a minute)...'
  $zip = Join-Path $here $info.payload
  & tar.exe -xf $zip -C $stage 2>$null
  if ($LASTEXITCODE -ne 0) { Expand-Archive -LiteralPath $zip -DestinationPath $stage -Force }
  $new = Join-Path $stage $info.folder
  if (-not (Test-Path -LiteralPath (Join-Path $new 'AUTOHEAL_EDITION'))) { throw 'The installer is damaged (AutoHeal files missing).' }

  $keep = Join-Path $stage 'keep'
  if (Test-Path -LiteralPath $dest) {
    if (-not (Test-Path -LiteralPath (Join-Path $dest 'AUTOHEAL_EDITION'))) {
      throw "$dest already exists and is not an AutoHeal installation. Nothing was changed."
    }
    if (Test-AppRunning $dest) { throw 'AutoHeal is running. Close the AutoHeal window and run the installer again.' }
    # Remove the previous version's shortcuts (names can change between versions).
    $oldRecord = Join-Path $dest 'install_record.json'
    if (Test-Path -LiteralPath $oldRecord) {
      try {
        $old = Get-Content -LiteralPath $oldRecord -Raw | ConvertFrom-Json
        foreach ($shortcut in @($old.shortcuts)) {
          if ($shortcut -and $shortcut.ToLower().EndsWith('.lnk')) { Remove-Item -LiteralPath $shortcut -Force -ErrorAction SilentlyContinue }
        }
      } catch { }
    }
    New-Item -ItemType Directory -Path (Join-Path $keep 'logs') -Force | Out-Null
    if (Test-Path -LiteralPath (Join-Path $dest '.env')) { Copy-Item -LiteralPath (Join-Path $dest '.env') -Destination $keep }
    if (Test-Path -LiteralPath (Join-Path $dest 'logs')) {
      Get-ChildItem -LiteralPath (Join-Path $dest 'logs') -File |
        Where-Object { $_.Extension -in @('.json', '.jsonl') } |
        Copy-Item -Destination (Join-Path $keep 'logs')
    }
    Remove-Item -LiteralPath $dest -Recurse -Force
  }
  New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
  Move-Item -LiteralPath $new -Destination $dest
  if (Test-Path -LiteralPath $keep) { Copy-Item -Path (Join-Path $keep '*') -Destination $dest -Recurse -Force }
  if (-not (Test-Path -LiteralPath (Join-Path $dest '.env'))) {
    Copy-Item -LiteralPath (Join-Path $dest '.env.example') -Destination (Join-Path $dest '.env')
  }

  $envFile = Join-Path $dest '.env'
  $aiReady = Test-SavedKey $envFile
  if (-not $aiReady -and -not $Quiet) {
    for ($try = 1; $try -le 3 -and -not $aiReady; $try++) {
      $key = Read-ApiKey
      if (-not $key) { break }
      if ($key -match $KeyPattern) {
        Save-ApiKey $envFile $key
        $aiReady = $true
      } else {
        $null = (New-Object -ComObject WScript.Shell).Popup('That does not look like an API key (letters, digits, - _ . only). Please paste it again.', 0, $info.display_name, 48)
      }
    }
    $key = $null
  }

  Write-Host 'Checking the installation...'
  & (Join-Path $dest 'python\python.exe') (Join-Path $dest 'self_check.py')
  if ($LASTEXITCODE -ne 0) { throw 'The self-check failed (details in the installer window).' }

  $shell = New-Object -ComObject WScript.Shell
  $icon = (Join-Path $dest 'python\python.exe') + ',0'
  $shortcuts = @()
  function New-AppShortcut([string]$path, [string]$target, [string]$description) {
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $target
    $link.WorkingDirectory = $dest
    $link.Description = $description
    $link.IconLocation = $icon
    $link.Save()
    $script:shortcuts += $path
  }
  $menu = Join-Path $StartMenuRoot $info.display_name
  New-Item -ItemType Directory -Path $menu -Force | Out-Null
  New-AppShortcut (Join-Path $menu ($info.display_name + '.lnk')) (Join-Path $dest 'AutoHeal.cmd') 'Open the AutoHeal dashboard for this PC'
  if ($info.no_admin_launcher) {
    New-AppShortcut (Join-Path $menu ($info.display_name + ' (without admin).lnk')) (Join-Path $dest $info.no_admin_launcher) 'Open AutoHeal without administrator rights'
  }
  New-AppShortcut (Join-Path $menu ('Uninstall ' + $info.display_name + '.lnk')) (Join-Path $dest 'Uninstall.cmd') 'Remove AutoHeal from this PC'
  New-AppShortcut (Join-Path $DesktopDir ($info.display_name + '.lnk')) (Join-Path $dest 'AutoHeal.cmd') 'Open the AutoHeal dashboard for this PC'

  $registryKey = ''
  if (-not $NoRegistry) {
    $registryKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\' + $info.folder
    New-Item -Path $registryKey -Force | Out-Null
    $uninstall = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $dest 'uninstall.ps1') + '"'
    $values = @{ DisplayName = $info.display_name; DisplayVersion = $info.version; Publisher = 'AutoHeal AI';
                 InstallLocation = $dest; UninstallString = $uninstall; DisplayIcon = $icon }
    foreach ($name in $values.Keys) { New-ItemProperty -Path $registryKey -Name $name -Value $values[$name] -PropertyType String -Force | Out-Null }
    New-ItemProperty -Path $registryKey -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $registryKey -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null
  }
  @{ shortcuts = $shortcuts; menu_folder = $menu; registry_key = $registryKey } | ConvertTo-Json |
    Set-Content -LiteralPath (Join-Path $dest 'install_record.json') -Encoding UTF8

  $aiNote = 'AI is on.'
  if (-not $aiReady) { $aiNote = 'AI is off until you add your OpenRouter key in AutoHeal > AI settings.' }
  Show-Message ($info.display_name + ' is installed for this Windows user.' + [Environment]::NewLine +
                'Open it from the Start menu or the Desktop shortcut.' + [Environment]::NewLine + $aiNote) 64
  exit 0
} catch {
  Show-Message ('AutoHeal could not be installed: ' + $_.Exception.Message) 16
  exit 1
} finally {
  Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
"""

UNINSTALL_PS1 = r"""# AutoHeal AI uninstaller. Generated by tools/build_installer.py.
param([switch]$Quiet)
$ErrorActionPreference = 'Stop'
$dest = Split-Path -Parent $MyInvocation.MyCommand.Path
$name = 'AutoHeal AI'

function Show-Message([string]$text, [int]$flags) {
  Write-Host $text
  if ($Quiet) { return 6 }
  return (New-Object -ComObject WScript.Shell).Popup($text, 0, $name, $flags)
}

if (-not (Test-Path -LiteralPath (Join-Path $dest 'AUTOHEAL_EDITION'))) {
  $null = Show-Message 'This folder is not an AutoHeal installation. Nothing was removed.' 16
  exit 1
}
$record = $null
if (Test-Path -LiteralPath (Join-Path $dest 'install_record.json')) {
  $record = Get-Content -LiteralPath (Join-Path $dest 'install_record.json') -Raw | ConvertFrom-Json
}
$answer = Show-Message ('Remove AutoHeal from this PC?' + [Environment]::NewLine +
                        'This deletes ' + $dest + ', including its history and API key file.') 36
if ($answer -ne 6) { exit 0 }

$prefix = (Join-Path $dest '').ToLower()
foreach ($process in Get-Process -ErrorAction SilentlyContinue) {
  try {
    if ($process.Path -and $process.Path.ToLower().StartsWith($prefix)) {
      $null = Show-Message 'AutoHeal is running. Close the AutoHeal window and uninstall again.' 48
      exit 1
    }
  } catch { }
}

Set-Location -LiteralPath ([IO.Path]::GetTempPath())
try {
  Remove-Item -LiteralPath $dest -Recurse -Force
} catch {
  $null = Show-Message ('Some files could not be removed: ' + $_.Exception.Message) 48
  exit 1
}
if ($record) {
  foreach ($shortcut in @($record.shortcuts)) {
    if ($shortcut -and $shortcut.ToLower().EndsWith('.lnk')) { Remove-Item -LiteralPath $shortcut -Force -ErrorAction SilentlyContinue }
  }
  if ($record.menu_folder -and (Test-Path -LiteralPath $record.menu_folder) -and
      -not (Get-ChildItem -LiteralPath $record.menu_folder -Force)) {
    Remove-Item -LiteralPath $record.menu_folder -Force -ErrorAction SilentlyContinue
  }
  if ($record.registry_key -and $record.registry_key.StartsWith('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AutoHeal-')) {
    Remove-Item -LiteralPath $record.registry_key -Recurse -Force -ErrorAction SilentlyContinue
  }
}
$null = Show-Message 'AutoHeal was removed from this PC.' 64
exit 0
"""

SED_TEMPLATE = """[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=0
HideExtractAnimation=1
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=%InstallPrompt%
DisplayLicense=%DisplayLicense%
FinishMessage=%FinishMessage%
TargetName=%TargetName%
FriendlyName=%FriendlyName%
AppLaunched=%AppLaunched%
PostInstallCmd=%PostInstallCmd%
AdminQuietInstCmd=%AdminQuietInstCmd%
UserQuietInstCmd=%UserQuietInstCmd%
SourceFiles=SourceFiles
[Strings]
InstallPrompt=
DisplayLicense=
FinishMessage=
TargetName={target}
FriendlyName={friendly}
AppLaunched=cmd /c install.cmd
PostInstallCmd=<None>
AdminQuietInstCmd=
UserQuietInstCmd=
FILE0="install.cmd"
FILE1="install.ps1"
FILE2="installer.json"
FILE3="payload.zip"
[SourceFiles]
SourceFiles0={source}\\
[SourceFiles0]
%FILE0%=
%FILE1%=
%FILE2%=
%FILE3%=
"""


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verified_embed_zip(path=None, expected=None):
    """Return the embeddable Python zip after checking its pinned SHA-256."""
    expected = expected or EMBED_SHA256
    path = Path(path or CACHE_DIR / EMBED_NAME)
    if not path.is_file():
        raise RuntimeError(f"{path} is missing. Download {EMBED_URL} into {CACHE_DIR} first.")
    actual = _sha256(path)
    if actual != expected:
        raise RuntimeError(f"{path.name} has SHA-256 {actual}, expected {expected}; refusing to use it.")
    return path


def install_runtime(embed_zip, app_dir):
    """Unpack the private Python into app_dir/python and make it find the app and packages."""
    runtime = Path(app_dir) / "python"
    runtime.mkdir()
    with zipfile.ZipFile(embed_zip) as archive:
        archive.extractall(runtime)
    pth = runtime / PTH_NAME
    if not pth.is_file():
        raise RuntimeError(f"{PTH_NAME} not found in the embeddable package")
    pth.write_text(PTH_TEXT, encoding="utf-8", newline="\n")
    return runtime


def _requirements_key():
    text = (PROJECT_ROOT / "requirements.txt").read_bytes()
    return hashlib.sha256(text + PYTHON_VERSION.encode()).hexdigest()[:12]


def site_packages(python=sys.executable, runner=subprocess.run):
    """Install the app requirements once (wheels only) into a cached folder and return it."""
    if sys.version_info[:2] != (3, 15) or sys.maxsize <= 2**32:
        raise RuntimeError("Build the installer with 64-bit Python 3.15 (py -3.15), matching the bundled Python.")
    target = CACHE_DIR / f"site-packages-{_requirements_key()}"
    if (target / ".complete").is_file():
        return target
    if target.exists():
        shutil.rmtree(target)
    requirements = CACHE_DIR / "app-requirements.txt"
    CACHE_DIR.mkdir(exist_ok=True)
    requirements.write_text(bp._app_requirements(), encoding="utf-8")
    command = [python, "-m", "pip", "install", "--target", str(target), "--only-binary=:all:",
               "--no-compile", "--disable-pip-version-check", "-r", str(requirements)]
    completed = runner(command, capture_output=True, text=True)
    if completed.returncode != 0:
        raise RuntimeError("pip could not install the app packages:\n" + (completed.stderr or "")[-2000:])
    (target / ".complete").write_text("ok", encoding="utf-8")
    return target


def _write(path, text, crlf=False):
    data = text.replace("\r\n", "\n")
    path.write_bytes((data.replace("\n", "\r\n") if crlf else data).encode("utf-8"))


def prepare_app(output, edition, embed_zip, packages_dir):
    """Build the installed-app folder for one edition. Returns its path."""
    settings = INSTALLER[edition]
    portable_dir, _, _ = bp.build(Path(output) / "portable", edition)
    app_dir = Path(output) / "payload" / settings["folder"]
    if app_dir.parent.exists():
        shutil.rmtree(app_dir.parent)
    app_dir.parent.mkdir(parents=True)
    shutil.copytree(portable_dir, app_dir)
    for name in ZIP_ONLY_FILES:
        (app_dir / name).unlink(missing_ok=True)

    runtime = install_runtime(embed_zip, app_dir)
    shutil.copytree(packages_dir, runtime / "Lib" / "site-packages",
                    ignore=shutil.ignore_patterns(".complete", "__pycache__", "*.pyc"))
    env_line = "set AUTOHEAL_READ_ONLY=1\n" if bp.EDITIONS[edition]["read_only"] else ""
    normal = LAUNCHER_CMD.replace("{env_line}", env_line)
    if settings["elevate"]:
        _write(app_dir / "AutoHeal.cmd", ELEVATED_LAUNCHER_CMD, crlf=True)
        _write(app_dir / settings["no_admin_launcher"],
               normal.replace("title AutoHeal AI\n", "title AutoHeal AI (without admin)\n"), crlf=True)
    else:
        _write(app_dir / "AutoHeal.cmd", normal, crlf=True)
    _write(app_dir / "Uninstall.cmd", UNINSTALL_CMD, crlf=True)
    _write(app_dir / "uninstall.ps1", UNINSTALL_PS1, crlf=True)
    _write(app_dir / "ABOUT.txt", ABOUT_TEXT[edition] + COMMON_ABOUT, crlf=True)
    verify_app(app_dir, edition)
    return app_dir


def verify_app(app_dir, edition):
    """Raise if the installed-app folder is unsafe or the wrong edition."""
    app_dir = Path(app_dir)
    settings = INSTALLER[edition]
    problems = []
    if (app_dir / ".env").exists():
        problems.append(".env must not be in the installer")
    for name in ("AUTOHEAL_EDITION", "config.py", "self_check.py", ".env.example", "AutoHeal.cmd",
                 "Uninstall.cmd", "uninstall.ps1", "ABOUT.txt", "python/python.exe", f"python/{PTH_NAME}"):
        if not (app_dir / name).is_file():
            problems.append(f"{name} missing")
    if (app_dir / "AUTOHEAL_EDITION").is_file() and \
            (app_dir / "AUTOHEAL_EDITION").read_text(encoding="utf-8").strip() != edition:
        problems.append("wrong AUTOHEAL_EDITION")
    for name in ZIP_ONLY_FILES:
        if (app_dir / name).exists():
            problems.append(f"{name} belongs to the zip package only")
    for path in app_dir.rglob("*"):
        if "python" in path.relative_to(app_dir).parts[:1]:
            continue                                   # third-party runtime and packages
        if path.is_file() and (path.name.startswith(bp.SKIP_PREFIXES) or path.name.startswith("os_health_report")
                               or path.suffix in {".json", ".jsonl", ".zip"}):
            problems.append(f"unexpected file {path.relative_to(app_dir)}")
    launcher = (app_dir / "AutoHeal.cmd").read_text(encoding="utf-8") if (app_dir / "AutoHeal.cmd").is_file() else ""
    if settings["elevate"]:
        if "-Verb RunAs" not in launcher or "net session" not in launcher or ":run" not in launcher:
            problems.append("AutoHeal.cmd must ask for administrator rights and fall back without them")
        no_admin = app_dir / settings["no_admin_launcher"]
        if not no_admin.is_file():
            problems.append(f"{settings['no_admin_launcher']} missing")
        elif "runas" in no_admin.read_text(encoding="utf-8").lower():
            problems.append(f"{settings['no_admin_launcher']} must never ask for administrator rights")
    elif "runas" in launcher.lower():
        problems.append("AutoHeal.cmd must never ask for administrator rights")
    if bp.EDITIONS[edition]["read_only"]:
        if not (app_dir / "READ_ONLY").is_file():
            problems.append("READ_ONLY marker missing")
        if "AUTOHEAL_READ_ONLY=1" not in launcher:
            problems.append("AutoHeal.cmd must force read-only mode")
        if any(app_dir.glob("AutoHeal (*).cmd")):
            problems.append("the read-only app must have only its one AutoHeal.cmd launcher")
    else:
        if (app_dir / "READ_ONLY").exists():
            problems.append("the healing app must not contain the READ_ONLY marker")
        if "AUTOHEAL_READ_ONLY" in launcher:
            problems.append("AutoHeal.cmd must not change the read-only setting")
    pth = app_dir / "python" / PTH_NAME
    if pth.is_file() and pth.read_text(encoding="utf-8") != PTH_TEXT:
        problems.append(f"{PTH_NAME} is not configured for AutoHeal")
    if problems:
        raise RuntimeError("Installer check failed:\n- " + "\n- ".join(problems))


def write_installer_files(stage, app_dir, edition):
    """Write payload.zip, installer.json, install.ps1 and install.cmd into stage."""
    settings = INSTALLER[edition]
    stage = Path(stage)
    stage.mkdir(parents=True, exist_ok=True)
    shutil.make_archive(str(stage / "payload"), "zip", root_dir=app_dir.parent, base_dir=app_dir.name)
    info = {"edition": edition, "folder": settings["folder"], "display_name": settings["display_name"],
            "version": APP_VERSION, "payload": "payload.zip", "no_admin_launcher": settings["no_admin_launcher"]}
    _write(stage / "installer.json", json.dumps(info, indent=2) + "\n")
    _write(stage / "install.ps1", INSTALL_PS1, crlf=True)
    (stage / "install.cmd").write_bytes(INSTALL_CMD.encode("ascii"))
    return stage


def sed_text(stage, target, friendly):
    return (SED_TEMPLATE.replace("{target}", str(target)).replace("{friendly}", friendly)
            .replace("{source}", str(stage).rstrip("\\/")))


def make_setup_exe(stage, target, friendly, runner=subprocess.run):
    """Wrap the stage folder into one setup .exe with Windows' IExpress."""
    sed = Path(stage).parent / "installer.sed"
    sed.write_text(sed_text(stage, target, friendly).replace("\n", "\r\n"), encoding="mbcs", newline="")
    Path(target).unlink(missing_ok=True)
    completed = runner(["iexpress.exe", "/N", "/Q", str(sed)], capture_output=True, text=True)
    if completed.returncode != 0 or not Path(target).is_file():
        raise RuntimeError("IExpress could not create the setup file.")
    return Path(target)


def build_installer(edition, output=PROJECT_ROOT / "dist", *, embed_zip=None, packages_dir=None,
                    work_dir=None, runner=subprocess.run):
    """Build dist/<edition>-Setup.exe. Returns its path."""
    if edition not in INSTALLER:
        raise ValueError(f"Unknown edition {edition!r}")
    settings = INSTALLER[edition]
    embed_zip = verified_embed_zip(embed_zip)
    packages_dir = Path(packages_dir) if packages_dir else site_packages(runner=runner)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    work = Path(work_dir or tempfile.mkdtemp(prefix=f"autoheal-installer-{edition}-"))
    try:
        app_dir = prepare_app(work, edition, embed_zip, packages_dir)
        stage = write_installer_files(work / "stage", app_dir, edition)
        return make_setup_exe(stage, output / settings["setup"], f"{settings['display_name']} Setup", runner)
    finally:
        if work_dir is None:
            shutil.rmtree(work, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build AutoHeal setup .exe installers.")
    parser.add_argument("--edition", choices=sorted(INSTALLER) + ["all"], default="all")
    parser.add_argument("--output", default=str(PROJECT_ROOT / "dist"))
    parser.add_argument("--keep-work", help="keep the build folders here (for testing)")
    args = parser.parse_args(argv)
    editions = list(INSTALLER) if args.edition == "all" else [args.edition]
    try:
        for edition in editions:
            work = Path(args.keep_work) / edition if args.keep_work else None
            if work and work.exists():
                shutil.rmtree(work)
            setup = build_installer(edition, args.output, work_dir=work)
            print(f"[{edition}] installer: {setup} ({setup.stat().st_size // (1024 * 1024)} MB)")
    except Exception as error:
        print(f"Build failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
