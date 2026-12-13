# AutoHeal AI

A **Windows-only**, locally run tool that monitors PC health, diagnoses problems,
proposes repairs, and runs a repair **only after you approve it**. It then
measures again to check whether the repair really worked.

It covers CPU, RAM, disk, network and Windows OS health (services, drivers and
devices, Windows Update, event logs, restore points, disks and more).

> **Core principle:** system stability and user control come before automation.
> If evidence, validation, approval, privileges or safety conditions are missing,
> the answer is `manual_review`. Nothing changes on your PC without that approval.

## How it works

```
Monitor → Detect → Investigate → Diagnose → AI proposal → Python validation
       → history rules → safety gate → your approval → execute → verify → log
```

- **Python** does the monitoring, detection, eligibility rules, validation,
  safety gate, execution and verification.
- **The AI** (an OpenRouter model) investigates, explains, and proposes a repair.
  For RAM and Windows OS issues it chooses from the list Python has already found
  eligible; for CPU, disk and network it picks from the repair allowlist and
  Python then validates that pick against fresh evidence. Either way its choice
  is only a proposal.
- **Offline fallback:** without an API key, or when the AI fails, deterministic
  Python rules take over. Their results are labelled as such, never as AI decisions.
- Every repair is on an allowlist. Protected processes and services are never
  touched, and DNS changes roll back on failure.
- Apps are closed gracefully by default (a normal close request). A process is
  ended forcibly only in two opt-in cases, both after your approval: an app you
  set to `"force": True` in `RESTART_APPS` in `config.py` (all are `False` by
  default), and the "Not Responding" recovery, which ends one hung app like
  Task Manager's "End task".

## Setup

Requirements: Windows 10/11 and Python 3.15.

```powershell
pip install -r requirements.txt
```

To use the AI features, create a `.env` file in the project folder containing:

```
OPENROUTER_API_KEY=your-key-here
```

Without the key, AutoHeal still runs and uses its offline Python rules.
Some repairs (services, network adapters, DNS) need an administrator terminal.

## Run

```powershell
streamlit run dashboard/app.py               # dashboard ("AutoHeal AI | Control Center")
python monitoring/system_monitoring.py       # one console monitoring + healing cycle
```

`config.py` holds all thresholds, feature switches and safety settings.
`TEST_MODE = True` skips the AI calls in the console cycle.

## Read-only mode

In read-only mode AutoHeal monitors, diagnoses and suggests repairs, but never
changes the PC: no repairs, setting changes, cleanups or undos. Repair buttons
are disabled and every repair is also blocked in the code. It is on when any of
these is true:

- `READ_ONLY_MODE = True` in `config.py` (default `False`)
- the environment variable `AUTOHEAL_READ_ONLY=1`
- a file named `READ_ONLY` exists in the project folder

AutoHeal still saves its own history and samples inside its `logs\` folder.

## Installing on another PC (setup .exe)

```powershell
py -3.15 tools/build_installer.py
```

This creates `dist\AutoHeal-Healing-Setup.exe` and `dist\AutoHeal-ReadOnly-Setup.exe`
(about 100 MB each). Copy one to the other PC and double-click it. Nothing
else is needed there: the installer contains its own private Python
(the official 3.15.2 embeddable package, checked against python.org's SHA-256)
and all packages.

- Installs for the current Windows user only (no administrator rights) into
  `%LOCALAPPDATA%\Programs\AutoHeal-Healing` (or `AutoHeal-ReadOnly`).
- Adds Start menu and Desktop shortcuts, plus an entry with Uninstall under
  Settings > Apps > Installed apps.
- In the healing app, the main "AutoHeal AI" shortcut asks Windows for
  administrator rights every time it starts (UAC: click Yes), so every repair
  is available. If the user clicks No, it starts without admin rights and
  admin-only repairs stay in manual review. "AutoHeal AI (without admin)"
  never asks. A red "Running as Administrator" banner shows when elevated.
  Every repair still needs approval and passes the safety checks. The
  read-only app never asks for admin.
- AI is the main feature: the installer asks for that PC's own OpenRouter key
  (hidden box, "Later" allowed). The dashboard's **AI settings** can check,
  save or remove the key at any time (`agent/ai_key.py`). Without a key a red
  "AI is off" banner shows and the offline rules are used.
- Running the installer again updates AutoHeal and keeps that PC's `.env` and
  history. Uninstalling removes the folder, including its history.
- The setup file isn't code-signed, so Windows SmartScreen may warn the first
  time ("More info" > "Run anyway").
- Building needs internet once (packages are cached in `build_cache\`) and
  `build_cache\python-3.15.2-embed-amd64.zip` from python.org.

## Running on another PC (zip packages)

```powershell
python tools/build_portable.py
```

This creates two packages in `dist\` (use `--edition read-only` or
`--edition healing` to build just one):

- `AutoHeal-ReadOnly.zip`: monitors, diagnoses and suggests repairs. It is always
  read-only (it contains the `READ_ONLY` file).
- `AutoHeal-Healing.zip`: the same code, but it can repair that PC through the
  normal pipeline (exact approval for each repair, Python validation, safety
  gate, verification). Read-only can still be forced there with
  `AUTOHEAL_READ_ONLY=1` or a `READ_ONLY` file.

Copy a zip to the other Windows PC, unzip it, run `Setup.bat` once, then
`Start AutoHeal.bat`. `START_HERE.txt` inside the zip explains the steps.

- **Python:** 3.15 is recommended and the only version tested. `Setup.bat` also
  accepts 3.12–3.14, then runs `self_check.py`, which compiles and imports
  AutoHeal with that Python and stops setup if anything fails.
- **This PC:** the dashboard shows which PC it is monitoring (name, Windows
  version, drive, administrator yes/no, a hashed PC ID) and which repairs can
  work there. History and AI telemetry are tagged with the PC ID, and the AI
  only learns from this PC's history.
- **Administrator rights (healing package):** `Start AutoHeal.bat` never asks
  for them, so admin-only repairs stay in manual review.
  `Start AutoHeal (Administrator).bat` asks Windows (UAC) first. Every repair
  still needs approval in AutoHeal.
- **One repair at a time:** approved repairs take a lock shared by every
  AutoHeal window on the PC (`healing/repair_lock.py`). A second window's
  repair is refused, and nothing changes. It never contains your `.env`, API
key, history, tests, Git data or the `manual_*.py` scripts. AI is optional: each
user can add their own OpenRouter key to the package's `.env`; without one it
runs offline with the built-in rules.

## Project layout

| Folder | Role |
|---|---|
| `monitoring/` | Read-only data collection (metrics, processes, network, OS health) |
| `detection/` | Turns metrics into issues using `config.py` thresholds |
| `diagnosis/` | AI and rule-based diagnosis, unified issue register |
| `agent/` | AI investigation and decisions, Python validation, offline fallback |
| `healing/` | Approval, allowlisted repairs, verification, history rules |
| `dashboard/` | Streamlit UI |
| `logs/` | History logging (`system_history.json`, AI usage telemetry) |

## Tests

```powershell
python -m pytest -q -p no:cacheprovider
```

The tests never touch the real system: Windows commands, network changes,
process actions and AI calls are all mocked. Scripts named `manual_*.py` *do*
read or change the real system, so they are run by hand only.
[`LIVE_TEST_CHECKLIST.md`](LIVE_TEST_CHECKLIST.md) is the step-by-step manual
test on a real PC.

## History and privacy

- Runtime data (`logs/system_history.json`, `logs/ai_telemetry.jsonl`) stays
  on your PC and is ignored by Git.
- Records older than 90 days, or beyond 1000 records, are moved to
  `logs/system_history_archive.jsonl`, never deleted.
- AI telemetry stores only metadata (purpose, token counts, timing). It never
  stores prompts, replies or keys.
