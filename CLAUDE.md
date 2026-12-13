# AutoHeal AI — CLAUDE.md

Guidance for Claude Code when working in this repository.
Detailed personal rules also live in `.claude/rules/personal/instructions.md`.
`PROJECT_CONTEXT.md` is **outdated** (it predates the network and OS modules) — do not rely on it; read the code.

## 0. Two-version setup (read first)

| Version | Folder | Dashboard | Rule |
|---|---|---|---|
| **v1 — stable backup** | `C:\Users\LENOVO\Desktop\infra proj` | port 8501 | **Read-only.** Never modify, test, experiment or run Git there unless the user explicitly authorizes it. |
| **v2 — AI development** | `C:\Users\LENOVO\Desktop\infra proj v2` (this folder) | port 8502: `py -3.15 -m streamlit run dashboard/app.py --server.port 8502` | All new code, experiments and tests happen here. |

- Always verify the working directory is `infra proj v2` before modifying anything.
- Keep the two projects' `.env`, logs, history and configuration separate.
- Both run on the same physical PC. Each dashboard's repair lock covers only its own process, so never run conflicting repairs from both dashboards at once.
- v2 goal: better AI reasoning, root-cause analysis, historical learning, adaptive recommendations and prediction — without weakening safety, approval or verification.
- **Before implementing any new AI feature**, explain what it does, why it is useful, which files it affects, whether it changes existing backend behaviour, and how it will be tested. **Do not modify anything until the user approves.**
- Both folders share the same GitHub remote: when pushing from v2 (only with permission), use a new branch name (e.g. `ai-v2`), never v1's branches.

## 1. Purpose

AutoHeal AI is a **Windows-only**, locally run system that monitors PC health, detects and diagnoses
problems (CPU, RAM, disk, network, Windows OS), proposes repairs, asks the user to approve them,
executes only safe allowlisted repairs, verifies the real outcome, and records history.

**Core principle:** system stability and user control come before automation.
If evidence, validation, approval, privileges or safety conditions are missing → `manual_review`.

## 2. Technology stack

- Python 3.15 (Windows)
- `psutil` — system and process metrics
- `openai` SDK pointed at **OpenRouter** (`https://openrouter.ai/api/v1`, model `openai/gpt-4o-mini`)
- `python-dotenv` — reads `OPENROUTER_API_KEY` from `.env`
- `streamlit` — dashboard
- PowerShell / Windows commands (`ipconfig`, `netsh`, `Enable-NetAdapter`, …) — always fixed argument lists, never a shell string
- `pytest` (+ `unittest.mock`) — tests

Dependencies are listed in `requirements.txt` (`pip install -r requirements.txt`). Do not add new dependencies without asking.

## 3. How to run

```powershell
python monitoring/system_monitoring.py      # one monitoring + healing cycle (console)
streamlit run dashboard/app.py              # dashboard ("AutoHeal AI | Control Center")
python -m pytest -q -p no:cacheprovider     # full test suite
```

`main.py` is a small standalone "top 10 RAM processes" script, **not** the app entry point.

## 4. Folder and module responsibilities

| Path | Responsibility |
|---|---|
| `config.py` | All thresholds, feature switches and safety settings (e.g. `AUTO_HEAL_NETWORK_ENABLED`, `NETWORK_ALLOW_*`, `NETWORK_ADAPTER_NAME`, `PROTECTED_PROCESSES`, `APPROVED_CLOSE_APPS`, `TEST_MODE`, `READ_ONLY_MODE`). |
| `monitoring/` | **Read-only** data collection. `system_monitoring.py` (`monitor_system()` = main cycle), `process_analyzer.py`, `network_monitor.py` (`check_network()`, DNS/adapter/radio evidence), `system_health_report.py` (combines the `os_*` monitors: services, updates, activation, disks, restore points, devices, event logs, TPM/BitLocker, restart state, hardware). |
| `detection/` | `issue_detector.py` — `detect_issues()` turns metrics into issue names using `config.py` thresholds. |
| `diagnosis/` | `ai_diagnosis.py` (LLM text diagnosis), `network_diagnosis.py`, `os_*_diagnosis.py` (evidence-based OS findings), `unified_issue_intelligence.py` (deduplicated issue register). |
| `agent/` | `agent_controller.py` — AI investigation tools, AI decisions, **Python validation**, deterministic network fallback, network healing loops. |
| `healing/` | Repair execution. `repair_approval.py` (exact-action approval), `auto_repair.py` (`execute_auto_repair()` router; CPU/RAM/disk repairs), `network_repair.py` (8 network actions), `network_reporting.py`, `os_service_healing.py`, `os_device_healing.py`, `event_log_healing.py`, `os_restart_healing.py`, `os_recovery_cooldown.py`. |
| `dashboard/` | Streamlit UI (`app.py`) plus helpers: `approval_dispatch.py` (single-use execution tokens + approval check), `os_repairs.py`, `healing_results.py`, `healing_history.py`, `analysis.py`. Read-only by default. |
| `logs/` | `system_logs.py` (`save_system_log()`), `logs_viewer.py`, `system_history.json`, `system_history_archive.jsonl`, `ai_telemetry.jsonl`. The `.py` files are version-controlled; the runtime data files are ignored by `.gitignore`. |
| `healing/read_only.py` | Read-only mode: `read_only_enabled()` (on via `READ_ONLY_MODE`, env `AUTOHEAL_READ_ONLY=1`, or a `READ_ONLY` file). Checked first in `execute_auto_repair()`, `execute_network_repair_action()` and `dispatch_approved_repair()`; dashboard change buttons go through `action_button()`. Every new change button must use `action_button()`. |
| `tools/build_portable.py` | Builds the packages for other PCs: `AutoHeal-ReadOnly` and `AutoHeal-Healing` (same code; allowlist copy, never `.env`/tests/logs; adds Setup/Start scripts, `self_check.py`, and in healing only `Start AutoHeal (Administrator).bat`). |
| `tools/build_installer.py` | Builds per-user setup .exe installers (IExpress) with a private, hash-pinned embeddable Python 3.15.2 and packages from `build_cache/`; install/uninstall scripts never touch HKLM or non-AutoHeal folders. |
| `monitoring/target_pc.py` | Read-only target-PC detection (name, hashed `pc_id`, admin, drive, adapters) and per-PC repair availability; history/telemetry are tagged with `pc_id`. |
| `healing/repair_lock.py` | Machine-wide lock: approved repairs in `execute_auto_repair()` run one at a time across all AutoHeal windows; fails closed. |
| `test_*.py` | Tests (repo root). `network_test_support.py` is a shared test helper, not a test file. |

## 5. Workflow (one monitoring cycle)

1. **Monitor** — `monitor_system()` reads CPU, RAM, disk and `check_network()`.
2. **Detect** — `detect_issues()` returns issue names.
3. **Investigate** — process analysis; the agent can call read-only investigation tools (e.g. `analyze_high_cpu`, `analyze_high_ram`, `analyze_network`, OS investigations).
4. **Diagnose** — the agent's own assessment from `run_agent()` (LLM explanation text, or the offline fallback message), saved via `console_diagnosis()`. The console sends no separate `diagnose_system()` request; that function is still used by the dashboard's "Analyze overall system".
5. **Decide** — `run_agent()` → AI proposes actions as JSON (`decide_healing_actions()` / `ask_ai_for_network_repair()`).
6. **Validate** — `validate_decision()` / `validate_network_repair_decision()` / `validate_os_decision()` check every proposal in Python against fresh evidence, config switches, protected lists and attempt history. Failures become `manual_review`.
7. **Approve** — repairs return `awaiting_approval` unless an approval for the **exact** action (and target) is supplied.
8. **Execute** — only allowlisted repair functions run.
9. **Verify** — the real condition is measured again (e.g. `check_network()` after a network repair). Command success is never treated as recovery.
10. **Report and log** — console report + `save_system_log()` → `logs/system_history.json` → dashboard.

`TEST_MODE = True` in `config.py` skips the LLM agent (`run_agent()`) in `monitor_system()` and uses a simulated diagnosis.

## 6. AI decisions vs deterministic fallback

Always keep these separate and label them correctly in code, logs and explanations:

- **AI decision** — produced by the OpenRouter model (`decide_healing_actions`, `decide_os_healing_actions`, `ask_ai_for_network_repair`). Only a *proposal*.
- **Deterministic fallback** — Python rules with no AI, used when the cloud AI is unavailable or fails:
  `run_offline_agent_fallback()`, `run_offline_network_healing_loop()`, `select_local_network_action()`.
  Results are marked e.g. `source: "offline_policy"`, `healing_mode: "offline_local_recovery"`, `ai_unavailable: True`.
- **Python validation** — applies to both AI and fallback decisions.
- **User approval** — separate from validation; nothing executes without it.
- **Execution** and **post-repair verification** — separate steps with their own results.

Never claim the AI made a decision that the fallback made. Never let AI output supply commands, adapter names outside validation, or bypass validation/approval.

## 7. Safety and approval rules for real repairs

A repair may execute only when **all** are true: the issue is sufficiently diagnosed, the action is allowlisted,
Python validation passes, the exact-action approval is present, and privilege/safety conditions are met.
Otherwise return `manual_review`. Never remove or weaken an existing safety check.

**Approval** (`healing/repair_approval.py`): `build_approval_request()` creates an ID bound to action + issue + target;
`approval_matches()` accepts only `approved is True` with matching ID and fields. It is enforced in
`execute_auto_repair()`, `execute_network_repair_action()` and `dashboard/approval_dispatch.py`.
The dashboard also uses single-use execution tokens (`consume_execution_token()`).

**Allowlisted actions** include: `reduce_process_priority`, `close_approved_brave`, `close_approved_app`,
`restart_approved_app`, `temp_cleanup`, `start_windows_service`, `rescan_windows_device`, and the 8 network actions below.
Protected processes (`PROTECTED_PROCESSES`) are never modified; apps are closed gracefully, never force-killed by default.

**Network healing** (`healing/network_repair.py`) — most sensitive; a wrong repair can disconnect the PC:

1. `enable_wifi_radio` 2. `enable_network_adapter` 3. `reconnect_wifi` 4. `flush_dns`
5. `restore_dns_server` 6. `switch_dns_server` 7. `renew_ip` 8. `restart_network_adapter`

- Evidence policy lives in `network_action_is_justified()` (shared by the fallback selector and the validator). Unknown/missing evidence is **never** safe evidence.
- DNS failures are not all the same: `restore_dns_server` (manual DNS → DHCP DNS) and `switch_dns_server` (→ `NETWORK_FALLBACK_DNS_SERVERS`, IPv4 only) are distinct policies; only one applies.
- `renew_ip` requires DHCP enabled and no usable IPv4 lease on a uniquely identified active adapter.
- `restart_network_adapter` is a last resort and requires `independent_connection_available is True`.
- Respect administrator requirements (`is_admin()`) and remote-session blocking (`remote_session_detected()`).
- DNS changes save the previous configuration and roll back (with verification) on failure.
- No action is repeated within a session; loops have attempt limits (`NETWORK_MAX_REPAIR_ATTEMPTS`, `OFFLINE_NETWORK_MAX_ATTEMPTS`).
- `heal_network()` (composite multi-step repair) is intentionally disabled — one approved action at a time.

## 8. Testing and mocking requirements

- Use `pytest`. Every production change needs tests: positive, negative, missing-evidence, safety-validation, failure-handling and regression cases.
- **Tests must never touch the real system.** Mock PowerShell/Windows commands (`run_command`, `subprocess`), adapter operations, DNS changes, IP renewal, connectivity checks (`check_network`, `dns_probe`), `is_admin`, `remote_session_detected`, LLM calls and repair execution.
- For network tests, use `network_test_support.py`: the `network_test_safety` fixture blocks real commands/probes and pins config values; `diagnostics(action)` and `with_field()` build synthetic evidence.
- Never weaken production safety checks to make a test pass. Record known production gaps with a strict `xfail` and report them.
- Manual scripts are named `manual_*.py` (`manual_network.py`, `manual_network_ai.py`,
  `manual_ram_grouping.py`, `manual_live_cpu_priority.py`) so pytest never collects them;
  they read or change the real system and are run by hand only.
- Run the relevant tests after each meaningful change and report the **exact command and result**.

Focused network suite:

```powershell
python -m pytest test_network_action_matrix.py test_network_dns_repair.py test_network_intelligence.py test_dashboard_network_fallback.py test_repair_approval.py test_dashboard_approval_dispatch.py test_unified_healing_workflow.py test_network_evidence_policy.py -q -p no:cacheprovider
```

## 9. Git rules

- Inspect `git status` before changing anything; note modified and untracked files.
- **Never** discard, reset, overwrite or delete existing user changes. No destructive Git commands.
- **Never commit or push without explicit permission** from the user.
- Never modify or print `.env` or API keys; never hardcode credentials.
- After changes, run `git diff --check` and list every file modified or created.

## 10. Development workflow

1. Understand the request.
2. Inspect the relevant modules first (reuse existing functions; avoid duplicates).
3. Briefly explain the current implementation.
4. Identify the exact, minimal change.
5. Implement only what was requested — no silent scope expansion, no unrelated files.
   If a change affects production safety, explain the risk and get approval first.
6. Run relevant tests.
7. Report: what changed, why, which files, how to test, expected output, remaining limitations.

Line endings are mixed (most `.py` files use CRLF, some use LF, and a few mix both);
keep each file's existing style when editing. Git normalizes them (`core.autocrlf=true`).

## 11. Communication preferences

- Beginner-friendly, clear and direct explanations; explain *why* a change is needed.
- Small steps — one focused task at a time; don't overwhelm with many simultaneous tasks.
- Give exact PowerShell commands when the user needs to run something.
## Token and Usage Efficiency

- Conserve Claude Code usage and avoid unnecessary token consumption.
- Read only relevant files instead of repeatedly scanning the entire project.
- Reuse findings from previous audits and test results.
- Do not repeat completed investigations unless necessary.
- Work on one small, clearly defined task at a time.
- Avoid unrelated refactoring, broad redesigns, and unnecessary documentation.
- Run targeted tests first; run the broader test suite only when appropriate.
- Keep progress updates and final reports concise.
- Do not generate lengthy explanations unless requested.
- Never sacrifice correctness, testing, or safety to reduce token usage.