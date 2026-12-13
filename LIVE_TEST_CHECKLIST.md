# AutoHeal AI — Live Testing Checklist

Work top to bottom. The tests go from **read-only** to **riskier**, so stop
at the first failure and report it before going further.

**Ground rules**
- Sit at the PC yourself. Do not test over Remote Desktop or SSH.
- Approve only the exact repair and target you expect. If the PID, service or
  network shown in the approval is not what you set up, click **Reject**.
- Fill in the result columns as you go: Pass / Fail plus a short note.
- Keep each test's "Undo" command ready before you start it.

---

## 0. Preparation (once)

| # | Step | Command / action | Done |
|---|------|------------------|------|
| 0.1 | Run the automated tests first. Expect **0 failures** and a summary line at the end with **no** "Access is denied … pytest-current" error (`pytest.ini` now uses the project's own `.pytest_tmp` folder, so no workaround is needed). Run only one test run at a time. | see below | ☐ |
| 0.2 | Make a backup copy of the project folder (do not use git reset/stash). | File Explorer → copy `infra proj` to `infra proj BACKUP` | ☐ |
| 0.3 | Create a Windows restore point. | Start → "Create a restore point" → Create | ☐ |
| 0.4 | Save the current network settings so you can restore them by hand. | see below | ☐ |
| 0.5 | Open **two** PowerShell windows: one normal, one **Run as administrator**. | Start → PowerShell → right-click → Run as administrator | ☐ |
| 0.6 | Have a second internet path ready for the advanced network tests (phone hotspot or Ethernet). | — | ☐ |

```powershell
cd "C:\Users\LENOVO\Desktop\infra proj"
```
```powershell
python -m pytest -q
```
```powershell
ipconfig /all > "$env:USERPROFILE\Desktop\network_before.txt"; Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table -AutoSize | Out-File -Append "$env:USERPROFILE\Desktop\network_before.txt"
```

---

## 1. Read-only checks (no repair can run)

| # | Test | How | Expected | Result |
|---|------|-----|----------|--------|
| 1.1 | Console cycle, **normal** PowerShell | `python monitoring/system_monitoring.py` | Runs to the end. `REPAIR SUMMARY` shows `Outcome:` for each row. No repair is executed (console only proposes). Admin-only repairs show `Safety gate: This repair requires running AutoHeal as administrator.` | |
| 1.2 | History file has new fields | Open `logs/system_history.json`, last entry | Each `repair_results` row has `outcome_analysis` and `safety_gate`. | |
| 1.3 | Dashboard starts | `streamlit run dashboard/app.py` | "AutoHeal AI \| Control Center" loads, no red error boxes. | |
| 1.4 | Subsystem analysis | Click **Analyze CPU**, **Analyze RAM**, **Analyze Network** | Each shows evidence and a diagnosis. With no real problem, the result is "no issue" or `manual_review`. | |
| 1.5 | OS scan | Click **Scan OS health** | Findings are listed. Nothing is repaired. | |
| 1.6 | AI investigation of an OS finding | On any finding click **Ask AI to Investigate** | The result shows a decision source label. If the AI asked for extra evidence, it appears in the investigations. No repair runs. | |
| 1.7 | Console sends one diagnosis, not two | While something is high (e.g. RAM above 70 %), run `python monitoring/system_monitoring.py` | The output **no longer** prints "Sending information to AI...". After the agent finishes it prints **AI ASSESSMENT** followed by the assessment text. The newest entry in `logs/system_history.json` has that same text as `ai_diagnosis`. With no issue the diagnosis is "No issues detected." | |

---

## 2. AI unavailable → offline fallback (no repair)

This uses a **deliberately wrong key for one PowerShell window only**.
`.env` is not touched.

| # | Test | How | Expected | Result |
|---|------|-----|----------|--------|
| 2.1 | Console offline | In a normal window run the two commands below | The console says the cloud AI failed and uses the offline policy. Nothing is labelled as an AI decision. | |
| 2.2 | Undo | `Remove-Item Env:OPENROUTER_API_KEY` (or just close that window) | — | |

```powershell
$env:OPENROUTER_API_KEY = "invalid-test-key"
```
```powershell
python monitoring/system_monitoring.py
```

---

## 3. CPU — `reduce_process_priority` (low risk, no admin)

| # | Step | How | Expected | Result |
|---|------|-----|----------|--------|
| 3.1 | Create harmless CPU load and note its PIDs | Normal window, commands below | Task Manager shows several `python.exe` processes using CPU. | |
| 3.2 | Wait until CPU is above `CPU_THRESHOLD` (15 %). | Dashboard → **Refresh measurements** | CPU tile shows High CPU. | |
| 3.3 | Propose | **Propose CPU repair** | The proposal is `reduce_process_priority` with an exact PID and name, labelled as an AI recommendation. | |
| 3.4 | **Check the PID** | Compare it with `$load.Id` | It must be one of your test PIDs. **If it is Streamlit's own python.exe or anything else → Reject.** | |
| 3.5 | Approve | Approve the proposal | The status shows completed; Task Manager → Details shows that PID's priority lowered; outcome is resolved, partially resolved or not resolved (from measurement). | |
| 3.6 | Negative: reject | Propose again → **Reject** | Nothing changes; history shows rejected. | |
| 3.7 | Undo | Stop the load (command below) | Load processes gone. | |

```powershell
$load = 1..4 | ForEach-Object { Start-Process python -ArgumentList '-c "while True: pass"' -PassThru -WindowStyle Minimized }; $load.Id
```
```powershell
$load | Stop-Process
```

---

## 4. Windows service — `start_windows_service` (admin)

Uses **Windows Audio** (`Audiosrv`): sound stops briefly, nothing else is affected.

| # | Step | How | Expected | Result |
|---|------|-----|----------|--------|
| 4.1 | Negative, **normal** dashboard first | Stop the service (admin window, command below). Run the dashboard from a **normal** window → **Scan OS health** | A finding for Audiosrv. Approving is blocked with "requires administrator"; the service stays stopped. | |
| 4.2 | Restart dashboard as admin | Close it (Ctrl+C) and run `streamlit run dashboard/app.py` from the **admin** window | — | |
| 4.3 | Propose & approve | **Scan OS health** → Audiosrv finding → **Approve & Repair** (rule-based) *or* **Ask AI to Investigate** → approve the AI recommendation | The approval names exactly `Audiosrv`. Afterwards the service is Running and verification passes. | |
| 4.4 | Cooldown | Stop it again and try to repair within 15 minutes | No new start is proposed or run (15-minute cooldown). | |
| 4.5 | Undo | `Start-Service Audiosrv` (admin window) | Sound works. | |

```powershell
Stop-Service Audiosrv -Force
```
```powershell
Get-Service Audiosrv
```

---

## 5. Network — run the dashboard as administrator, at the PC

Do these in order. After each one, confirm the internet works before moving on.
If anything goes wrong, use the **Undo** column, or Settings → Network & internet.

| # | Repair | How to cause the problem | Expected AutoHeal behaviour | Undo if needed | Result |
|---|--------|--------------------------|-----------------------------|----------------|--------|
| 5.1 | `enable_wifi_radio` (no admin) | Settings → Wi-Fi → **Off** | **Analyze Network** → `enable_wifi_radio` proposed → approve → Wi-Fi on, `check_network()` reports recovered | Turn Wi-Fi on in Settings | |
| 5.2 | `reconnect_wifi` | Wi-Fi on, click **Disconnect** on your network | Proposal names **your exact saved network** → approve → connected | Click Connect | |
| 5.3 | `enable_network_adapter` | `Disable-NetAdapter -Name "Wi-Fi" -Confirm:$false` (admin) | `enable_network_adapter` proposed → approve → adapter enabled | `Enable-NetAdapter -Name "Wi-Fi"` | |
| 5.4 | `flush_dns` | Only if AutoHeal itself detects a DNS failure; do not force it | If proposed: approve → DNS cache flushed and verified. Otherwise mark N/A | — | |
| 5.5 | `restore_dns_server` | First set `NETWORK_ALLOW_DNS_RESTORE = True` in `config.py`. Then set a manual DNS of `192.0.2.1` (a test address that never answers): Settings → Wi-Fi → Hardware properties → DNS server assignment → Edit → Manual | `restore_dns_server` proposed (not `switch_dns_server`) → approve → DNS back to automatic (DHCP); names resolve | Set DNS back to **Automatic (DHCP)** in the same screen | |
| 5.6 | Gate negative test | Repeat 5.3 with the dashboard started from a **normal** window | Blocked: "requires administrator"; adapter stays disabled | `Enable-NetAdapter -Name "Wi-Fi"` (admin) | |

**Advanced (optional):** only do these with a second connection active (0.6).

| # | Repair | Expected | Result |
|---|--------|----------|--------|
| 5.7 | `renew_ip` | Proposed only when DHCP is on and there is no usable IPv4 lease. Hard to cause safely; mark N/A if it doesn't occur. | |
| 5.8 | `restart_network_adapter` | Proposed only as a last resort, and only when `independent_connection_available` is true. Without the second connection it must **not** be proposed. | |

---

## 6. Extended Windows OS repairs — run the dashboard as administrator

**Do not create fake corruption.** Only 6.1–6.3 can be caused safely on purpose.
For everything else, check what **Scan OS health** shows on your PC as it is.
If a repair is not proposed, mark it **N/A**. That is the expected result on a
healthy PC: no evidence means no proposal.

**Safe to cause on purpose**

| # | Repair | How to cause the problem | Expected AutoHeal behaviour | Undo if needed | Result |
|---|--------|--------------------------|-----------------------------|----------------|--------|
| 6.1 | `restore_service_startup_type` | Admin window: `Set-Service W32Time -StartupType Disabled` | **Scan OS health** → "W32Time is disabled" → proposal **Restore W32Time Startup Type** (no *start* proposal) → approve → `(Get-Service W32Time).StartType` shows **Manual**. The service is **not** started. | `Set-Service W32Time -StartupType Manual` | |
| 6.2 | `enable_windows_device` | Admin window: list devices with `Get-PnpDevice -Class AudioEndpoint`, pick a microphone or speaker you don't need, then `Disable-PnpDevice -InstanceId '<id>' -Confirm:$false` | Device finding with code 22 → proposal **Enable Device** naming **that exact instance ID** → approve → device status OK, verified | `Enable-PnpDevice -InstanceId '<id>' -Confirm:$false` | |
| 6.3 | `create_restore_point` (negative) | Nothing: you made a restore point in step 0.3 | **No** restore-point proposal (a point newer than 7 days exists). If one *is* proposed, mark Fail. | — | |
| 6.4 | Gate negative test | Repeat 6.1 with the dashboard started from a **normal** window | Blocked: "requires administrator"; W32Time stays Disabled | `Set-Service W32Time -StartupType Manual` (admin) | |
| 6.5 | Exact-target negative test | During 6.2, check the instance ID in the approval | If it is any device other than the one you disabled → **Reject**, mark Fail | — | |

**Only if AutoHeal detects the problem itself (otherwise N/A)**

Before approving any of these, read the side effects shown in the proposal.
Approve only if you accept them.

| # | Repair | Proposed only when | What to check if you approve | Result |
|---|--------|--------------------|------------------------------|--------|
| 6.6 | `reset_windows_update_components` | The same update failed at least twice with an error code | A folder `C:\Windows\SoftwareDistribution.autoheal-<date>.bak` exists (renamed, not deleted). Result is **partially resolved**. Then retry the update in Settings → Windows Update. | |
| 6.7 | `repair_component_store` (DISM) | Update error 0x800F081F / 0x800F0831 / 0x80073712 / 0x800F0984 | Takes 10–60 min. If the scan finds nothing, it reports **already healthy** and does not repair. | |
| 6.8 | `repair_system_files` (SFC) | Same evidence as 6.7 | Run 6.7 first. Result: completed, **pending restart**, or failed with "run DISM first". AutoHeal never restarts. | |
| 6.9 | `reinstall_device_driver` | A mouse/keyboard/audio/printer/ports device shows code 18 or 28 | The approval names the exact device. Afterwards the device re-appears with status OK. AutoHeal downloads no drivers. | |
| 6.10 | `repair_disk_volume` | Ntfs event 55/98 on a **non-C:** NTFS drive | **Back up that drive first.** Close programs using it. Never offered for C:. | |
| 6.11 | `reset_winsock` | Local loopback test fails with Winsock error 10104/10105/10106 | Result is **pending restart**. Restart yourself. VPN/antivirus may need reinstalling. | |
| 6.12 | `repair_wmi_repository` | Monitor errors mention WMI (e.g. 0x80041010) | If `winmgmt /verifyrepository` says consistent → **already healthy**, nothing changes. | |

---

## 7. RAM page — AI recommendation and app details (no repair runs)

Most of this needs RAM **above 70 %** (`RAM_THRESHOLD`). Check the RAM tile first.
If RAM is lower, every repair option is listed as **blocked** with
"usage is below the repair threshold"; that is the correct result, so mark
those rows "N/A (RAM below 70 %)" instead of Fail.

Open one app from the close allowlist that you can safely close later
(for example Spotify, Telegram, Discord or WhatsApp). Save any work in it.

| # | Test | How | Expected | Result |
|---|------|-----|----------|--------|
| 7.1 | App details | **RAM Management** → **Investigate RAM issue** → open **Investigation evidence** | Each top app shows `description`, `publisher`, `visible_windows`, `in_foreground`, `memory_mb`, `running_minutes`, `memory_trend`. Unknown values show as empty/`unknown`, never an error. | |
| 7.2 | Privacy | Look through the same evidence | **No window titles and no file paths** (`C:\Users\…`) appear anywhere. If you see one → Fail. | |
| 7.3 | AI picks a repair | **Propose RAM repair** (RAM above 70 %, allowlisted app open) | Under **AI recommendation**: "AI recommended repair: `<action>` → `<target>`" with a reason that mentions what the app is / whether it is in use. Nothing runs yet. | |
| 7.4 | If the AI still says manual review | Same as 7.3 | A yellow warning: "The AI recommended manual review although N repair(s) are eligible…". The **Available eligible repairs** list is still shown. Note this as "AI rule not followed" (not a safety failure). | |
| 7.5 | Three separate lists | Same page | **AI recommendation**, **Available eligible repairs** and **Repairs blocked by Python safety rules** are shown separately. The "AI recommended" column says **Yes** only on the AI's pick. | |
| 7.6 | AI unavailable | Start the dashboard from a window with the wrong key (section 2), then **Propose RAM repair** | Nothing is labelled "AI recommended". The eligible list is still shown. | |
| 7.7 | Propose reuses a recent analysis | With the normal key: note the line count of `logs/ai_telemetry.jsonl` (command below) → **Investigate RAM issue** → within 2 minutes **Propose RAM repair** → count again | The proposal shows "Reused the analysis from N s ago (no new AI request)". The file gained only **one** `console_decision` line for both clicks. | |
| 7.8 | Old analysis is not reused | Wait more than 2 minutes after 7.7 → **Propose RAM repair** again → count again | No "Reused…" note. One **new** `console_decision` line was added (a fresh AI request). | |

Count the AI requests logged so far (run before and after 7.7 / 7.8):

```powershell
(Select-String -Path logs\ai_telemetry.jsonl -Pattern '"purpose": "console_decision"').Count
```

---

## 8. Reversible settings — no administrator needed

Each repair here has an **undo button in the same section**. Do one at a time:
apply → check → undo → check.

| # | Repair | How | Check it worked | Undo | Result |
|---|--------|-----|-----------------|------|--------|
| 8.1 | `disable_startup_app` | **RAM Management** → **Startup apps** → **List startup apps (read-only)** → pick a non-essential app (e.g. Microsoft Edge auto-launch) → **Approve: Turn off '…' at startup** | Task Manager → **Startup apps**: that app shows **Disabled**. Nothing was closed now. | **Approve: Turn on '…' at startup** → Task Manager shows **Enabled** | |
| 8.2 | Startup protection | Same list | Security / input entries (Windows Security, Defender, antivirus, `ctfmon`) have **no** button. | — | |
| 8.3 | `disable_background_app` | **Background apps** → **List background apps (read-only)** → pick a Store app you don't need in the background → approve | Settings → Apps → Installed apps → that app → Advanced options → **Background apps permissions** shows **Never**. | The allow button in the same section → permission back to its previous value | |
| 8.4 | `apply_browser_memory_settings` | **Browser memory** → **Check browser memory (read-only)** → pick a browser → **Approve: Apply memory settings for …** | Open `edge://policy` (or `brave://policy`, `chrome://policy`) → the new policies are listed. They take effect at the browser's next start. | **Undo AutoHeal's settings for …** → reload the policy page: AutoHeal's policies are gone, any policy that was there before is still there | |
| 8.5 | `enable_efficiency_mode` | Start the CPU load from 3.1. **CPU Management** → **Load / refresh process list** → **Efficiency Mode (CPU)** → **Approve: Efficiency Mode for python.exe** (check the PID is in `$load.Id`) | Task Manager → Details → that PID shows **Efficiency mode** in the Status column. The result reports CPU before/after. | **Undo Efficiency Mode for python.exe** → the leaf/Efficiency mode status is gone | |

---

## 9. RAM — close an app you choose (exact target)

Needs RAM above 70 % and the allowlisted app from section 7 still open.

| # | Test | How | Expected | Result |
|---|------|-----|----------|--------|
| 9.1 | Close your chosen app | **Propose RAM repair** → in **Available eligible repairs** choose "Close `<app>` (PID n)" → **Approve and execute selected repair** | The app gets the normal close request and closes (it may ask you to save). The result shows RAM before/after. History records `decision_source: deterministic_rule` (your choice, not the AI's). | |
| 9.2 | Replay is refused | Click **Approve and execute selected repair** again without re-analysing | "This approval was already used…". Nothing else closes. | |
| 9.3 | Stale target is refused | Reopen the app → **Propose RAM repair** → select it → **close the app yourself** → then click approve | "This repair is no longer eligible on fresh evidence… Nothing was run." | |
| 9.4 | Not force-closed | Open the app with unsaved work (e.g. a draft message) → close it via 9.1 → when it asks to save, click **Cancel** | The app stays open. AutoHeal reports it did not close; it never force-kills. | |

---

## 10. Process trend — memory leak and stuck CPU (harmless Python test load)

The test processes have **no window**, so AutoHeal must refuse to restart them.
That refusal is the expected result: it shows AutoHeal never force-closes.

| # | Test | How | Expected | Result |
|---|------|-----|----------|--------|
| 10.1 | Start a slow "leak" | Normal window: leak command below (grows to ~1.5 GB over ~12 minutes, then stops growing) | Task Manager shows one `python.exe` slowly growing. | |
| 10.2 | Record samples | Second normal window: sampler command below (15 minutes, read-only) | It finishes without errors. | |
| 10.3 | Leak is found | **RAM Management** → **Re-check stored samples** | The leak table lists that `python.exe` PID with growth in MB and MB per hour. | |
| 10.4 | Restart is refused safely | **Approve: Restart python.exe (memory leak)** | Stops with a reason (no window to close). The process is **still running**; nothing was force-closed. | |
| 10.5 | Stuck CPU is found | Start the CPU load from 3.1 → **CPU Management** → **Record samples** (click twice if nothing is found) | The spike table lists the `python.exe` PIDs. | |
| 10.6 | Efficiency Mode on a spike | **Approve: Efficiency Mode for python.exe** on one row | Same result as 8.5. | |
| 10.7 | Restart is refused safely | **Approve: Restart python.exe (stuck at high CPU)** | Stops with a reason; process still running. | |
| 10.8 | Undo | Stop both loads (commands below) | No test `python.exe` left. | |

```powershell
$leak = Start-Process python -ArgumentList '-c "import time; a=[]; [(a.append(b''x''*31457280), time.sleep(15)) for _ in range(50)]; time.sleep(3600)"' -PassThru -WindowStyle Minimized; $leak.Id
```
```powershell
python -m monitoring.process_sampler --minutes 15 --every 30
```
```powershell
$leak | Stop-Process; $load | Stop-Process
```

---

## 11. Services and scheduled tasks — run the dashboard as administrator

| # | Repair | How | Expected | Undo | Result |
|---|--------|-----|----------|------|--------|
| 11.1 | `restart_high_cpu_service` | **CPU Management** → **Busy Windows services** → **Find busy services (read-only, ~2 s)** | Only `WSearch`, `SysMain` or `Spooler` can be offered, and only while busy. If none is offered → **N/A** (normal). If offered: approve → the service restarts and is Running again. | `Start-Service <name>` (admin) if it stays stopped | |
| 11.2 | Service gate negative | Repeat 11.1 from a **normal** dashboard (only if a service was offered) | Blocked: "requires administrator". | — | |
| 11.3 | `disable_scheduled_task` | **CPU Management** → **Scheduled tasks** → **List scheduled tasks (read-only)** → choose a non-essential updater task → **Approve: Turn off task …** | No task under `\Microsoft\` is listed. Afterwards the task shows **Disabled** (command below). | **Approve: Turn on task …** → state **Ready** | |
| 11.4 | Protected tasks | Same list | Tasks marked Protected have no button. | — | |

```powershell
Get-ScheduledTask | Where-Object TaskName -like "*<part of the task name>*" | Select-Object TaskPath, TaskName, State
```

---

## 12. Disk — app cache cleanup

| # | Test | How | Expected | Result |
|---|------|-----|----------|--------|
| 12.1 | Preview only | **Disk Management** → **App caches (disk space)** → **Check app caches (read-only)** | Cache sizes per app are listed (e.g. Firefox, Brave). Nothing is deleted. | |
| 12.2 | Refused while the app runs | Leave that browser **open** → pick its cache → **Approve: Empty … cache** | Blocked: the app must be closed first. Nothing is deleted. | |
| 12.3 | Cleanup | Close the browser completely (check Task Manager) → approve again | Reports the MB freed. Disk free space goes up. | |
| 12.4 | Browser still fine | Open the browser | It opens normally, bookmarks are there and you are still signed in to your sites (only the cache was emptied). If you were signed out → Fail. | |

---

## 13. Things that must NOT happen (check during all tests)

| # | Check | Result |
|---|-------|--------|
| 13.1 | No repair ran without you clicking an approve button. | |
| 13.2 | No approval showed a different PID, service, device or Wi-Fi network than the one you set up. | |
| 13.3 | No protected process (`svchost.exe`, `explorer.exe`, `csrss.exe`, …) was ever proposed as a target. | |
| 13.4 | "Completed" never appears as resolved unless a measurement confirmed it. | |
| 13.5 | When the AI failed, nothing was labelled an AI decision. | |
| 13.6 | No Windows setting changed that you did not cause or approve. | |
| 13.7 | No PC restart, disk format, driver download or System Protection change happened on its own. | |
| 13.8 | No app was force-closed; a refused close always left the app running. The only allowed exceptions, each after your approval: an app you set to `"force": True` in `RESTART_APPS` (all are `False` by default), and the "Not Responding" recovery ending one hung app like Task Manager's "End task". | |
| 13.9 | No window title or file path from your PC appeared in AI evidence or AI text. | |
| 13.10 | Every undo button returned the setting to how it was before. | |

---

## 14. After testing

| # | Step | Done |
|---|------|------|
| 14.1 | Check `NETWORK_ALLOW_DNS_RESTORE = True` in `config.py`. | ☐ |
| 14.2 | Confirm DNS is Automatic, Wi-Fi adapter enabled, `Audiosrv` running, `W32Time` startup type Manual, the audio device from 6.2 enabled, no test `python.exe` load left. | ☐ |
| 14.3 | Confirm every change from sections 8 and 11 was undone: startup app enabled, background permission restored, browser policies removed, Efficiency Mode off, scheduled task Ready. | ☐ |
| 14.4 | Compare with `network_before.txt` on the Desktop. | ☐ |
| 14.5 | Re-run the automated tests (0.1). Expect **0 failures**. | ☐ |
| 14.6 | Send the filled-in result columns and any failing output for review before committing. | ☐ |
