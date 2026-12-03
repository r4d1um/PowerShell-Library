# UpdateWatch

Tells you when Windows Update on a PC you look after from afar has stopped working, before the
PC is months behind on security updates.

`Invoke-UpdateWatch.ps1` runs every 6 hours as a scheduled task and checks:

| What | Reported when |
|---|---|
| Last installed update | No Windows update installed successfully for more than 40 days (Defender definition updates do not count - they install daily even when Windows Update is broken) |
| Failed updates | An update failed in the last 14 days and was not installed successfully afterwards |
| Pending updates | An update has been offered for more than 14 days and is still not installed |
| Restart | Windows needs a restart to finish updates and the PC has not restarted for more than 3 days |
| Pause | "Pause updates" in Settings is active (with its end day) |
| Policies | Group policies that turn automatic updates off, block Windows Update or point it to a WSUS server |
| Services | `wuauserv`, `BITS`, `CryptSvc` or `UsoSvc` is missing or disabled |

**UpdateWatch repairs only one thing**, because it is safe and can be undone: an update service
whose start type was set to *Disabled* (typically by a "tuning" or "update blocker" tool) gets
the start type Windows ships it with back. Everything else is reported, never changed - no
updates are installed, no restart is forced, no policy or pause is removed. Use `-NoRepair` to
change nothing at all.

> **Disclaimer:** UpdateWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It changes the start type of Windows services (unless you use `-NoRepair`) and contacts the
> Windows Update server to search for updates (unless you use `-NoSearch`). It puts update
> names and, when a WSUS policy is set, the WSUS server address into the log, the event log
> and - if you set it up - a push message. Use it only on PCs you look after with the users'
> knowledge, and at your own risk.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Repair](#repair)
- [Findings](#findings)
- [Parameters](#parameters)
- [Exit codes](#exit-codes)
- [State bitmask](#state-bitmask)
- [Files and folders](#files-and-folders)
- [Event log and notifications](#event-log-and-notifications)
- [Limits](#limits)
- [Updating and uninstalling](#updating-and-uninstalling)
- [Development and tests](#development-and-tests)

## Requirements

- Windows 10 or 11 (or Windows Server 2016 and later) with the Windows Update agent.
- Windows PowerShell 5.1 (built in) or PowerShell 7.
- Administrator rights for manual runs, `-Install` and `-Uninstall`; the scheduled task runs
  as `SYSTEM`.
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\UpdateWatch` and `modules\PCWatch.Core` folders to the PC,
keeping that layout (or simply the whole repository). On the PC, open **PowerShell as
administrator** in the `scripts\UpdateWatch` folder:

```powershell
# 1. Look first, change nothing
.\Invoke-UpdateWatch.ps1 -NoRepair

# 2. Install as a scheduled task (every 6 hours and at startup), with push messages
.\Invoke-UpdateWatch.ps1 -Install -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-UpdateWatch.ps1`.

A run prints what it found, for example (made-up PC):

```text
=== Execute   mask=0x007F ===
    last update installed        2026-09-10  2026-09 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5099711)
    pending updates              2 (1 downloaded)
       1. offered 2026-11-11     2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5099911)
       2. offered 2026-11-27     2026-11 Security Update for Microsoft Office (KB5099944)
    restart needed               yes (Windows Update)
    last restart                 2026-11-19
    finding: no Windows update installed for more than 40 days (last: 2026-09-10 ...)
    finding: update failed: 2026-11 Cumulative Update ... (KB5099911) (failed, 0x800F0922)
  [ OK ] task  ServicesEnabled
  [ OK ] task  StatusCollected
  [ OK ] check ServicesAreEnabled
```

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `UpdateServiceFound` | the service `wuauserv` exists |
| Preflight | `UpdateAgentAvailable` | the Windows Update agent (COM `Microsoft.Update.Session`) can be used |
| Preflight | `ServicesWereEnabled` (optional) | no update service is disabled; only a warning, Execute repairs it |
| Execute | `ServicesEnabled` | the [repair](#repair); does nothing when nothing is disabled or with `-NoRepair` |
| Execute | `StatusCollected` | read-only: update history, pending updates, restart flags, pause, policies -> findings |
| Post | `ServicesAreEnabled` | no repairable update service is disabled any more (only a warning with `-NoRepair`) |

UpdateWatch has no Prepare step: it needs no files of its own besides its logs.

Every source in `StatusCollected` is read on its own. A source that can not be read (e.g. the
update search times out) becomes a finding (`could not search for pending updates: ...`); the
other sources are still checked and the run stays green.

The search for pending updates asks the update server (the same as *Check for updates* in
Settings, without downloading or installing anything). It runs in a background job and is
stopped after 150 seconds. It is skipped with `-NoSearch` and when `wuauserv` is disabled.

## Repair

| Service | Name | Set back to when disabled |
|---|---|---|
| `wuauserv` | Windows Update | Manual (it is started on demand) |
| `BITS` | Background Intelligent Transfer Service | Manual |
| `CryptSvc` | Cryptographic Services | Automatic |
| `UsoSvc` | Update Orchestrator Service | not changed, only reported - its default differs between Windows versions |

- Only the start type is changed (with `sc.exe config <name> start= ...`), no service is started;
  Windows starts them when it needs them.
- **Undo:** when the repair of a later service or the Post check fails, every service this run
  changed is set back to *Disabled*, newest first.
- Each repair is logged as `start type of wuauserv (Windows Update) Disabled -> Manual`, written to
  the event log (ID 1001) and always notified.
- If the tool that disabled the service runs again, it will disable it again - UpdateWatch then
  repairs it again and tells you each time, which is how you find out that the tool is there.

Not repaired on purpose: resetting the update cache (`SoftwareDistribution`), re-registering
DLLs, removing policies or a pause, installing updates or restarting the PC. These either can
not be undone, may be wanted, or need someone at the PC.

## Findings

A finding stays as long as the problem is there, so it is in the event log on every run, but
sent as a push message only once (and again when the set of findings changes). Finding texts
hold no ages or counts that change every day, so an unchanged problem gives the same text.
Examples:

```text
no Windows update installed for more than 40 days (last: 2026-09-10 2026-09 Cumulative Update for Windows 11 ... (KB5099711))
no successfully installed Windows update in the update history
update failed: 2026-11 Cumulative Update for Windows 11 ... (KB5099911) (failed, 0x800F0922)
update waiting for more than 14 days: 2026-11 Cumulative Update for Windows 11 ... (KB5099911)
restart needed to finish updates (Windows Update), not restarted for more than 3 days - use Restart, Shut down does not finish updates
updates are paused until 2026-12-20
policy: automatic updates are turned off (NoAutoUpdate)
policy: updates are not installed automatically (AUOptions 2)
policy: access to Windows Update is blocked (DisableWindowsUpdateAccess)
policy: updates come from an update server (WSUS) instead of Windows Update: http://wsus.example.invalid:8530
service UsoSvc (Update Orchestrator Service) is disabled - not changed automatically
service wuauserv (Windows Update) is disabled                      (only with -NoRepair)
could not search for pending updates: <reason>
```

- **Definition updates** (Defender *Security Intelligence Update* KB2267602, KB2310138, Defender
  platform KB4052623) do not count as "installed" and their failures are not reported.
- **Restart:** Windows with *Fast Startup* (the default) does not restart on *Shut down*, so
  updates that need a restart wait until someone picks *Restart*. The restart flags come from
  `...\WindowsUpdate\Auto Update\RebootRequired` and `...\Component Based Servicing\RebootPending`;
  "not restarted for" is measured from the last boot time.
- **Pending updates** are software updates that are not hidden and not optional (no drivers, no
  "optional" preview updates). "Offered" is the date Microsoft last changed the update
  (`LastDeploymentChangeTime`).
- At most 25 findings per run; the rest is counted (`... and N more`) and in the run's log.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-NoRepair` | | Change nothing; a disabled service is only reported. |
| `-NoSearch` | | Do not search for pending updates (no contact to the update server). |
| `-MaxDaysWithoutUpdate` | `40` | Report when the last real update is older (7-365). |
| `-PendingGraceDays` | `14` | Report pending updates offered longer ago than this (1-180). |
| `-RebootGraceDays` | `3` | Report a needed restart when the PC has run longer than this (1-60). |
| `-FailureDays` | `14` | Report failed installs from this many days back (1-90). |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run; changes nothing. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | On a failure keep the services already changed (debugging). |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task; stores the settings above in the task. |
| `-Uninstall` | | Remove the scheduled task (logs stay). |
| `-IntervalMinutes` | `360` | Install only: how often the task runs (60-1440). |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST on repairs and when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\UpdateWatch` | Installed script, logs, status files. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin, no `wuauserv`, Windows Update agent not usable). |
| `30` | The repair failed - rolled back. |
| `40` | Post check failed (an update service is still disabled) - rolled back. |
| `35` / `45` | As above, but the rollback could not undo everything. |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x00001` | `RunningOnWindows` | Preflight check |
| 1 | `0x00002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x00004` | `UpdateServiceFound` | Preflight check |
| 3 | `0x00008` | `UpdateAgentAvailable` | Preflight check |
| 4 | `0x00010` | `ServicesWereEnabled` | Preflight check (optional) |
| 5 | `0x00020` | `ServicesEnabled` | Execute task (repair) |
| 6 | `0x00040` | `StatusCollected` | Execute task (read-only) |
| 7 | `0x00080` | `ServicesAreEnabled` | Post check (optional with `-NoRepair`) |
| 8-16 | `0x00100`-`0x10000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x000FF` (`0x000EF` when a service was disabled before and
has been repaired).

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `logs\<date>.log` | Transcript of every run, including the summary of the update state |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-UpdateWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `UpdateWatch`:

| ID | Level | When |
|---|---|---|
| `1001` | Warning | A disabled update service was repaired. |
| `1003` | Warning | There are findings (every run, while the problem is there). |
| `1002` | Error | The run failed. |

With `-NotifyUrl`, a plain-text POST is sent on every repair, when the findings change and when
a failure starts or ends. A run without findings after a run with findings sends
`Windows Update OK`.

## Limits

- Only the Windows Update agent on the PC is asked; updates from the Microsoft Store, Office
  Click-to-Run's own updater or third-party programs are not covered.
- Policies are read from `HKLM` only. MDM/Intune settings (`PolicyManager`) are not read.
- The update history keeps what the agent keeps (the newest 300 entries are read); after a
  reset of the update cache the history can be empty, which is reported as such.
- A WSUS-managed PC is reported once (policy finding); the pending search then asks the WSUS
  server, as Windows does.
- The search takes up to 150 seconds; the scheduled task allows 5 minutes per run.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails). `-Uninstall` removes the scheduled task; delete
`%ProgramData%\PCWatch\UpdateWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-UpdateWatch.Tests.ps1`](tests/Invoke-UpdateWatch.Tests.ps1) (Pester 5) runs
against a fake PC: the services are a hashtable, the update history and pending updates come
from [`tests/fixtures`](tests/fixtures/) (an up-to-date PC and one stuck since September, with
failed updates and definition updates that must not count), and the clock is fixed at
2026-12-01 12:00 UTC. Windows/admin checks, event log and notifications are mocked, so the
tests run on Linux too. They cover the repair and its rollback, `-NoRepair`, `-NoSearch`,
every finding, sources that can not be read and the notify-once behaviour.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/UpdateWatch -Output Detailed
```
