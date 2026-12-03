# SpoolerWatch

Keeps the Windows print spooler running on a PC you look after from afar.

`Invoke-SpoolerWatch.ps1` runs every few minutes as a scheduled task. It checks the print
spooler and repairs the common faults on its own:

| Fault | What SpoolerWatch does |
|---|---|
| Spooler service stopped or crashed | starts it again |
| Spooler hangs (running, but does not answer within 20 s) | restarts it, kills `spoolsv.exe` if it won't stop |
| Start type is *Manual* or *Disabled* | sets it back to *Automatic* |
| Print job stuck in the queue (too old, or in *Error* / *Deleting* / *Blocked*) | stops the spooler, moves the job's spool files to a quarantine folder, starts the spooler |
| Orphaned spool files without a job | moved to quarantine as well |

Every run is logged. Repairs and failures go to the Windows event log and, if you want, as a
push message to your phone (for example via [ntfy](https://ntfy.sh)).

> **Disclaimer:** SpoolerWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It restarts a Windows service and removes print jobs from the queue: a stuck job's document
> will not be printed (its spool files are kept in quarantine for `-KeepDays`). Use it at
> your own risk and test it on the target PC with `-PreflightOnly` and `-WhatIf` first.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Parameters](#parameters)
- [Exit codes](#exit-codes)
- [State bitmask](#state-bitmask)
- [Files and folders](#files-and-folders)
- [Event log](#event-log)
- [Notifications](#notifications)
- [Checking on the PC remotely](#checking-on-the-pc-remotely)
- [Updating and uninstalling](#updating-and-uninstalling)
- [Troubleshooting](#troubleshooting)
- [Development and tests](#development-and-tests)
- [Security notes](#security-notes)

## Requirements

- Windows 8.1 / Windows Server 2012 R2 or later; the `PrintManagement` and `ScheduledTasks`
  modules ship with Windows. (CI runs the tests on Windows PowerShell 5.1 and PowerShell 7
  against a fake spooler; see [Development and tests](#development-and-tests).)
- Windows PowerShell 5.1 (built in) or PowerShell 7.
- Administrator rights for `-Install`, `-Uninstall` and manual runs. The scheduled task runs
  as `SYSTEM`.

## Quick start

SpoolerWatch needs the shared module [PCWatch.Core](../../modules/PCWatch.Core/). Copy the
repository's `scripts\SpoolerWatch` and `modules\PCWatch.Core` folders to the PC, keeping that
layout (or simply the whole repository). On the PC, open **PowerShell as administrator** in
the `scripts\SpoolerWatch` folder:

```powershell
# 1. Diagnose only - changes nothing
.\Invoke-SpoolerWatch.ps1 -PreflightOnly

# 2. Show which repairs would run - changes nothing
.\Invoke-SpoolerWatch.ps1 -WhatIf

# 3. Install: copies script + module to C:\ProgramData\PCWatch\SpoolerWatch, runs it every 10 minutes
.\Invoke-SpoolerWatch.ps1 -Install

#    ... or with a push message to your phone on repairs and failures
.\Invoke-SpoolerWatch.ps1 -Install -NotifyUrl 'https://ntfy.sh/<your-secret-topic>'
```

If PowerShell refuses to run the downloaded files, unblock them once:
`Get-ChildItem -Recurse ..\.. -Include *.ps1, *.psm1, *.psd1 | Unblock-File`. The scheduled task itself runs with
`-ExecutionPolicy Bypass`, so the system's execution policy is not changed.

`-Install` ends with a first test run of the task; a `[WARN] TaskRunsCleanly` there means the
spooler currently has a problem SpoolerWatch could not fix - see the log (below).

## How it works

The script follows a fixed shape: **one shared state bitmask** and four steps. A step only
starts when every required bit of the step before is set. When something fails after a
change was made, every change of this run is undone, newest first (**rollback**).

```
Preflight   read-only checks; the "diagnosis" checks only warn
   |        RunningOnWindows, RunningAsAdmin, PrintModuleAvailable, SpoolerServiceFound,
   |        SpoolDirFound  |  StartTypeWasAuto?, SpoolerWasRunning?, SpoolerResponded?, NoStuckJobsFound?
Prepare     task: QuarantineReady (folder for this run)  ->  check: QuarantineWritable
   |
Execute     tasks in this order, each does nothing when all is fine:
   |        StartTypeAuto     start type -> Automatic          (Undo: old start type)
   |        StuckJobsCleared  spool files -> quarantine        (Undo: files moved back)
   |        SpoolerHealthy    restart a stopped/hung spooler   (no Undo, runs last)
Post        checks, always run: SpoolerIsRunning, SpoolerResponds, NoStuckJobs,
            NoStaleSpoolFiles, StartTypeIsAuto
   |
   +-- all green  -> Commit (remove this run's quarantine folder if it stayed empty)
   +-- any failure -> Rollback of every task that ran, then exit code (see below)
```

Rules the script sticks to:

- **Checks never change anything.** Repairs happen only in tasks.
- **Deleting means moving.** Stuck spool files are moved to `quarantine\<UTC time>\`, never
  deleted; housekeeping removes quarantine folders after `-KeepDays`.
- **A hung spooler can't block the script.** `Get-Printer` and `Get-PrintJob` run in a
  background job with a timeout (20 s / 30 s); the scheduled task is stopped after 5 minutes
  at the latest and never runs twice at the same time.
- **Which jobs are "stuck":** older than `-MaxJobAgeMinutes` (default 60), or status
  *Error*, *Deleting* or *Blocked* for longer than `-ErrorGraceMinutes` (default 5). Jobs
  that are merely waiting (printer off, *Offline*, *Paper out*) are left alone until they
  reach the max age.
- **Spool files of a job** are found by the job id: job 12 owns `00012.SPL`, `00012.SHD` and
  `FP00012.SPL`. Spool files older than the max age without a job are moved too.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-PreflightOnly` | | Only the read-only Preflight checks (diagnosis). |
| `-WhatIf` | | Run Preflight, show which tasks would run, change nothing. |
| `-Json` | | No coloured report; one JSON object on stdout (`step`, `exitCode`, `mask`, `states`, `errors`, `rollback`). No transcript. |
| `-NoRollback` | | On failure keep every change (for debugging). |
| `-Install` | | Copy the script and PCWatch.Core to `-DataDir`, register the event source and the scheduled task, then do a test run. |
| `-Uninstall` | | Remove the scheduled task (logs and quarantine stay). |
| `-IntervalMinutes` | `10` | Install only: how often the task runs (1-1440). |
| `-MaxJobAgeMinutes` | `60` | Jobs and spool files older than this are stuck (5-10080). |
| `-ErrorGraceMinutes` | `5` | Jobs in *Error*/*Deleting*/*Blocked* are stuck after this (1-1440). |
| `-KeepDays` | `30` | Logs and quarantine folders older than this are deleted (1-365). |
| `-NotifyUrl` | *(empty)* | URL that receives an HTTP POST on repairs and on changes between OK and failed. |
| `-DataDir` | `%ProgramData%\PCWatch\SpoolerWatch` | Installed script and module, logs, status, quarantine. |

The monitor parameters given together with `-Install` (`-MaxJobAgeMinutes`,
`-ErrorGraceMinutes`, `-KeepDays`, `-NotifyUrl`, `-DataDir`) are stored in the scheduled task.
To change them, run `-Install` again with the new values.

`Get-Help .\Invoke-SpoolerWatch.ps1 -Full` shows the same in the console.

## Exit codes

The scheduled task's *Last Run Result* shows the exit code of the last run.

| Code | Meaning |
|---|---|
| `0` | All checks green (repairs may have happened - see the log). |
| `10` | Preflight failed: not Windows, no admin rights, module, service or spool folder missing. Nothing was changed. |
| `20` | Prepare failed (quarantine folder could not be created or written). Rolled back. |
| `30` | A repair task failed (e.g. the spooler does not come back after a restart). Rolled back. |
| `40` | A Post check failed: the repairs ran but the spooler is still not healthy. Rolled back. |
| `25` / `35` / `45` | As above, but at least one Undo failed - the rollback is incomplete. Look at the log. |

The bitmask is not an exit code (exit codes are cut to 0-255 on Linux); it is in the
report, in `-Json` output and in the status lines.

## State bitmask

One bit per check and task. Bits are only ever appended, never renumbered, so mask values in
old logs stay readable. A set bit means *good*.

| Bit (hex) | State | Kind | Step |
|---|---|---|---|
| `0x0000001` | RunningOnWindows | check | Preflight |
| `0x0000002` | RunningAsAdmin | check | Preflight |
| `0x0000004` | PrintModuleAvailable | check | Preflight |
| `0x0000008` | SpoolerServiceFound | check | Preflight |
| `0x0000010` | SpoolDirFound | check | Preflight |
| `0x0000020` | StartTypeWasAuto | check, warn only | Preflight |
| `0x0000040` | SpoolerWasRunning | check, warn only | Preflight |
| `0x0000080` | SpoolerResponded | check, warn only | Preflight |
| `0x0000100` | NoStuckJobsFound | check, warn only | Preflight |
| `0x0000200` | QuarantineReady | task | Prepare |
| `0x0000400` | QuarantineWritable | check | Prepare |
| `0x0000800` | StartTypeAuto | task | Execute |
| `0x0001000` | StuckJobsCleared | task | Execute |
| `0x0002000` | SpoolerHealthy | task | Execute |
| `0x0004000` | SpoolerIsRunning | check | Post |
| `0x0008000` | SpoolerResponds | check | Post |
| `0x0010000` | NoStuckJobs | check | Post |
| `0x0020000` | NoStaleSpoolFiles | check | Post |
| `0x0040000` | StartTypeIsAuto | check | Post |
| `0x0080000` | ScheduledTasksAvailable | check | Preflight (install) |
| `0x0100000` | ScriptInstalled | task | Prepare (install) |
| `0x0200000` | EventSourceReady | task | Prepare (install) |
| `0x0400000` | TaskRegistered | task | Execute (install) |
| `0x0800000` | TaskExists | check | Post (install) |
| `0x1000000` | TaskRunsCleanly | check, warn only | Post (install) |
| `0x2000000` | TaskRemoved | task | Execute (uninstall) |
| `0x4000000` | TaskGone | check | Post (uninstall) |
| `0x8000000` | DataDirLocked | task, no Undo | Prepare (install) |

A fully healthy monitor run ends with mask `0x7FFFF`. Decode any mask with
`[State]0x7FFFF` after dot-sourcing the script (`. .\Invoke-SpoolerWatch.ps1`).

## Files and folders

Everything lives in `-DataDir` (default `C:\ProgramData\PCWatch\SpoolerWatch`):

| Path | Content |
|---|---|
| `Invoke-SpoolerWatch.ps1` | The installed copy the scheduled task runs. |
| `modules\PCWatch.Core\` | The copy of the shared module this installed script loads. |
| `logs\<yyyy-MM-dd>.log` | Transcript of every run of that day (the coloured report as text). |
| `logs\status-<yyyy-MM-dd>.jsonl` | One JSON line per run: `timeUtc`, `host`, `script`, `version`, `exitCode`, `step`, `mask`, `states`, `repairs`, `findings` (always empty here), `error`. |
| `last.json` | The latest status line (written to a temp file, then renamed). Used to send failure messages only when the result changes. |
| `quarantine\<yyyyMMdd-HHmmss>\` | Spool files removed from the queue in that run (UTC time). |

Dates in file names are UTC. Logs and quarantine folders older than `-KeepDays` are deleted
after each monitor run.

## Event log

`-Install` registers the source `SpoolerWatch` in the **Application** log. A healthy run
writes nothing.

| Event ID | Level | When |
|---|---|---|
| `1001` | Warning | Something was repaired (the text lists what). |
| `1002` | Error | The run failed (step, exit code and reason in the text). |

Show the last entries:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SpoolerWatch' } -MaxEvents 20
```

## Notifications

With `-NotifyUrl` SpoolerWatch sends a plain-text HTTP POST (header `Title: SpoolerWatch <PC name>`):

- on **every repair**, e.g. `Repaired: spooler restarted (not responding)`;
- when a run **fails** and the run before did not (or failed differently);
- when it **works again** after a failure (`Spooler OK`).

A failure that stays the same is reported once, not every 10 minutes. This works directly
with [ntfy](https://ntfy.sh) (`https://ntfy.sh/<topic>` or your own ntfy server) and with
any webhook that accepts a text body. A failed notification never changes the exit code.

## Checking on the PC remotely

Through any remote shell (e.g. a remote desktop session or `Enter-PSSession`):

```powershell
# Last result
Get-Content C:\ProgramData\PCWatch\SpoolerWatch\last.json | ConvertFrom-Json

# Task state and last result code
Get-ScheduledTaskInfo -TaskName SpoolerWatch

# Diagnosis right now, without changing anything
& C:\ProgramData\PCWatch\SpoolerWatch\Invoke-SpoolerWatch.ps1 -PreflightOnly
```

## Updating and uninstalling

- **From 1.0.0:** 1.1.0 keeps its files in `C:\ProgramData\PCWatch\SpoolerWatch` instead of
  `C:\ProgramData\SpoolerWatch`. `-Install` points the existing task to the new folder; copy
  `last.json` over first if you want to keep the failure state, then delete the old folder.
- **Update:** run the new version with `-Install` (and the same parameters). The old installed
  copy is kept as `.bak` until the install has succeeded; on failure it is restored.
- **Uninstall:** `.\Invoke-SpoolerWatch.ps1 -Uninstall` removes the scheduled task.
  To remove everything, delete `C:\ProgramData\PCWatch\SpoolerWatch` afterwards and, optionally, the
  event source: `[System.Diagnostics.EventLog]::DeleteEventSource('SpoolerWatch')`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `[FAIL] RunningAsAdmin` | Start PowerShell with *Run as administrator*. |
| `[FAIL] PrintModuleAvailable` | Windows older than 8 / Server 2012, or the module was removed. |
| `[FAIL] SpoolDirFound` | The spool folder (registry `DefaultSpoolDirectory`) is missing - check the printer settings. |
| Exit `30`, `SpoolerHealthy` verify failed | The spooler crashes right after starting, often because of a broken printer driver. Look at the System event log (source *Service Control Manager*, *PrintService*) and reinstall the printer driver. |
| Exit `40`, `NoStuckJobs` | A job came back or can't be removed; the files were put back. Delete the job by hand or restart the PC. |
| `[WARN] TaskRunsCleanly` after install | The first run did not end with 0 - read `logs\<date>.log`. |
| `PCWatch.Core not found` | The script was copied without the module. Keep `scripts\SpoolerWatch` and `modules\PCWatch.Core` side by side as in the repository (an installed copy finds its own `modules\` folder). |
| No transcript in `logs\` | The run used `-Json`, or `-DataDir` is not writable. |
| A document someone needs was in quarantine | The `.SPL` file in `quarantine\...` is the raw print data for that printer; it can't simply be opened. Print the document again. |

## Development and tests

- The script only holds SpoolerWatch's states, checks and tasks. The engine, report, status
  files, event log, notifications and the installer are in
  [PCWatch.Core](../../modules/PCWatch.Core/) and are tested there; nothing beyond what ships
  with Windows is needed.
- Logic is separate from I/O: every system access is a small function (`Get-SpoolerInfo`,
  `Get-RawPrintJobs`, `Stop-Spooler`, ...) that the tests mock; the decisions
  (`Select-StuckJobs`, `Select-SpoolFiles`, `Test-ShouldNotify`) are pure functions.
- Tests: [`tests/Invoke-SpoolerWatch.Tests.ps1`](tests/Invoke-SpoolerWatch.Tests.ps1)
  (Pester 5). They run against a fake spooler and a spool folder in Pester's `TestDrive`;
  nothing touches a real spooler, so they run on Linux and macOS too.

From the repository root (the pinned test tools are installed once into `.tools/`, see the
[repository README](../../README.md#test-tools-are-pinned-and-cached)):

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/SpoolerWatch -Output Detailed
Invoke-ScriptAnalyzer -Path scripts/SpoolerWatch/Invoke-SpoolerWatch.ps1 -Settings ./PSScriptAnalyzerSettings.psd1
```

**Adding a check or repair:** append the next power of two to the `State` enum (never reuse
or renumber a bit), add one check or task object in `New-ScriptContext` with its `Phase`,
give every task that changes something an `Undo`, add a test, and extend the bitmask table
above.

## Security notes

- The script never needs credentials. Don't put tokens or passwords into it.
- Treat `-NotifyUrl` like a password: anyone who knows an ntfy topic can read and send to it.
  It is stored only in the scheduled task on the PC - never commit it to this repository.
- The scheduled task runs the installed copy as `SYSTEM`, so nobody else may be able to change
  it. Under `C:\ProgramData` normal users may create folders (and would then own them), so
  `-Install` locks `-DataDir` (and the shared `PCWatch` folder above it) down first (task `DataDirLocked`): owner *Administrators*,
  inheritance off, full control only for *SYSTEM* and *Administrators*, read-only for
  *Users*, and every file inside reset to these permissions. This change is intentionally
  not rolled back. It uses well-known SIDs, so it works on every Windows language.
