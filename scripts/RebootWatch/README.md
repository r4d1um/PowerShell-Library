# RebootWatch

Tells you when a PC you look after from afar crashes, gets switched off the hard way, or has
not really restarted for weeks.

`Invoke-RebootWatch.ps1` runs every 6 hours and at startup as a scheduled task and checks:

| What | Reported when |
|---|---|
| Bluescreens | Windows restarted from a bug check in the last 7 days (with the stop code, e.g. `0x0000009F DRIVER_POWER_STATE_FAILURE`) |
| Unexpected shutdowns | Windows restarted without shutting down cleanly in the last 7 days: power loss, reset button or a freeze |
| Power button | Someone held the power button to switch the PC off in the last 7 days |
| Uptime | Windows has not restarted for more than 14 days - with a hint when *Fast Startup* is the reason |
| Pending restart | A program waits for a restart (files to replace, an installation, a new computer name) and the PC has not restarted for more than 3 days |

**RebootWatch changes nothing.** It reads the System event log, the last boot time and a few
registry values. It does not turn Fast Startup off, does not restart the PC and does not
delete pending file operations - all of that needs someone at the PC or may be wanted.

A restart Windows needs **for updates** is reported by [UpdateWatch](../UpdateWatch/), not
here, so the two scripts do not report the same thing twice.

> **Disclaimer:** RebootWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It only reads, but it puts crash times, stop codes and - in the log only - the names of files
> waiting for a restart into its logs, the event log and, if you set it up, a push message.
> Use it only on PCs you look after with the users' knowledge, and at your own risk.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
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

- Windows 10 or 11 (or Windows Server 2016 and later).
- Windows PowerShell 5.1 (built in) or PowerShell 7.
- Administrator rights for manual runs, `-Install` and `-Uninstall`; the scheduled task runs
  as `SYSTEM`.
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\RebootWatch` and `modules\PCWatch.Core` folders to the PC,
keeping that layout (or simply the whole repository). On the PC, open **PowerShell as
administrator** in the `scripts\RebootWatch` folder:

```powershell
# 1. Look first
.\Invoke-RebootWatch.ps1 -CrashDays 30

# 2. Install as a scheduled task (every 6 hours and at startup), with push messages
.\Invoke-RebootWatch.ps1 -Install -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-RebootWatch.ps1`.

A run prints what it found, for example (made-up PC):

```text
=== Execute   mask=0x000F ===
    unplanned restarts (7 d)     3
       1. 2026-11-27 18:31 UTC   Unexpected
       2. 2026-11-29 07:45 UTC   Bluescreen
       3. 2026-11-30 21:10 UTC   PowerButton
    last restart                 2026-11-10 12:00 UTC  (up 21 d 0 h)
    Fast Startup                 on
    restart pending              yes (files to replace or delete)
      waiting: C:\Program Files\Example\old.dll
    finding: unexpected shutdown - power loss, hard reset or freeze (Windows started again 2026-11-27 18:31 UTC)
    finding: bluescreen 0x0000009F DRIVER_POWER_STATE_FAILURE (Windows started again 2026-11-29 07:45 UTC)
    finding: switched off by holding the power button (Windows started again 2026-11-30 21:10 UTC)
    finding: not restarted for more than 14 days (running since 2026-11-10) - Fast Startup is on, so Shut down does not restart Windows - use Restart
    finding: restart needed to finish files to replace or delete, not restarted for more than 3 days - use Restart
  [ OK ] task  StatusCollected
```

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `SystemLogReadable` | the System event log can be read |
| Execute | `StatusCollected` | read-only: crash events, last boot time, Fast Startup, pending restart -> findings |

RebootWatch has no Prepare step and no Post check: it changes nothing, so there is nothing to
prepare, verify or roll back.

Every source is read on its own. A source that can not be read becomes a finding
(`could not read the System event log: ...`); the other sources are still checked and the run
stays green. Without the last boot time, uptime and pending restart are skipped rather than
guessed.

### Unplanned restarts

Windows logs these events in the System log when it starts again after an unplanned stop:

| Event | Provider | Meaning |
|---|---|---|
| `41` | Kernel-Power | Windows rebooted without shutting down cleanly. Its data holds the bug check code (0 when there was none) and whether the power button was held. |
| `6008` | EventLog | The previous shutdown was unexpected. |
| `1001` | BugCheck (WER-SystemErrorReporting) | Windows rebooted from a bug check; logged once the crash dump has been processed, often a few minutes after the start. |

Events less than 10 minutes apart belong to the same restart and give one finding:

- a bug check code (from `1001`, else from `41`) -> **bluescreen** with the stop code,
- otherwise the power button held -> **switched off by holding the power button**,
- otherwise -> **unexpected shutdown** (power loss, reset button, a freeze or a dead battery).

The time in the finding is when Windows **started again**, the time the events were logged.
Event `1001` of other providers (it is a common ID) is ignored.

### Uptime and Fast Startup

With *Fast Startup* (on by default), **Shut down** does not stop Windows: the kernel is
hibernated and resumed at the next start, so the last boot time stays where it was. A PC that is
shut down every evening can then run for weeks without a real restart, and drivers, updates and
programs that need one keep waiting. Only **Restart** really restarts Windows. RebootWatch
reads Fast Startup from `HiberbootEnabled` (it needs hibernation, `HibernateEnabled`, to be on)
and adds the hint to the uptime finding when it is on.

### Pending restart

| Source | Reason in the finding |
|---|---|
| `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` `PendingFileRenameOperations(2)` | files to replace or delete |
| `HKLM\SOFTWARE\Microsoft\Updates` `UpdateExeVolatile` not 0 | a program installation |
| `...\ComputerName\ActiveComputerName` differs from `...\ComputerName\ComputerName` | a new computer name |

Up to three of the waiting file names are written to the log (not to the finding, so the
notification stays short and the text does not change when another file is added).

## Findings

A finding stays as long as the problem is there, so it is in the event log on every run, but
sent as a push message only once (and again when the set of findings changes). Examples:

```text
bluescreen 0x0000009F DRIVER_POWER_STATE_FAILURE (Windows started again 2026-11-29 07:45 UTC)
bluescreen 0x00000116 VIDEO_TDR_FAILURE (Windows started again 2026-11-30 12:00 UTC)
unexpected shutdown - power loss, hard reset or freeze (Windows started again 2026-11-27 18:31 UTC)
switched off by holding the power button (Windows started again 2026-11-30 21:10 UTC)
not restarted for more than 14 days (running since 2026-11-10) - Fast Startup is on, so Shut down does not restart Windows - use Restart
not restarted for more than 14 days (running since 2026-11-10) - use Restart
restart needed to finish files to replace or delete, a program installation, not restarted for more than 3 days - use Restart
could not read the System event log: <reason>
```

- A crash finding is reported for `-CrashDays` (7) days and then goes away. That changes the
  set of findings, so you get one more message - `Restarts OK` when nothing else is left.
- Stop codes with a known name get it added; unknown ones are shown as the hex code.
- At most 25 findings per run; the rest is counted (`... and N more`) and in the run's log.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-MaxUptimeDays` | `14` | Report when Windows has not restarted for longer (1-365). |
| `-CrashDays` | `7` | Report unplanned restarts from this many days back (1-90). |
| `-RebootGraceDays` | `3` | Report a pending restart when the PC has run longer than this (1-60). |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | Common switch of all scripts; the monitor run has nothing to roll back. |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task; stores the settings above in the task. |
| `-Uninstall` | | Remove the scheduled task (logs stay). |
| `-IntervalMinutes` | `360` | Install only: how often the task runs (60-1440). It also runs 2 minutes after every start. |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\RebootWatch` | Installed script, logs, status files. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin, System event log not readable). |
| `20`-`45` | Only from `-Install` / `-Uninstall` (see [PCWatch.Core](../../modules/PCWatch.Core/)). |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x0001` | `RunningOnWindows` | Preflight check |
| 1 | `0x0002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x0004` | `SystemLogReadable` | Preflight check |
| 3 | `0x0008` | `StatusCollected` | Execute task (read-only) |
| 4-12 | `0x0010`-`0x1000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x000F`.

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `logs\<date>.log` | Transcript of every run, including the summary above |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-RebootWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `RebootWatch`:

| ID | Level | When |
|---|---|---|
| `1003` | Warning | There are findings (every run, while the problem is there). |
| `1002` | Error | The run failed. |

RebootWatch never logs `1001` (repaired). With `-NotifyUrl`, a plain-text POST is sent when the
findings change and when a failure starts or ends. A run without findings after a run with
findings sends `Restarts OK`.

## Limits

- Only what Windows logged is seen: a PC that loses power before the System log is written
  to disk, or whose log was cleared, shows nothing. A PC that never starts again is not
  reported at all - use a heartbeat (e.g. the `last.json` time) for that.
- The kind of an unexpected shutdown can not be told apart further: power loss, the reset
  button and a hard freeze all look the same.
- Sleep and hibernation are not restarts; a PC that is only ever put to sleep shows a long
  uptime, which is right.
- The bluescreen event `1001` can come a few minutes after the start. When the task runs
  before it, the first message says *unexpected shutdown* and the next run corrects it to
  *bluescreen* (one more message).
- Times are UTC.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails). `-Uninstall` removes the scheduled task; delete
`%ProgramData%\PCWatch\RebootWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-RebootWatch.Tests.ps1`](tests/Invoke-RebootWatch.Tests.ps1) (Pester 5) runs
against a fake PC: System log events come from [`tests/fixtures`](tests/fixtures/) (a quiet PC
and one with a hard reset, a bluescreen, a held power button and an older power loss), boot
time, Fast Startup and pending-restart values are a hashtable, and the clock is fixed at
2026-12-01 12:00 UTC. Windows/admin checks, event log and notifications are mocked, so the
tests run on Linux too. They cover grouping the events of one restart, every finding, sources
that can not be read and the notify-once behaviour.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/RebootWatch -Output Detailed
```
