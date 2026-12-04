# TimeWatch

Tells you when the clock of a PC you look after from afar is wrong, or when Windows has stopped
setting it: the clock off compared with a time server, Windows Time disabled or switched off,
the weekly time sync task disabled, the wrong time zone, or big jumps of the clock that point to
an empty mainboard battery.

A wrong clock causes more than a wrong time in the taskbar: web sites fail with certificate
errors, sign-ins and two-factor codes stop working, backups and updates run at odd times.

`Invoke-TimeWatch.ps1` runs every hour and at startup as a scheduled task and checks:

| What | Reported when |
|---|---|
| Clock | It is off by more than 1 minute (`-MaxOffsetSeconds`) compared with `time.windows.com` (`-TimeServer`), or the time server can not be reached |
| Windows Time service | `W32Time` is disabled |
| Windows Time settings | "Set time automatically" is off (`Type` = `NoSync`), or no time server is set |
| Weekly time sync | The scheduled task `SynchronizeTime` is disabled (only outside a domain, where it is what sets the clock) |
| Time zone | It is not `-ExpectedTimeZone` (only when given) |
| Big corrections | The clock was corrected by an hour or more in the last 7 days - typical for an empty mainboard (CMOS) battery |

TimeWatch **repairs two things**, both only what Windows does by itself when it is allowed to:

- a **disabled** Windows Time service gets its Windows default start type back (Manual, trigger
  start - Windows starts it when it needs it),
- a **wrong clock** is set by Windows Time: the service is started and asked to set the clock
  (`w32tm /resync /rediscover`). This counts as a repair only when the clock is right afterwards.

Everything else is only reported: TimeWatch does not change the Windows Time settings, the time
server, the scheduled task or the time zone, and never sets the clock itself - if Windows Time
can not, a person should look. `-NoRepair` changes nothing at all.

> **Disclaimer:** TimeWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It changes the start type of the Windows Time service and lets Windows Time set the clock of
> the PC it runs on. It sends one small SNTP request (UDP port 123) to the time server on every
> run. Use it only on PCs you look after with the users' knowledge, and at your own risk.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Findings and repairs](#findings-and-repairs)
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
- Outgoing UDP port 123 to the time server (Windows Time needs it too).
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\TimeWatch` and `modules\PCWatch.Core` folders to the PC, keeping
that layout (or simply the whole repository). On the PC, open **PowerShell as administrator**
in the `scripts\TimeWatch` folder:

```powershell
# 1. Look first, change nothing
.\Invoke-TimeWatch.ps1 -NoRepair

# 2. Find the id of the time zone the PC should have
Get-TimeZone | Select-Object Id

# 3. Install as a scheduled task (every hour and at startup), with push messages
.\Invoke-TimeWatch.ps1 -Install -ExpectedTimeZone 'W. Europe Standard Time' -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-TimeWatch.ps1`.

A run prints what it found, for example (made-up PC):

```text
=== Execute   mask=0x003F ===
    clock set by Windows Time (was behind)
    service W32Time                      Running, Manual
    sync type                            NTP
    time source                          time.windows.com,0x9
    task SynchronizeTime                 Ready
    clock vs time.windows.com            +0.01 s
    time zone                            W. Europe Standard Time
    big corrections (7 days)             0
  [ OK ] task  ServiceRepaired
  [ OK ] task  ClockResynced
  [ OK ] task  StatusCollected
```

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `TimeServiceFound` | the service `W32Time` (Windows Time) exists |
| Execute | `ServiceRepaired` | repair: a disabled Windows Time back to Manual (skipped with `-NoRepair`) |
| Execute | `ClockResynced` | repair: compare the clock with the time server; when it is off, start Windows Time and let it set the clock, compare again (skipped with `-NoRepair`) |
| Execute | `StatusCollected` | read-only: service, settings, clock, scheduled task, time zone, clock changes -> findings |

There is no Prepare step and no Post check. A repair that can not run (e.g. `w32tm /resync`
fails) only prints a warning - it is not a failed run, the findings still show the problem. The
status is collected after the repairs, so the findings show the state the PC is left in. The
only `Undo` sets a start type this run changed back to Disabled; it runs only if the run fails
afterwards. Setting the clock is not undone (`[KEEP]` in a rollback report).

Every source is read on its own. A source that can not be read becomes a finding
(`could not read the time zone: ...`); the other sources are still checked and the run stays
green.

### Comparing the clock

TimeWatch asks the time server itself with one SNTP request (RFC 4330, UDP port 123) and
computes the offset from the four timestamps, so the network delay does not count. It does not
read the output of `w32tm`, which is different in every Windows language. An answer that can not
be trusted is refused: one from a server that is not synchronized itself (leap indicator 3),
a refusal (stratum 0), or one that does not carry the timestamp of the request.

When the clock is off by more than `-MaxOffsetSeconds` and Windows Time is not disabled,
TimeWatch starts Windows Time, runs `w32tm /resync /rediscover` and compares again. Windows Time
uses its own configured time source for that, not `-TimeServer`.

Windows Time sets the clock by itself only within its phase correction limits
(`MaxPosPhaseCorrection` / `MaxNegPhaseCorrection` under
`HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Config`; 15 hours outside a domain). A clock
that is off by more than that is reported with *set the date and time by hand*.

### Windows Time

| Service | Name | Windows default |
|---|---|---|
| `W32Time` | Windows Time | Manual (trigger start) outside a domain |

A stopped Windows Time is normal: Windows starts it when the network comes up and once a week
through the scheduled task `\Microsoft\Windows\Time Synchronization\SynchronizeTime`. Only a
disabled service is a problem. The start type is set with `sc.exe`.

The settings come from `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters`: `Type`
(`NTP` = time server, `NT5DS` = domain, `AllSync` = both, `NoSync` = off) and `NtpServer`. A
domain member (`NT5DS`) gets its time from the domain; the scheduled task is not checked there.

### Big corrections

Windows writes event 1 of `Microsoft-Windows-Kernel-General` to the System log every time the
clock is changed, with the old and the new time. A correction of an hour or more in the last
7 days is reported. The usual reason is a mainboard battery (CMOS) that is empty: the PC forgets
the time while it is off, starts with a time hours or days in the past and Windows Time corrects
it later. It also shows a clock that was set by hand. Changing the time zone does not change the
clock (it counts in UTC) and is not reported.

## Findings and repairs

A finding stays as long as the problem is there, so it is in the event log on every run, but
sent as a push message only once (and again when the set of findings changes). The texts hold
no measured values for that reason. Examples:

```text
the clock is more than 1 minute behind (compared with time.windows.com)
the clock is more than 1 minute ahead (compared with time.windows.com)
the clock is more than 1 minute behind (compared with time.windows.com) - more than Windows Time corrects by itself (15 hours), set the date and time by hand
could not compare the clock with the time server time.windows.com: no answer (TimedOut)
service W32Time (Windows Time) is disabled - Windows never sets the clock
Windows Time is set not to synchronize (Type NoSync) - "Set time automatically" is off
Windows Time has no time server set (NtpServer is empty)
scheduled task SynchronizeTime is disabled - Windows does not set the clock once a week
the time zone is UTC, expected W. Europe Standard Time
the clock was corrected by more than 1 hour in the last 7 days - if it is wrong after every start, the mainboard battery (CMOS) may be empty
could not read the Windows Time settings: <reason>
```

Repairs are sent on every run they happen:

```text
service W32Time (Windows Time): start type Disabled -> Manual
clock set by Windows Time (was more than 1 minute behind)
```

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-NoRepair` | | Change nothing: no start type change, no clock correction. |
| `-TimeServer` | `time.windows.com` | Time server the clock is compared with (SNTP, UDP 123). |
| `-MaxOffsetSeconds` | `60` | The clock counts as wrong when it is off by more than this (5-86400). |
| `-ExpectedTimeZone` | | Windows time zone id the PC should have (`Get-TimeZone`, `tzutil /g`). |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | On a failure keep every change (for debugging). |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task; stores `-NoRepair`, `-TimeServer`, `-MaxOffsetSeconds`, `-ExpectedTimeZone`, `-KeepDays` and `-NotifyUrl` in the task. |
| `-Uninstall` | | Remove the scheduled task (logs stay). |
| `-IntervalMinutes` | `60` | Install only: how often the task runs (15-1440). It also runs 2 minutes after every start. |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST on a repair or when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\TimeWatch` | Installed script, logs, status files. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings and repairs that did not help do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin, Windows Time service missing). |
| `30` / `35` | The run failed after a repair; the start type was set back (35: that failed too). |
| `20`-`45` | Otherwise only from `-Install` / `-Uninstall` (see [PCWatch.Core](../../modules/PCWatch.Core/)). |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x0001` | `RunningOnWindows` | Preflight check |
| 1 | `0x0002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x0004` | `TimeServiceFound` | Preflight check |
| 3 | `0x0008` | `ServiceRepaired` | Execute task (repair) |
| 4 | `0x0010` | `ClockResynced` | Execute task (repair) |
| 5 | `0x0020` | `StatusCollected` | Execute task (read-only) |
| 6-14 | `0x0040`-`0x4000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x003F`.

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `logs\<date>.log` | Transcript of every run, including the summary above |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-TimeWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `TimeWatch`:

| ID | Level | When |
|---|---|---|
| `1001` | Warning | The service or the clock was repaired. |
| `1002` | Error | The run failed. |
| `1003` | Warning | There are findings (every run, while the problem is there). |

With `-NotifyUrl`, a plain-text POST is sent on every repair, when the findings change and when
a failure starts or ends. A run without findings after a run with findings sends `Clock OK`.

## Limits

- A firewall that blocks UDP port 123 gives *could not compare the clock* on every run, even if
  the clock is right (Windows Time is then blocked too, unless it uses a domain controller).
  Point `-TimeServer` to a time server that can be reached, e.g. the router or a domain
  controller.
- The comparison is good to a few hundredths of a second, plenty for a limit of a minute; it is
  not meant for precise time keeping.
- `w32tm /resync` uses Windows Time's own time source. If that one is unreachable but
  `-TimeServer` is not, the clock stays off and the finding says so; check `NtpServer` in the
  summary.
- The CMOS hint only appears after Windows Time corrected the clock; a PC that never gets the
  time from the network only shows *the clock is ... behind*.
- Virtual machines often get their time from the host; a wrong clock there is a host problem.
- Times are UTC.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails). `-Uninstall` removes the scheduled task; delete
`%ProgramData%\PCWatch\TimeWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-TimeWatch.Tests.ps1`](tests/Invoke-TimeWatch.Tests.ps1) (Pester 5) runs against
a fake PC: the Windows Time settings and the clock changes come from
[`tests/fixtures`](tests/fixtures/) (outside a domain, a domain member, time sync switched off;
normal and big clock corrections), the service, the scheduled task, the time zone and the clock
offset are a hashtable, and the time server answers are real SNTP packets built from that offset.
Changing the start type and `w32tm /resync` change that hashtable. Windows/admin checks, event
log and notifications are mocked, so the tests run on Linux too. They cover the NTP timestamp
and offset math (also after 2036 and for untrustworthy answers), every finding, both repairs
(helping and not helping), the rollback of the start type, `-NoRepair`, sources that can not be
read and the notify behaviour.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/TimeWatch -Output Detailed
```
