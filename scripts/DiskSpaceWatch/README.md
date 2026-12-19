# DiskSpaceWatch

Tells you when a PC you look after from afar runs out of disk space: drives that are (almost)
full, drives that fill up within days, and what takes the space on the system drive.

A full system drive breaks more than it seems: Windows updates fail and are tried again and
again, programs can not save, the browser and Outlook get slow or crash, and Windows can not
write its page file or crash dumps.

`Invoke-DiskSpaceWatch.ps1` runs every hour and at startup as a scheduled task and checks:

| What | Reported when |
|---|---|
| Every local fixed drive | Less than 10 GB free (`-MinFreeGB`), or less than 5 % of it free (`-MinFreePercent`), whichever limit is larger |
| System drive | Less than 20 GB free (`-SystemMinFreeGB`) - Windows feature updates need about that much |
| Trend | At the rate of the last 7 days, the drive is full within 7 days (`-FullWithinDays`) |
| Space users | When the system drive is low: Recycle Bin, `Windows.old`, Windows Update downloads, Delivery Optimization cache, temporary files, memory dumps and the hibernation file that hold more than 1 GB |

By default DiskSpaceWatch **only diagnoses and reports**. With **`-EnableCleanup`** it repairs one
thing, and only when the **system drive is low**: it deletes what Disk Cleanup and Storage Sense
delete by themselves,

- **temporary files older than 7 days** in `C:\Windows\Temp`, in the temp folder of `SYSTEM`
  and in the temp folder of every user profile (files in use are skipped),
- the **Delivery Optimization cache** (update files Windows keeps to share with other PCs),
  emptied with Windows' own `Delete-DeliveryOptimizationCache`.

Each counts as a repair only when it freed space. Everything else is only reported:
DiskSpaceWatch never empties the Recycle Bin, never removes `Windows.old`, downloads, dumps or
the hibernation file, and never touches other drives - those are decisions for a person.
`-NoRepair` deletes nothing at all, also together with `-EnableCleanup` (`-NoRepair` wins).

> **Changed in 2.0.0:** the cleanup used to run by default. Now it needs `-EnableCleanup`. A scheduled
> task registered by an older version keeps its old arguments and keeps deleting until you run
> `-Install` again (add `-EnableCleanup` there if you want the cleanup). Running the new script
> over an installed copy without `-Install` reports only.

> **Disclaimer:** DiskSpaceWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> With `-EnableCleanup` it deletes temporary files older than 7 days and the Delivery
> Optimization cache on the PC it runs on when its system drive is low. Deleted files can not be restored by the script. Use it
> only on PCs you look after with the users' knowledge, and at your own risk.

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
  as `SYSTEM` (it needs that to clean the temp folders of every user).
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\DiskSpaceWatch` and `modules\PCWatch.Core` folders to the PC,
keeping that layout (or simply the whole repository). On the PC, open **PowerShell as
administrator** in the `scripts\DiskSpaceWatch` folder:

```powershell
# 1. Look first, delete nothing (the default)
.\Invoke-DiskSpaceWatch.ps1

# 2. Install as a scheduled task (every hour and at startup), with push messages;
#    leave out a backup drive that is meant to be full
.\Invoke-DiskSpaceWatch.ps1 -Install -ExcludeDrives E: -NotifyUrl https://ntfy.sh/<your-secret-topic>

# 3. Optional: also clean up (permanent) when the system drive is low
.\Invoke-DiskSpaceWatch.ps1 -Install -EnableCleanup -ExcludeDrives E: -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-DiskSpaceWatch.ps1`.

A run with `-EnableCleanup` on a full system drive prints, for example (made-up PC):

```text
=== Execute   mask=0x001F ===
    deleted old temporary files: 5.0 GB
    emptied the Delivery Optimization cache: 2.0 GB
    drive C: (System)                    15.0 GB free of 237.9 GB (6 %)
    drive D: (Data)                      600.0 GB free of 931.5 GB (64 %)
    trend C:                             -2.1 GB per day
      Recycle Bin                        3.0 GB
      Windows.old                        15.0 GB
      Windows Update downloads           819 MB
      Delivery Optimization cache        0 MB
      temporary files                    512 MB
      memory dumps                       0 MB
      hibernation file                   6.4 GB
    finding: drive C: (System) has less than 20 GB free - Windows updates and programs may fail
    finding: known space users on drive C: (more than 1 GB each): hibernation file, Recycle Bin, Windows.old
  [ OK ] task  SpaceFreed
  [ OK ] task  StatusCollected
```

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `DrivesFound` | at least one local fixed drive that is not in `-ExcludeDrives` |
| Execute | `SpaceFreed` | repair: when the system drive is low, delete old temporary files and empty the Delivery Optimization cache (only with `-EnableCleanup`, never with `-NoRepair`) |
| Execute | `StatusCollected` | free space of every drive, trend, space users of a low system drive -> findings |

There is no Prepare step and no Post check. A cleanup that can not run (e.g. the Delivery
Optimization service is disabled) only prints a warning - it is not a failed run, the findings
still show the problem. The status is collected after the cleanup, so the findings show the
state the PC is left in. Deleting can not be undone, so `SpaceFreed` has no `Undo` (`[KEEP]` in
a rollback report).

Each part is read on its own: a trend file that can not be written or space users that can not
be measured become a finding (`could not update the trend file: ...`); the run stays green.

### Which drives

Every local fixed drive Windows reports (`Win32_LogicalDisk`, `DriveType` 3) with a drive
letter: internal disks and most USB hard disks. USB sticks, card readers, CD drives, network
drives and volumes without a letter (EFI, recovery) are not watched. `-ExcludeDrives` leaves out
drives that are meant to be full, e.g. a backup disk.

### Limits per drive

A drive is low when its free space is below the larger of two limits: `-MinFreeGB` (10 GB) and
`-MinFreePercent` (5 %) of its size. So a small drive is judged by GB, a big one by percent: a
4 TB disk is low below 200 GB free. For the system drive `-SystemMinFreeGB` (20 GB) counts when
it is larger than `-MinFreeGB`.

### Trend

Every run adds the free space of every drive to `history.json` in the data folder (samples of
the last 14 days, written under a temporary name and renamed, so a power loss never leaves half a
file). The trend compares the oldest sample of the last 7 days with now. A drive that lost at
least 1 GB over at least a day, and at that rate is full within `-FullWithinDays` days, is
reported - typically a program writing a growing log file, a sync folder, or crash dumps piling
up. A cleanup in between lowers the rate, as it should. The key of a drive is its letter plus the
volume serial number, so a new disk under the same letter starts a new trend. A broken trend file
is started afresh.

### Space users

Only when the system drive is low (walking the folders takes time), DiskSpaceWatch measures:

| Name | Where |
|---|---|
| Recycle Bin | `C:\$Recycle.Bin` (all users) |
| Windows.old | `C:\Windows.old` (left over after a Windows upgrade; Windows removes it after 10 days) |
| Windows Update downloads | `C:\Windows\SoftwareDistribution\Download` |
| Delivery Optimization cache | `C:\Windows\ServiceProfiles\NetworkService\...\DeliveryOptimization\Cache` |
| temporary files | `C:\Windows\Temp`, the temp folder of `SYSTEM` and of every user profile |
| memory dumps | `C:\Windows\MEMORY.DMP`, `C:\Windows\Minidump` |
| hibernation file | `C:\hiberfil.sys` |

The sizes go to the summary; those over 1 GB are named in a finding. *Settings > System >
Storage > Temporary files* (or `cleanmgr` as administrator) removes most of them;
`powercfg /hibernate off` removes the hibernation file (and Fast Startup with it).

## Findings and repairs

A finding stays as long as the problem is there, so it is in the event log on every run, but
sent as a push message only once (and again when the set of findings changes). The texts name
the limit, never the measured free space, for that reason. Examples:

```text
drive C: (System) has less than 20 GB free - Windows updates and programs may fail
drive D: (Data) is more than 95 % full
drive E: has less than 10 GB free
drive C: (System) fills up within 7 days at the rate of the last days
known space users on drive C: (more than 1 GB each): hibernation file, Recycle Bin, Windows.old
could not update the trend file: <reason>
```

Repairs are sent on every run they happen:

```text
deleted temporary files older than 7 days on C: (freed 5.0 GB)
emptied the Delivery Optimization cache on C: (freed 2.0 GB)
```

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-EnableCleanup` | | Allow the permanent cleanup (old temporary files, Delivery Optimization cache) when the system drive is low. Off by default. Stored in the task by `-Install`. |
| `-NoRepair` | | Delete nothing, also with `-EnableCleanup` (wins). The trend file is still written. |
| `-MinFreeGB` | `10` | A drive is low with less than this many GB free (1-10000). |
| `-MinFreePercent` | `5` | A drive is also low with less than this share free (1-50). |
| `-SystemMinFreeGB` | `20` | The system drive is low with less than this many GB free (1-10000). |
| `-FullWithinDays` | `7` | Report a drive that is full within this many days at the recent rate (1-90). |
| `-ExcludeDrives` | | Drive letters not to watch, e.g. `E:` or `D:,E:`. |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | On a failure keep every change (for debugging). |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task; stores `-EnableCleanup` or `-NoRepair`, the limits, `-ExcludeDrives`, `-KeepDays` and `-NotifyUrl` in the task. |
| `-Uninstall` | | Remove the scheduled task (logs stay). |
| `-IntervalMinutes` | `60` | Install only: how often the task runs (15-1440). It also runs 2 minutes after every start. |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST on a repair or when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\DiskSpaceWatch` | Installed script, logs, status files, trend file. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings and cleanups that did not help do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin, no watched drive). |
| `30` | The run failed after the cleanup (nothing to undo). |
| `20`-`45` | Otherwise only from `-Install` / `-Uninstall` (see [PCWatch.Core](../../modules/PCWatch.Core/)). |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x0001` | `RunningOnWindows` | Preflight check |
| 1 | `0x0002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x0004` | `DrivesFound` | Preflight check |
| 3 | `0x0008` | `SpaceFreed` | Execute task (repair) |
| 4 | `0x0010` | `StatusCollected` | Execute task (read-only) |
| 5-13 | `0x0020`-`0x2000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x001F`.

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `history.json` | Free space samples of every drive of the last 14 days (the trend) |
| `logs\<date>.log` | Transcript of every run, including the summary above |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-DiskSpaceWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `DiskSpaceWatch`:

| ID | Level | When |
|---|---|---|
| `1001` | Warning | Space was freed. |
| `1002` | Error | The run failed. |
| `1003` | Warning | There are findings (every run, while the problem is there). |

With `-NotifyUrl`, a plain-text POST is sent on every cleanup, when the findings change and when
a failure starts or ends. A run without findings after a run with findings sends `Disk space OK`.

## Limits

- Sizes are what Windows reports: GB here means 1024^3 bytes, as in Explorer.
- Folder sizes count the files of the folder, not the space they take on disk; compressed or
  sparse files count with their full size.
- Files of other users that are in use, and files the `SYSTEM` account may not read, are
  skipped by the cleanup and left out of the sizes.
- The trend needs a day of samples; a drive that fills up within hours is only reported once it
  is low.
- `Delete-DeliveryOptimizationCache` exists from Windows 10 1803 on; on older systems that
  cleanup only prints a warning.
- Times are UTC.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails). `-Uninstall` removes the scheduled task; delete
`%ProgramData%\PCWatch\DiskSpaceWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-DiskSpaceWatch.Tests.ps1`](tests/Invoke-DiskSpaceWatch.Tests.ps1) (Pester 5) runs
against a fake PC: the drives come from [`tests/fixtures`](tests/fixtures/) (healthy, a full
system drive with full data and backup drives), folder sizes and deletable old temp files are a
hashtable, and deleting them or emptying the cache lowers those sizes and raises the free space.
The trend file is real JSON in Pester's `$TestDrive`, seeded from the fixtures (a drive filling
up, a broken file). Windows/admin checks, event log and notifications are mocked, so the tests
run on Linux too. They cover the limits (GB, percent, system drive), the trend math and file,
the space users, the cleanup (helping, not helping enough, partly failing), `-NoRepair`,
`-ExcludeDrives` and the notify behaviour.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/DiskSpaceWatch -Output Detailed
```
