# SleepWatch

Finds out whether PC sleep makes scheduled Acronis backups fail, and can fix the settings
that cause it. It compares the Windows power events (sleep, wake, connected standby) with
the start of every Acronis backup run in the last days, reads the settings that put the PC
to sleep and explains the result in plain words. Without `-Repair` nothing is changed.

## Run

Double-click `scripts\SleepWatch\Start-SleepWatch.cmd` in the extracted folder. It lets
Windows run the script for this window only and keeps the window open at the end.

Or from PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\SleepWatch\Invoke-SleepWatch.ps1
```

`-Days` sets how much history to read (1-30, default 10).

| Switch | Effect |
|---|---|
| `-Json` | Print one JSON object instead of the screen. Implies `-Yes`. |
| `-PreflightOnly` | Run only the read-only Preflight checks; no repair runs. |
| `-WhatIf` | Same as `-PreflightOnly`: changes nothing. |
| `-NoRollback` | If a repair fails, keep its changes instead of setting them back (for debugging). |
| `-NoOpen` | Do not open the folder of the new report in the Explorer. |

## What you get

- A verdict (HEALTHY, ATTENTION, PROBLEM) and numbered findings with what to do.
- A table: how many backups were started while the PC slept, within 5 minutes after it woke,
  were cut off by sleep, started in connected standby, within 5 minutes after standby, or
  while the PC was awake, each split into ok and failed. Failed includes interrupted runs;
  runs whose end is unknown are left out.
- How much of the time the PC slept and stood by. This matters: a PC that is in connected
  standby most of the time has almost every backup start inside it, so the overlap alone
  proves nothing, and SleepWatch says so.
- The settings: "Sleep after" on mains power and, per physical network adapter in use,
  whether Windows may switch it off to save power.
- The Explorer opens with the new report selected (switch off with `-NoOpen`). The report is
  in `%LOCALAPPDATA%\SleepWatch`, a new file per run. It holds fixed labels and counts only:
  no timestamps, adapter names or paths.

The verdict "Confirmed" needs at least 2 failed backups, at least half of them linked to
sleep (or, separately, to connected standby), and no successful backup linked to it. For
standby the share of failures must also be at least 30 points above the share of time the PC
spent in standby, otherwise the overlap could be chance. "Ruled out" needs at least 3 failed
backups and none linked to sleep.

## Repair (optional)

Double-click `Start-SleepWatch-Repair.cmd`. It asks for administrator rights, shows a plan and
asks `Do this now? (y/n)`. Only what the diagnosis found is planned:

- Set "Sleep after" on mains power to Never. The battery setting stays as it is.
- Stop Windows from switching off the network adapters to save power. The network may drop
  for a moment.

Each step is checked afterwards. If one fails, every change of this run is set back and the
exit code is 30 (35 if setting back also failed). `-Yes` skips the question, `-NoRollback`
keeps the changes of a failed run for debugging. If you want sleep back later, set "Sleep
after" in Windows settings (System > Power) and the adapter's power management in the device
manager.

## Exit codes

0 nothing found, 10 not Windows, 30 repair failed, 40 problems or hints to review.

## Privacy

Everything is read locally. Times are only compared in memory and never leave the script.
