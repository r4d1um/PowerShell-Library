# BackupDoctor

One guided, read-only run that finds out why Acronis backups to a network share fail. It
runs [AcronisLogWatch](../AcronisLogWatch/) and [BackupWatch](../BackupWatch/), finds the
backup target in the Acronis logs for you and turns both results into a short diagnosis with
numbered next steps. Nothing is installed, repaired or uploaded.

## Run

Easiest: double-click `scripts\BackupDoctor\Start-BackupDoctor.cmd` in the extracted folder.
It lets Windows run the scripts for this window only and keeps the window open at the end.
Keep the whole folder tree together; the doctor starts the two other scripts from it.

Or from PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\BackupDoctor\Invoke-BackupDoctor.ps1
```

You are asked two things: which backup target (the Acronis logs list the ones they know) and
the NAS IP address (Enter takes what the name resolves to; typing the real address is better,
because then a wrong name lookup shows up). `-Server`, `-Share` and `-IPv4` skip the questions;
`-Yes` asks nothing. A run takes about `-Samples` times `-IntervalSeconds` seconds (default 3 x 20).

| Switch | Effect |
|---|---|
| `-Json` | Print one JSON object instead of the screen. |
| `-PreflightOnly` | Run only the read-only Preflight checks; nothing else runs. |
| `-WhatIf` | Same as `-PreflightOnly`: changes nothing. |
| `-NoRollback` | If a repair fails, keep its changes instead of setting them back (for debugging). |
| `-NoOpen` | Do not open the Explorer on the report. |

## What you get

- A verdict (HEALTHY, ATTENTION, PROBLEM) and a numbered diagnosis in plain words, each item
  with what to do: NAS asleep or unreachable, name lookup failing while the address works,
  wrong or changed address, wrong sign-in data, full destination, PC asleep during the
  backup, stopped Acronis services, no recent successful backup.
- The Explorer opens with the new report selected (switch off with `-NoOpen`).
- A report in `%LOCALAPPDATA%\BackupDoctor`, a new file per run. It holds fixed labels,
  counts and the diagnosis only: no names, addresses, paths or timestamps. The file is
  yours; send it to whoever helps you.

## Repair (optional)

If the doctor finds that "Acronis Managed Machine Service Mini" has stopped (for example
after crashing), double-click `Start-BackupDoctor-Repair.cmd`. It asks for administrator
rights, shows a plan and asks `Do this now? (y/n)`. It then starts the service and tells
Windows to restart it after a crash (three tries, one minute apart). If a step fails, both
are undone and the exit code is 30. Without `-Repair` nothing on the PC is changed.

The report and screen also show the state of the two Acronis services, the crash signature
of `mms_mini.exe` (version, module, exception code, offset) and, from BackupWatch, how many
failed and completed runs started while the PC slept or within 5 minutes after it woke up.

If Acronis uses an IP address as destination there is no name to check; enter the share
and the IP and the doctor tests the connection and share only.

Exit codes: 0 nothing found, 10 preflight failed (not Windows, or a script is missing), 40
problems or hints to review. `-Json` prints the whole result as JSON.
