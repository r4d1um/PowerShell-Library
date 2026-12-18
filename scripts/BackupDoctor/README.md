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

## What you get

- A verdict (HEALTHY, ATTENTION, PROBLEM) and a numbered diagnosis in plain words, each item
  with what to do: NAS asleep or unreachable, name lookup failing while the address works,
  wrong or changed address, wrong sign-in data, full destination, PC asleep during the
  backup, stopped Acronis services, no recent successful backup.
- A report in `%LOCALAPPDATA%\BackupDoctor`, a new file per run. It holds fixed labels,
  counts and the diagnosis only: no names, addresses, paths or timestamps. The file is
  yours; send it to whoever helps you.

If Acronis uses an IP address as destination there is no name to check; enter the share
and the IP and the doctor tests the connection and share only.

Exit codes: 0 nothing found, 10 preflight failed (not Windows, or a script is missing), 40
problems or hints to review. `-Json` prints the whole result as JSON.
