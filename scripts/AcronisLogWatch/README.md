# AcronisLogWatch

Read-only, on-demand check of the local Acronis True Image logs. It answers one question:
how have my backups been doing? Nothing is changed, repaired or uploaded.

## Run

Windows PowerShell 5.1 or PowerShell 7 on the PC that runs Acronis. If Windows refuses a
script from a downloaded ZIP, use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
for this window.

```powershell
.\scripts\AcronisLogWatch\Invoke-AcronisLogWatch.ps1
.\scripts\AcronisLogWatch\Invoke-AcronisLogWatch.ps1 -Days 30 -StaleDays 2 -Report "$env:LOCALAPPDATA\AcronisLogWatch-1.json"
```

`-LogRoot` points to another log folder (default `%ProgramData%\Acronis\TrueImageHome\Logs`),
`-Json` prints JSON instead of the screen, `-PreflightOnly` / `-WhatIf` only check that the
folder exists. `-NoRollback` has no effect: the script changes nothing, so there is nothing to
roll back.

## What you see

- **Verdict:** HEALTHY, ATTENTION (warnings) or PROBLEM (failures).
- **Success bar** of finished runs: completed, failed, interrupted; runs without a final
  result count as unconfirmed and stay out of the percentage.
- **Timeline** with one symbol per run and day (`+` completed, `x` failed, `!` interrupted,
  `?` unconfirmed). D-0 is today.
- **Error codes** (`0x8...` results and Windows error numbers) with counts and a short
  meaning for the common network and permission errors.
- **Findings:** last completed run older than `-StaleDays`, failures in a row, low success
  rate, a run far slower than the median, error and warning lines in the other log folders.

One daemon log (`ti_demon_*.log`) counts as one run. The log formats are observed, not
documented by Acronis: an unknown format shows up as unconfirmed, never as success. A
completed run does not prove that a restore works; test that separately.

Exit codes: 0 healthy, 10 log folder missing, 40 review the findings. Mask bits: log folder
1, runs found 2, recent success 4, no failed or interrupted runs 8.

After a report was written, the Explorer opens with it selected (`-NoOpen` switches that off;
never with `-Json`).

## Privacy

Console and the optional report hold fixed labels, relative days and counts only: no paths,
computer or share names, timestamps or raw log text. The report needs a new absolute `.json`
path; an existing file is never replaced.
