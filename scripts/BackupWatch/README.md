# BackupWatch

Read-only, on-demand Acronis True Image / SMB troubleshooting for Windows.
Run from a repository checkout with PCWatch.Core available. No scheduled task,
repairs, backup jobs, credential prompts or test files on the share.

## Run

If Windows refuses to load the script from a downloaded ZIP, either unblock the
extracted folder (`Get-ChildItem -Recurse | Unblock-File`) or allow scripts for this
window only: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.
`-Share` takes the share name (`backup`); a full `\\server\share` for the same server is accepted
and shortened. A relative `-Report` path means: relative to the folder the window is in; `.json` is
added if missing. The path is shown after the run.
Starting without `-Server`, `-Share` and `-IPv4` fails the target check (exit 10).

Use Windows PowerShell 5.1 or PowerShell 7 on the affected PC. Elevation can
improve event log coverage. Use only a trusted destination. Supply the DNS name,
one share name and its known IPv4 address locally.

```powershell
$target = @{
    Server = Read-Host 'DNS name'
    Share  = Read-Host 'Share only'
    IPv4   = Read-Host 'Expected IPv4'
}
$out = Join-Path $env:LOCALAPPDATA ('BackupWatch-' + [guid]::NewGuid() + '.json')
.\scripts\BackupWatch\Invoke-BackupWatch.ps1 @target -Report $out
$out
```

For intermittent failures add `-Samples 10 -IntervalSeconds 30` before the job.
The interval is a pause between probes, not a deadline. Probes may warm DNS
and SMB caches or wake a NAS. Run again after the backup for fresh history.
Use `-Days 10` (default), `-Json` for stdout, or `-PreflightOnly` / `-WhatIf`
to check inputs and OS only. No tasks to undo with `-NoRollback`.

## Read the results

- PASS / FAIL show observed outcomes. WARN calls for review, INFO gives
  context, SKIP means unavailable or inapplicable. The right column is a
  count. Exit 10 means preflight failed, 40 means review the findings or
  report destination, 0 means no blocking findings in the checks performed.
  Mask bits are Windows 1, target syntax 2, live checks 4, history 8.
- Name lookup uses the OS resolver. Compare each returned address with the
  independent IPv4 port check. Missing AAAA alone is fine. A responding port
  cannot establish write access. Share metadata uses the current account and
  may establish a session. Only queried when the expected IPv4 is present.
- Windows events are captured before probing. 30800 is name resolution,
  30804 disconnect, 30806/30808 recovery, 31001 authentication. Events
  are filtered by destination, except PC-wide service crashes and power changes.
- Local TrueImageHome Logs are filtered by last write time. D-0 means today.
  One daemon log counts as one run. Direct matches reference the share.
  Inferred matches rely on a single matching worker starting within the run's
  first two minutes. Concurrent jobs may distort attribution. Terminal codes
  reflect observed log formats. Unknown formats may yield missing results.
  Name errors within five seconds either side of a path-failed run are paired
  once per run using PC local time. Overlap is not proof of cause.
- Sleep check: how many failed and how many completed runs overlap PC sleep (power
  events 42/506 until 107/507) or start within 5 minutes after waking. Counts only. Compare the
  two rows: failures near sleep with no completed run near sleep point to sleep as the cause.
- A completed run does not verify restorability. Check recovery separately.
  If only name resolution fails, compare with a separate IPv4 test job.
  For interrupted runs review shutdown timing. Investigate service crashes separately.

After a report was written, the Explorer opens with it selected (`-NoOpen` switches that off;
never with `-Json`).

## Privacy

The optional report requires a new absolute local JSON path. Existing files
are never replaced. Fixed labels and counts only, no raw logs, timestamps,
machine identifiers, credentials, exception text or paths. No transcript or
upload. Normal OS auditing and shell history are outside this script.
