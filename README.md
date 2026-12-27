# PowerShell-Library

A small collection of PowerShell scripts for looking after Windows PCs from afar: each one
watches one part of the system, repairs what can be repaired safely and reversibly, and
reports the rest. Every script lives in its own folder under [`scripts/`](scripts/) with its
own README and Pester tests; what they share is the module
[`modules/PCWatch.Core`](modules/PCWatch.Core/).

| Script | What it does |
|---|---|
| [AcronisLogWatch](scripts/AcronisLogWatch/) | On-demand, read-only check of the local Acronis True Image logs: every backup run classified, day-by-day timeline, success bar, most frequent error codes with their meaning and one verdict. |
| [AdGroupMembers](scripts/AdGroupMembers/) | On-demand, read-only list of the members of an Active Directory group, nested groups included: type, disabled accounts and the way each member got in. Optional CSV. Needs the ActiveDirectory module (RSAT). |
| [AudioWatch](scripts/AudioWatch/) | Scheduled task that reports no sound: audio services, missing or broken sound drivers, no active speakers or headphones, muted or almost silent default device. Starts stopped audio services and sets disabled ones back to Automatic. |
| [BackupDoctor](scripts/BackupDoctor/) | Start here for backup problems: one guided, read-only run that combines AcronisLogWatch and BackupWatch and explains in plain words what is wrong and what to do. Double-click launcher. |
| [BackupWatch](scripts/BackupWatch/) | On-demand, read-only Acronis and SMB diagnostics with live checks and a redacted JSON report. |
| [BrowserWatch](scripts/BrowserWatch/) | Scheduled task that reports new extensions, notification permissions, homepage, search engine and policy changes in Chrome and Edge of every user. Changes nothing. |
| [DeepScan](scripts/DeepScan/) | On-demand, read-only intensive scan that lists every problem of a Windows PC: event log errors, disks and SMART, system integrity (DISM/SFC), devices, services, boot time, memory, updates, security settings, battery, update failures, persistence, hardening, recovery, router and network quality, clock, proxy and hosts file, hardware errors, backup, smart cards without a driver, and the network analysis of NetDoctor. Log file, Explorer opens on it. Double-click launcher asks for administrator rights. |
| [DiskSpaceWatch](scripts/DiskSpaceWatch/) | Scheduled task that reports drives that are (almost) full or fill up within days, and what takes the space on a full system drive. Only reports by default; with `-EnableCleanup` it deletes temporary files older than 7 days and the Delivery Optimization cache when the system drive is low. |
| [ElsterAuthDoctor](scripts/ElsterAuthDoctor/) | On-demand, read-only check whether the ElsterAuthenticator is installed cleanly: installed once, files and signature, leftovers of earlier versions, running copy, local port, smart card service, and errors in its log. The log is anonymised before anything is shown or written. Double-click launcher. |
| [NetDoctor](scripts/NetDoctor/) | On-demand, read-only analysis why the internet did not work: outages of the last days from the event logs with a cause each (Wi-Fi drop, DHCP, sleep, restart, lost link), DNS time-outs, a live test of every layer, a log file and the Explorer opened on it. Double-click launcher. |
| [NetWatch](scripts/NetWatch/) | Scheduled task that reports a lost network or internet connection (adapter, address, router, DNS, internet) and redirections (DNS servers set by hand, hosts file, proxy). Renews a missing DHCP address and clears the DNS cache when that helps. |
| [RebootWatch](scripts/RebootWatch/) | Scheduled task that reports bluescreens, unexpected shutdowns, a PC not restarted for weeks (Fast Startup) and restarts programs wait for. Changes nothing. |
| [SleepWatch](scripts/SleepWatch/) | On-demand check whether PC sleep, wake or connected standby makes Acronis backups fail, by comparing power events with the backup runs; optional undoable repair of the sleep settings. Double-click launchers. |
| [SpoolerWatch](scripts/SpoolerWatch/) | Scheduled task that keeps the print spooler running: restarts a stopped or hung spooler, clears stuck print jobs, logs, writes to the event log and can send a push message. |
| [TimeWatch](scripts/TimeWatch/) | Scheduled task that reports a wrong clock (compared with a time server), Windows Time disabled or switched off, the weekly time sync task disabled, another time zone and big clock corrections (empty mainboard battery). Sets disabled Windows Time back to Manual and lets it set a wrong clock. |
| [UpdateWatch](scripts/UpdateWatch/) | Scheduled task that reports when Windows Update stops working: no update for weeks, failed or long-pending updates, overdue restart, pause and blocking policies. Sets disabled update services back to their default start type. |

| Module | What it does |
|---|---|
| [PCWatch.Core](modules/PCWatch.Core/) | Shared engine of the scripts: state bitmask, Preflight/Prepare/Execute/Post with rollback, report, status files, event log, notifications, housekeeping, scheduled-task installer, anonymising text. |

## Conventions

All scripts follow the same pattern (implemented once in PCWatch.Core), so they read and
behave alike:

- **One shared state bitmask** (`[Flags()] enum State`), one bit per check and task, only ever
  appended. The report and `-Json` output show the mask.
- **Preflight -> Prepare -> Execute -> Post.** Preflight checks are read-only; Prepare and
  Execute run tasks in order and stop at the first error; Post checks always run.
- **Rollback.** After a failure every task that ran is undone, newest first. Destructive
  steps move things to a backup that `Undo` restores and `Commit` cleans up.
- **Fixed exit codes:** `0` OK, `10` Preflight, `20` Prepare, `30` Execute, `40` Post,
  `+5` when the rollback was incomplete.
- **Switches everywhere:** `-PreflightOnly`, `-WhatIf`, `-Json`, `-NoRollback`.
- **Logic separate from I/O**, so the tests mock every system access and run on any OS.
- **Repair only what is safe and reversible**; everything else is reported, not changed.
- **Installed as its own scheduled task** (SYSTEM) with its data in
  `%ProgramData%\PCWatch\<Script>`, a folder only SYSTEM and Administrators can change.
- Windows PowerShell 5.1 and PowerShell 7; ASCII-only source files.

## Releases

Download the PowerShell-Library ZIP and its matching .sha256 file from
GitHub Releases. Compare the digest with Get-FileHash -Algorithm SHA256,
then extract the entire folder to a short local path. Keep scripts and
modules together. Read the selected script's README before running it.
Extracting the bundle installs nothing.

VERSION tracks the bundle independently of individual components.
MANIFEST.json in the ZIP lists versions and SHA-256 digests of the payload.
For a local build run `python tools/release.py` from a Git checkout with
Python 3.10+ and Git. Output goes to dist. See AGENTS.md for bump rules.
Pull requests build a preview. After the Windows tests pass, pushes
to main with a new VERSION publish the ZIP and checksum as a GitHub Release.

## Tests and CI

The workflow [`.github/workflows/powershell.yml`](.github/workflows/powershell.yml) runs on
every push and pull request that touches a script:

- **Static checks:** ASCII-only sources, valid module manifests and **PSScriptAnalyzer** with [`PSScriptAnalyzerSettings.psd1`](PSScriptAnalyzerSettings.psd1)
  (every excluded rule is explained there),
- **Pester 5** on Windows PowerShell 5.1 and on PowerShell 7 (both on Windows). Static checks and Pester run as parallel jobs, so four jobs in all; publishing waits for every one of them.

### Test tools are pinned and cached

The tool versions are pinned in [`tools/test-tools.psd1`](tools/test-tools.psd1).
[`tools/Install-TestTools.ps1`](tools/Install-TestTools.ps1) saves exactly those versions
into `.tools/Modules` (git-ignored) and only downloads what is missing there. CI caches
`.tools` with the hash of the pin file as key, so the modules are downloaded once per OS and shell
and then restored from the cache (3 seconds); installing them on every run took over 3 minutes on
Windows PowerShell 5.1. To update a tool, change its version in the pin file - the next run
fills a new cache.

Run the same locally (the first run downloads, later runs reuse `.tools`):

```powershell
. ./tools/Install-TestTools.ps1          # dot-source: puts .tools/Modules on PSModulePath
Invoke-ScriptAnalyzer -Path scripts -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-ScriptAnalyzer -Path modules -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path modules, scripts -Output Detailed
```

## Contributing a script

1. New folder `scripts/<Name>/` with `Invoke-<Name>.ps1`, `README.md` and
   `tests/Invoke-<Name>.Tests.ps1`. The script loads PCWatch.Core and only holds its own
   states, checks and tasks ([how](modules/PCWatch.Core/README.md#how-a-script-uses-it);
   SpoolerWatch is the complete example).
2. `SPDX-License-Identifier: MIT` at the top of every source file.
3. No secrets, host names, IP addresses, user names or other personal data in code, docs,
   tests or sample output - this repository is public. Settings like notification URLs are
   parameters, never defaults.
4. Follow [the version rules](AGENTS.md). Add a line to the table above and an entry to [CHANGELOG.md](CHANGELOG.md).

## Disclaimer

These scripts are provided as is, without warranty of any kind (see [LICENSE](LICENSE)).
They change system settings and services on the machine they run on. Read a script's README,
try it with `-PreflightOnly` and `-WhatIf` first and use it at your own risk.

## License

[MIT](LICENSE)
