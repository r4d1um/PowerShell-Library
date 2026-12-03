# BrowserWatch

Tells you when the browsers on a PC you look after from afar change in ways that are typical
for adware and scams.

`Invoke-BrowserWatch.ps1` runs every hour as a scheduled task. It reads the Chrome and Edge
profiles of **every user** on the PC and the machine-wide browser policies, compares them with
the state you accepted (the *baseline*) and reports every difference:

| What | Why it matters |
|---|---|
| Extensions (added, removed, enabled/disabled, installed by other software or by policy) | Adware and "coupon" or "search" extensions are the most common browser hijack |
| Sites allowed to send notifications | Fake "virus found" or "you won" pop-ups come through notification permissions |
| Homepage and startup pages | Changed by hijackers to their own page |
| Default search engine | Changed to a search page that earns money from the user's searches |
| Browser policies under `HKLM\SOFTWARE\Policies\Google\Chrome` and `...\Microsoft\Edge` | Software uses them to force extensions, homepage or search engine and to stop the user from changing them back |

**BrowserWatch changes nothing.** It only reports. Removing an extension or a notification
permission is up to you (with the user, or remotely), because only a person can tell a wanted
extension from an unwanted one.

> **Disclaimer:** BrowserWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It reads browser settings of every user on the PC and puts extension names and site
> addresses into the log, the event log and - if you set it up - a push message. Use it only
> on PCs you look after with the users' knowledge, and at your own risk.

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

- Windows 10 or later with Chrome and/or Edge (any Chromium version that keeps its settings in
  `Preferences` / `Secure Preferences` JSON files).
- Windows PowerShell 5.1 (built in) or PowerShell 7.
- Administrator rights for manual runs, `-Install` and `-Uninstall`; the scheduled task runs
  as `SYSTEM`, which can read every user's profile.
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\BrowserWatch` and `modules\PCWatch.Core` folders to the PC,
keeping that layout (or simply the whole repository). On the PC, open **PowerShell as
administrator** in the `scripts\BrowserWatch` folder:

```powershell
# 1. First run: creates the baseline and lists what already looks suspicious
.\Invoke-BrowserWatch.ps1

# 2. Look at the report, remove what should not be there, then accept the current state
.\Invoke-BrowserWatch.ps1 -AcceptCurrent

# 3. Install as a scheduled task (every 60 min and at startup), with push messages
.\Invoke-BrowserWatch.ps1 -Install -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-BrowserWatch.ps1`.

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `BrowserProfilesFound` (optional) | at least one Chrome or Edge profile; only a warning |
| Prepare | `DataDirReady`, `DataDirWritable` | data folder exists and is writable |
| Execute | `InventoryCollected` | reads every profile (`Default`, `Profile N`) of every user and the policies; read-only |
| Execute | `ChangesCompared` | compares with `baseline.json`; every difference becomes a finding |
| Execute | `BaselineSaved` | writes `baseline.json` - only on the first run or with `-AcceptCurrent` |
| Post | `BaselinePresent` | the baseline exists and can be read |

The only file BrowserWatch writes besides its logs is `baseline.json`. It is written under a
temporary name and then renamed; with `-AcceptCurrent` the old baseline is kept as
`baseline.json.bak` until the run is green and restored when it is not.

Profiles are found below each user folder listed in the registry (`ProfileList`, real users
only):

| Browser | Profiles |
|---|---|
| Chrome | `<user>\AppData\Local\Google\Chrome\User Data\Default` and `...\Profile N` |
| Edge | `<user>\AppData\Local\Microsoft\Edge\User Data\Default` and `...\Profile N` |

The guest and system profiles are skipped. A profile is named `<Browser> <user>/<profile
folder>` in the findings, e.g. `Chrome ops/Default`.

## Findings

A finding stays until the change is undone or accepted with `-AcceptCurrent`, so it is in the
event log on every run, but sent as a push message only once (and again when the set of
findings changes). Examples:

```text
baseline created: 3 browser profile(s), 7 extension(s), 1 notification permission(s), 0 browser policy value(s)
found notification permission in Edge ops/Default: https://prize-winner.example
new extension in Chrome ops/Default: Search Toolbar (gggg...) [enabled, installed by other software]
homepage changed in Chrome ops/Default: https://start.example.org/ -> https://hijack.example.net/
default search engine changed in Edge ops/Default: default -> Quick Search (https://search.example.net/?q={searchTerms})
new browser policy in machine policy: Chrome: ExtensionInstallForcelist\1 [gggg...;https://update.example.net]
new browser profile: Chrome ops/Profile 1
could not read Edge ops/Default: <reason>
```

- **First run:** one summary line plus everything that is suspicious on its own: extensions not
  installed by a user from the browser, every site allowed to send notifications, every
  browser policy.
- **New profile:** one line plus its suspicious items, not every setting of it.
- **Profile that can not be read** (e.g. a damaged file): reported as such; its items are not
  reported as removed.
- At most 25 findings per run; the rest is counted (`... and N more`) and the full list is in
  the run's log.

Extension values show whether the extension is enabled and where it came from:

| Source | Meaning | Suspicious |
|---|---|---|
| `from the store` | installed by a user from the Chrome Web Store | no |
| `installed by a user` | installed by a user (Edge Add-ons, or a file dragged into the browser) | no |
| `installed by other software` | registered by a program through the registry or a preferences file | yes |
| `unpacked (developer mode)` | loaded from a folder in developer mode | yes |
| `forced by policy` | installed by a browser policy | yes |
| `loaded from the command line` | started with `--load-extension` | yes |

Extensions built into the browser are not listed. Version updates of an extension are not
reported.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-AcceptCurrent` | | The current state becomes the new baseline; clears the findings. |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run; writes nothing. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | On a failure keep the written baseline (debugging). |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task. |
| `-Uninstall` | | Remove the scheduled task (logs and baseline stay). |
| `-IntervalMinutes` | `60` | Install only: how often the task runs. |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\BrowserWatch` | Installed script, logs, status files, baseline. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin). |
| `20` | Prepare failed (data folder). |
| `30` | An Execute task failed (e.g. baseline not writable) - rolled back. |
| `40` | Post check failed (baseline missing) - rolled back. |
| `25` / `35` / `45` | As above, but the rollback could not undo everything. |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x00001` | `RunningOnWindows` | Preflight check |
| 1 | `0x00002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x00004` | `BrowserProfilesFound` | Preflight check (optional) |
| 3 | `0x00008` | `DataDirReady` | Prepare task |
| 4 | `0x00010` | `DataDirWritable` | Prepare check |
| 5 | `0x00020` | `InventoryCollected` | Execute task |
| 6 | `0x00040` | `ChangesCompared` | Execute task |
| 7 | `0x00080` | `BaselineSaved` | Execute task |
| 8 | `0x00100` | `BaselinePresent` | Post check |
| 9-17 | `0x00200`-`0x20000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x001FF` (`0x001FB` when no browser profile was found).

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `baseline.json` | Accepted state: one entry per extension, notification permission, homepage, startup, search engine and policy value |
| `logs\<date>.log` | Transcript of every run, including the full inventory |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-BrowserWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `BrowserWatch`:

| ID | Level | When |
|---|---|---|
| `1003` | Warning | There are findings (every run, until accepted). |
| `1002` | Error | The run failed. |

With `-NotifyUrl`, a plain-text POST is sent when the findings change and when a failure starts
or ends. A run without findings after a run with findings sends `Browsers unchanged`.

## Limits

- Only Chromium browsers that are installed per user in the default folders (Chrome, Edge).
  Firefox, Opera, Brave and portable browsers are not read.
- The default search engine is only seen when it is stored in `Preferences`
  (`default_search_provider_data`); newer browser versions may keep it only in their
  `Web Data` database, then it shows as `default`.
- Policies are read from `HKLM` only, not from each user's `HKCU`.
- Notification permissions granted by enterprise policy or browser sync before the first
  local start may only show up after the browser was opened once.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails) and keeps the baseline. `-Uninstall` removes the
scheduled task; delete `%ProgramData%\PCWatch\BrowserWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-BrowserWatch.Tests.ps1`](tests/Invoke-BrowserWatch.Tests.ps1) (Pester 5) runs
against fake Chrome and Edge profiles in [`tests/fixtures`](tests/fixtures/) - two made-up
users (`ops`, `guest`) with extensions from the store, from other software and built-in ones,
an extension whose name comes from its `_locales` folder, allowed and blocked notification
sites, a custom homepage, startup pages and search engine, keys that differ only in case, and
guest/system folders that must be skipped. Tests that change a profile work on a copy in
`TestDrive`. Policies, Windows/admin checks, event log and notifications are mocked, so the
tests run on Linux too.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/BrowserWatch -Output Detailed
```

Chromium JSON can contain keys that differ only in case; `ConvertFrom-Json` on Windows
PowerShell 5.1 fails on those, so BrowserWatch reads browser files with the .NET
`JavaScriptSerializer` on 5.1 and `ConvertFrom-Json -AsHashtable` on PowerShell 7.
