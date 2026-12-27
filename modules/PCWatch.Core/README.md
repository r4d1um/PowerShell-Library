# PCWatch.Core

The shared module behind every PCWatch script in this repository. A script only describes
**what** it checks and repairs (its states, checks and tasks); PCWatch.Core does the rest:

| Part | What it does |
|---|---|
| Engine | Shared state bitmask, Preflight -> Prepare -> Execute -> Post, commit or rollback, exit codes |
| Report | Coloured `[ OK ]` / `[FAIL]` / `[WARN]` / `[ERR ]` / `[ -- ]` tables, rollback table, banner |
| Logging | Transcript per day, one JSON status line per run, `last.json` (temp file + rename) |
| Event log | Application log, source = script name, IDs 1001 / 1002 / 1003 |
| Notifications | HTTP POST (e.g. ntfy) only on repairs, new or changed findings and status changes |
| Housekeeping | Deletes logs (and e.g. quarantine folders) older than `-KeepDays` |
| Findings | One finding shape (`New-PCWatchFinding`) with a stable id, and a collector registry with an isolating runner for diagnostic scripts |
| Installer | One scheduled task per script (SYSTEM), install folder locked to SYSTEM/Administrators, rollback |

Windows PowerShell 5.1 and PowerShell 7; ASCII-only source. No dependencies beyond what
ships with Windows.

## Contents

- [How a script uses it](#how-a-script-uses-it)
- [Checks and tasks](#checks-and-tasks)
- [The state enum](#the-state-enum)
- [Exit codes](#exit-codes)
- [Repairs and findings](#repairs-and-findings)
- [Status files, event log, notifications](#status-files-event-log-notifications)
- [Installer](#installer)
- [Functions](#functions)
- [Tests](#tests)
- [Findings and collectors](#findings-and-collectors)
- [Anonymising text](#anonymising-text)

## How a script uses it

```powershell
# 1. Load the module: next to the installed copy, or in the repository two folders up.
$coreManifest = @(
    (Join-Path $PSScriptRoot 'modules/PCWatch.Core/PCWatch.Core.psd1'),
    (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1')
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
Import-Module $coreManifest -Force

# 2. The script's own states (one bit each, append only).
[Flags()] enum State { None = 0; RunningOnWindows = 1; RunningAsAdmin = 2; ServiceFound = 4; ... }

# 3. Its checks and tasks.
function New-ScriptContext {
    $checks = @(Get-PCWatchBaseChecks ([State])) + @( ...own checks... )
    $tasks  = @( ...own tasks... )
    $ctx = New-PCWatchContext -StateType ([State]) -Checks $checks -Tasks $tasks
    $script:Repairs = $ctx.Repairs       # task blocks add what they fixed
    $ctx
}

# 4. Run it.
if ($MyInvocation.InvocationName -ne '.') {
    $ctx = New-ScriptContext     # or New-PCWatchInstallContext / New-PCWatchUninstallContext
    Invoke-PCWatchScript -Context $ctx -Name 'MyWatch' -Version $script:Version -Title 'what it guards' `
        -Mode Monitor -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'All OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
```

Pass `-WhatIf:$WhatIfPreference` explicitly: a module does not see the calling script's
preference variables. [SpoolerWatch](../../scripts/SpoolerWatch/Invoke-SpoolerWatch.ps1) is the
complete example.

## Checks and tasks

Checks and tasks are plain objects; the engine walks them.

| Field | Check | Task | Meaning |
|---|---|---|---|
| `State` | yes | yes | The script's enum value; the bit is set when the check passed / the task worked. |
| `Phase` | `Preflight`, `Prepare`, `Post` | `Prepare`, `Execute` | When it runs. |
| `Test` | yes | | Script block; true = passed. Never changes anything. |
| `Hint` | yes | | Shown when the check failed. |
| `Optional` | optional | | `$true`: only warns, does not block. |
| `Run` | | yes | Script block that does the work. |
| `Requires` | | optional | Mask (enum value or `[long]`) that must be set before `Run`. |
| `Verify` | | optional | Script block; false fails the task. |
| `Undo` | | optional | Reverts the change; idempotent, copes with a half-done `Run`. |
| `Commit` | | optional | Finalises after an all-green run (e.g. deletes a backup). |

Order of a run:

1. **Preflight** - all Preflight checks; every non-optional one must pass (exit 10).
2. **Prepare** - Prepare tasks in order, stop at the first error; then the Prepare checks.
   All Prepare tasks and checks must be set (exit 20).
3. **Execute** - Execute tasks in order, stop at the first error (exit 30); then the **Post**
   checks, always - also after a failed task, so the report shows the real end state.
   Every non-optional Post check must pass (exit 40).
4. **Commit** of every task that ran when all is green, otherwise **Rollback**: `Undo` of every
   task that ran, newest first, including the failed one. A task without `Undo` is reported
   as `[KEEP]`. A failed `Undo` does not stop the rollback but adds 5 to the exit code.

The script blocks keep the scope they were written in, so a script's own functions and
`$script:` variables work inside them, and Pester mocks of those functions apply.

## The state enum

The engine does not know the script's enum. The script passes its type as `-StateType`; the
engine computes with `[long]` masks and only uses the type to turn masks back into names.
Rules for the enum:

- One bit per check and per task, powers of two, **append only** - never renumber or reuse a
  bit, mask values end up in logs.
- Names say what is good (`ServiceRunning`, not `ServiceStopped`); bit set = good.
- Windows PowerShell 5.1 script enums are Int32 (at most 31 states). With more, the script
  needs PowerShell 7 and `enum State : long`; the engine handles both.
- Every script needs `RunningOnWindows` and `RunningAsAdmin` (for `Get-PCWatchBaseChecks`).
  To use the installer it also needs `ScheduledTasksAvailable`, `DataDirLocked`,
  `ScriptInstalled`, `EventSourceReady`, `TaskRegistered`, `TaskExists`, `TaskRunsCleanly`,
  `TaskRemoved` and `TaskGone`. The module throws with the missing names when one is absent.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green. |
| `10` | Preflight failed - nothing was changed. |
| `20` | Prepare failed - rolled back. |
| `30` | An Execute task failed - rolled back. |
| `40` | A Post check failed - rolled back. |
| `25` / `35` / `45` | As above, but at least one `Undo` failed. |

The mask is not an exit code (Linux cuts exit codes to 0-255); it is in the report, in the
`-Json` output and in every status line.

## Repairs and findings

The context has two lists that the task blocks fill:

- **`Repairs`** - what was fixed ("spooler restarted (Stopped)"). Every repair is logged as
  event 1001 and notified.
- **`Findings`** - what is only reported, not changed ("new browser extension: ..."). Logged as
  event 1003 on every run, but notified only when the set of findings changes, so an
  unchanged finding is not sent every few minutes.

## Status files, event log, notifications

After a monitor run (not with `-PreflightOnly` or `-WhatIf`), `Complete-PCWatchRun` writes:

| Path in the data folder | Content |
|---|---|
| `logs\<yyyy-MM-dd>.log` | Transcript of every run of that day (not with `-Json`). |
| `logs\status-<yyyy-MM-dd>.jsonl` | One JSON line per run. |
| `last.json` | The latest line, written to `last.json.tmp` first and then renamed. |

Fields of a status line (fields are only ever added, never renamed): `timeUtc`, `host`,
`script`, `version`, `exitCode`, `step`, `mask`, `states`, `repairs`, `findings`, `error`.
Dates in file names are UTC.

| Event ID | Level | When |
|---|---|---|
| `1001` | Warning | Something was repaired. |
| `1002` | Error | The run failed (step, exit code and reason in the text). |
| `1003` | Warning | Findings, nothing repaired. |

A healthy run writes no event. Events are only written when the source exists (`-Install`
registers it).

With a notify URL, a plain-text POST (header `Title: <Script> <PC name>`) is sent on every
repair, on a failure that starts or ends (exit code changed) and on new or changed findings.
A failed notification, event log or housekeeping step only prints a warning; it never
changes the exit code.

## Installer

`New-PCWatchInstallContext` returns a normal context, so the install runs through the same
engine with report and rollback:

| Step | State | What happens | Undo |
|---|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin`, `ScheduledTasksAvailable` | checks | |
| Prepare | `DataDirLocked` | Data folder (and a parent folder named `PCWatch`) owned by Administrators; only SYSTEM and Administrators may write, Users may read | none on purpose |
| Prepare | `ScriptInstalled` | Script -> `<DataDir>\<script file>`, this module -> `<DataDir>\modules\PCWatch.Core`; old copies kept as `.bak` | old copies restored |
| Prepare | `EventSourceReady` | Event source `<Name>` in the Application log | removed if this run created it |
| Execute | `TaskRegistered` | Scheduled task `<Name>`: SYSTEM, at startup (+2 min) and every `-IntervalMinutes`, max 5 min per run, never two at once | old task definition restored, or the task removed |
| Post | `TaskExists`, `TaskRunsCleanly` (optional) | Task exists; one test run ends with 0 | |

Each script carries its own copy of the module in its data folder, so updating one script
never changes another. The task runs
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <installed script> -DataDir <DataDir> <script arguments>`;
values are quoted when needed (`ConvertTo-PCWatchArgumentString`), a value with a double
quote is refused.

`New-PCWatchUninstallContext` removes the task (Undo re-registers it); logs, status files and
the installed copy stay.

**Why the lockdown:** the task runs the installed copy as SYSTEM. Under `C:\ProgramData`
normal users may create folders and would then own them - and could replace the script that
SYSTEM runs. The install therefore resets owner and permissions of the data folder (and of
the shared `PCWatch` folder above it) before it copies anything.

The install does not trust that step blindly. Every `icacls` call must succeed (an empty
folder has nothing to reset and is fine; a failed reset of existing content stops the install),
links are never followed, and afterwards the **whole code path** is checked: the data folder and
the `PCWatch` folder (owner, protected permissions), every file and folder below the data folder
(owner, nobody but SYSTEM and Administrators may write, no reparse points), every folder above it
(nobody else may rename or re-permission them) and, after the copy, the installed script and
module files against their source (SHA-256). If anything fails the install stops before the
scheduled task is registered or changed; old files and the old task stay as they were. A custom
`-DataDir` therefore has to sit below folders only Administrators control (for example
`C:\ProgramData\...`, not `C:\Users\<name>\...`).

## Functions

| Function | Purpose |
|---|---|
| `New-PCWatchContext` | Context from `-StateType`, `-Checks`, `-Tasks`. |
| `Get-PCWatchBaseChecks` | Preflight checks `RunningOnWindows` and `RunningAsAdmin`. |
| `Invoke-PCWatchRun` | Preflight -> Prepare -> Execute/Post -> Commit or Rollback; sets `ExitCode`. |
| `Invoke-PCWatchPreflight` / `-Prepare` / `-Execute` | The single steps (used by tests). |
| `Invoke-PCWatchScript` | Whole run with transcript, banner and `Complete-PCWatchRun`. |
| `Get-PCWatchRollbackStatus` | What the rollback of a run really did: `NotNeeded`, `Skipped`, `Complete` or `Incomplete`, with the steps that failed or were kept. |
| `Complete-PCWatchRun` | Status files, event log, notification, housekeeping. |
| `New-PCWatchRunRecord`, `Format-PCWatchMessage`, `Test-PCWatchShouldNotify` | Pure helpers behind it. |
| `Invoke-PCWatchHousekeeping` | Deletes old entries in the given subfolders. |
| `New-PCWatchInstallContext`, `New-PCWatchUninstallContext` | Installer contexts. |
| `ConvertTo-PCWatchArgumentString` | Command line for the scheduled task. |
| `Assert-PCWatchStateType` | Throws when an enum lacks required member names. |
| `Test-PCWatchWindows`, `Test-PCWatchAdmin`, `Write-PCWatchEvent`, `Send-PCWatchNotification` | System access. |
| `New-PCWatchAnonymizer`, `ConvertTo-PCWatchAnonymousText` | Personal data in a text -> placeholders, see [below](#anonymising-text). |

`Get-Help <function> -Full` shows the details after `Import-Module`.

## Tests

[`tests/PCWatch.Core.Tests.ps1`](tests/PCWatch.Core.Tests.ps1) (Pester 5) runs the engine
against fake checks and tasks with two test enums (Int32 and Int64, including a state above
bit 31), the status files in `TestDrive`, and the installer against mocked scheduled tasks,
event log and ACLs - including a failed registration that must restore the old script,
module and task. Nothing touches the real system, so the tests run on Linux too.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path modules -Output Detailed
```

Every system access is a small function in the module, so a test mocks it with
`Mock -ModuleName PCWatch.Core <function> { ... }`.

## Findings and collectors

Diagnostic scripts (DeepScan first) share one finding shape and one runner.

`New-PCWatchFinding -Category -Level -Title [-Actions] [-Id] [-Cause] [-Evidence] [-Source]` returns
`Schema` (1), `Id`, `Category`, `Level` (`PROBLEM` / `HINT`), `Title`, `Actions`, `Cause`, `Evidence`
and `Source`. Without `-Id` the id is `<category>.<8 hex>` from the title with its digits masked, so
"3 expired certificates" and "4 expired certificates" stay the same finding between runs. A name in a
title changes the id; give `-Id` where that matters.

A collector is one check: `Reader` (gets the context, returns raw data, `$null` = no data, an object
with a `NotApplicable` property = does not apply here), `Analyser` (raw data and context -> findings)
and optionally `Details` (plain log lines) and `When` (context -> bool, takes part or not).

```powershell
$registry = New-PCWatchCollectorRegistry
Register-PCWatchCollector -Registry $registry -Name 'Clock' -Reader { param($Ctx) ... } -Analyser { param($Raw, $Ctx) ... }
$result = Invoke-PCWatchCollectors -Registry $registry -Ctx $ctx -Progress { param($i, $n, $name) ... }
$result.Findings; $result.NotChecked; $result.NotApplicable; $result.Details
```

The runner isolates every collector: one that throws or returns `$null` is listed in `NotChecked`
and the run goes on. It adds `Source` (the collector name) and an `Id` to findings that lack them.
`Reader`, `Analyser` and `Details` may also be command names; then pass `-Invoker { param($Name, $First, $Second) ... }`
that calls them from the script's own scope (PCWatch.Core cannot see a script's functions).

`Import-PCWatchCollectorFile` and `Import-PCWatchCollectors` load collectors from `.ps1` files that
output hashtables with `Name`, `Reader`, `Analyser` (and optional `Details`, `When`). They run with the
rights of the script: load only files that ship with the library.

## Anonymising text

For logs of other programs that are shown, written or passed on:

```powershell
$a = New-PCWatchAnonymizer -Names 'Mara Muster' -Hosts $env:COMPUTERNAME -KeepHosts '(?:^|\.)example\.org$'
$safe = ConvertTo-PCWatchAnonymousText -Anonymizer $a -Text $log
$a.Counts      # how many places per kind: NAME, HOST, IP, MAIL, NUMBER, ID, DN, FILE, SECRET, BLOB, QUERY, TEXT
```

The same value always gets the same placeholder (`<NAME-1>`); secrets, keys, link parameters and XML
values get none with a number. Account names found in the text (`C:\Users\...`, `user=...`) are
masked everywhere, known names also without umlauts, URL-encoded and with a broken encoding.
`-KeepHosts` and `-KeepNumbers` are regular expressions for what stays readable.

The result is run through all rules again until nothing is found. If that does not settle within
four passes the function throws, so catch it and write nothing. When in doubt a rule masks too
much. It still cannot recognise an unknown name in the middle of a sentence: say so to the user.
The anonymiser object holds the original values in memory; never write it anywhere.
