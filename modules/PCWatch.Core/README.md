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
| Log sink | Every run's status line (and any script's own entries) to a central log receiver, configured once per PC |
| Housekeeping | Deletes logs (and e.g. quarantine folders) older than `-KeepDays` |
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
- [Log sink](#log-sink)
- [Installer](#installer)
- [Functions](#functions)
- [Tests](#tests)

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

## Log sink

A central receiver for log entries (for example a small logsink container in the home network
that keeps them a few days). Configured once per PC, as Administrator:

```powershell
Import-Module .\modules\PCWatch.Core\PCWatch.Core.psd1
Set-PCWatchLogSink -Url 'http://<server>:<port>/api/v1/logs' -Token '<token>'
Get-PCWatchLogSink                 # URL, Enabled, TokenSet (never the token)
Set-PCWatchLogSink -Disable        # stop sending, keep URL and token; -Enable starts again
Remove-PCWatchLogSink              # forget it
```

`Set-PCWatchLogSink` writes `%ProgramData%\PCWatch\logsink.json`. The file holds the token, so
only SYSTEM and Administrators may read it: it is created under a temporary name, protected (no
inherited rights, owner Administrators), filled and renamed. `-Runs Changes` sends only the runs
that would also be notified; the default `All` sends every run. `-TimeoutSec` (10) limits a send.

From then on **every installed PCWatch script** sends its status line after each run
(`Complete-PCWatchRun`): source = script name, host = PC name, level `error` (failed), `warning`
(repairs or findings) or `info`, message = the one-line text, fields = the whole status line. A
receiver that is down only prints a warning; it never changes the run or its exit code. Nothing
is spooled: an entry that could not be sent is still in the local status files.

Any script can send its own entries:

```powershell
Send-PCWatchLog -Source 'MyScript' -Level warning -Message 'disk almost full' -Fields @{ drive = 'C' }
$batch = 1..3 | ForEach-Object { New-PCWatchLogEntry -Source 'MyScript' -Message "step $_" }
Send-PCWatchLog -Entry $batch      # one request; returns the number of accepted entries
```

Reading the entries back (from any PC with the same config, or with `-Url`):

```powershell
Get-PCWatchLogSource                                  # sources, stored days (UTC), size
Get-PCWatchLog                                        # today, every source, oldest first
Get-PCWatchLog -Source BackupWatch -Days 5 -Level error
Get-PCWatchLog -Text 'disk' -Last 50 | Format-Table Received, Source, Host, Level, Message -Wrap
```

`-Days n` reads today and the n-1 days before, `-Day` one given day; each day gives its newest
`-Last` (200, at most 2000) matching entries. `-Level` and `-Text` filter on the receiver. Each
entry has `Received` (UTC), `Source`, `Host`, `Level`, `Message`, `Time` (the sender's), `Fields`
and `Addr`. Only days the receiver still holds are asked for.

Where the settings come from, highest first: `-Url`/`-Token` of `Send-PCWatchLog`, the
environment variables `PCWATCH_LOGSINK_URL`/`PCWATCH_LOGSINK_TOKEN`, the config file
(`PCWATCH_LOGSINK_CONFIG` names another one). Without any, `Send-PCWatchLog` sends nothing and
returns 0. A refused request throws in `Send-PCWatchLog`.

Receiver contract: `POST <url>` with `Authorization: Bearer <token>` and a JSON array of
`{source, host, time, level, message, fields}`; `source` is 1-64 letters, digits, `.`, `_`, `-`;
the answer is `{"accepted": n}`. Reading: `GET <url>/sources` and
`GET <url>/entries?source=&day=YYYY-MM-DD[&level=][&q=][&limit=]`.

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

## Functions

| Function | Purpose |
|---|---|
| `New-PCWatchContext` | Context from `-StateType`, `-Checks`, `-Tasks`. |
| `Get-PCWatchBaseChecks` | Preflight checks `RunningOnWindows` and `RunningAsAdmin`. |
| `Invoke-PCWatchRun` | Preflight -> Prepare -> Execute/Post -> Commit or Rollback; sets `ExitCode`. |
| `Invoke-PCWatchPreflight` / `-Prepare` / `-Execute` | The single steps (used by tests). |
| `Invoke-PCWatchScript` | Whole run with transcript, banner and `Complete-PCWatchRun`. |
| `Complete-PCWatchRun` | Status files, event log, notification, housekeeping. |
| `New-PCWatchRunRecord`, `Format-PCWatchMessage`, `Test-PCWatchShouldNotify` | Pure helpers behind it. |
| `Invoke-PCWatchHousekeeping` | Deletes old entries in the given subfolders. |
| `New-PCWatchInstallContext`, `New-PCWatchUninstallContext` | Installer contexts. |
| `ConvertTo-PCWatchArgumentString` | Command line for the scheduled task. |
| `Assert-PCWatchStateType` | Throws when an enum lacks required member names. |
| `Test-PCWatchWindows`, `Test-PCWatchAdmin`, `Write-PCWatchEvent`, `Send-PCWatchNotification` | System access. |
| `Set-PCWatchLogSink`, `Get-PCWatchLogSink`, `Remove-PCWatchLogSink`, `Get-PCWatchLogSinkPath` | Log sink config. |
| `Send-PCWatchLog`, `New-PCWatchLogEntry`, `Invoke-PCWatchLogPost` | Send entries to the log sink (the last one is the system access). |
| `Get-PCWatchLog`, `Get-PCWatchLogSource`, `Invoke-PCWatchLogGet` | Read entries and sources back from the log sink (the last one is the system access). |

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
