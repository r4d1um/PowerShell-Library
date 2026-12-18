# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for the PCWatch.Core module.
# The engine runs against fake checks and tasks with test enums (one Int64, one Int32), the
# installer against mocked scheduled tasks, event log and ACLs; files go to $TestDrive.
# Nothing here touches the real system, so the tests run on Windows, Linux and macOS.

BeforeAll {
    Import-Module "$PSScriptRoot/../PCWatch.Core.psd1" -Force

    if (-not ('PCWatchTest.State' -as [type])) {
        Add-Type -TypeDefinition @'
namespace PCWatchTest {
    // Int64 enum: more than 31 states (PowerShell 7 scripts may use one)
    [System.Flags] public enum State : long {
        None = 0, SourceExists = 1, DiskSpaceOk = 2, SourceIsGitRepo = 4, WorkDirReady = 8,
        OldOutputRemoved = 16, WorkDirWritable = 32, ArchiveBuilt = 64, ArchiveExists = 128,
        ArchiveNotEmpty = 256, Bit40 = 1099511627776
    }
    // Int32 enum with the installer's state names (Windows PowerShell 5.1 script enums are Int32)
    [System.Flags] public enum InstallState {
        None = 0, RunningOnWindows = 1, RunningAsAdmin = 2, ScheduledTasksAvailable = 4,
        DataDirLocked = 8, ScriptInstalled = 16, EventSourceReady = 32, TaskRegistered = 64,
        TaskExists = 128, TaskRunsCleanly = 256, TaskRemoved = 512, TaskGone = 1024
    }
}
'@
    }

    function New-FakeCheck ([PCWatchTest.State]$State, [string]$Phase, [bool]$Pass, [switch]$Optional, [switch]$Throws) {
        $box = @{ Pass = $Pass; Calls = 0 }
        [pscustomobject]@{
            State = $State; Phase = $Phase; Optional = $Optional.IsPresent; Hint = "fake $State"; Box = $box
            Test  = if ($Throws) { { throw 'boom' } } else { { $box.Calls++; $box.Pass }.GetNewClosure() }
        }
    }

    function New-FakeTask ([PCWatchTest.State]$State, [string]$Phase, [PCWatchTest.State]$Requires = 'None', [switch]$Fails,
                           [switch]$Undoable, [switch]$UndoFails, [switch]$Committable, $Log) {
        $box      = @{ Runs = 0; Undos = 0; Commits = 0 }
        $fail     = $Fails.IsPresent
        $undoFail = $UndoFails.IsPresent
        $name     = "$State"
        $undo     = $null
        $commit   = $null
        if ($Undoable -or $UndoFails) {
            $undo = { $box.Undos++; if ($null -ne $Log) { $Log.Add("undo $name") }; if ($undoFail) { throw "undo fail $name" } }.GetNewClosure()
        }
        if ($Committable) { $commit = { $box.Commits++ }.GetNewClosure() }
        [pscustomobject]@{
            State = $State; Phase = $Phase; Requires = $Requires; Box = $box; Undo = $undo; Commit = $commit
            Run   = { $box.Runs++; if ($null -ne $Log) { $Log.Add($name) }; if ($fail) { throw "fail $name" } }.GetNewClosure()
        }
    }

    function New-FakeContext ([object[]]$Checks = @(), [object[]]$Tasks = @()) {
        $ctx = New-PCWatchContext -StateType ([PCWatchTest.State]) -Checks $Checks -Tasks $Tasks
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
Describe 'Engine: context' {
    It 'refuses a StateType that is not an enum' {
        { New-PCWatchContext -StateType ([string]) } | Should -Throw '*not an enum*'
    }
    It 'Assert-PCWatchStateType names the missing members' {
        { Assert-PCWatchStateType -StateType ([PCWatchTest.State]) -Names 'SourceExists', 'Nope', 'Gone' } |
            Should -Throw '*missing*Nope, Gone*'
        { Assert-PCWatchStateType -StateType ([PCWatchTest.InstallState]) -Names 'TaskExists' } | Should -Not -Throw
    }
    It 'Get-PCWatchBaseChecks gives RunningOnWindows and RunningAsAdmin as required Preflight checks' {
        $c = @(Get-PCWatchBaseChecks -StateType ([PCWatchTest.InstallState]))
        @($c | ForEach-Object { "$($_.State)/$($_.Phase)" }) | Should -Be @('RunningOnWindows/Preflight', 'RunningAsAdmin/Preflight')
    }
}

Describe 'Engine: Preflight' {
    It 'sets exactly the bits whose check passed and blocks on a missing one' {
        $ctx = New-FakeContext -Checks @(
            (New-FakeCheck SourceExists Preflight $true), (New-FakeCheck DiskSpaceOk Preflight $false))
        { Invoke-PCWatchPreflight $ctx } | Should -Throw '*Preflight blocked*DiskSpaceOk*'
        $ctx.State | Should -Be ([PCWatchTest.State]::SourceExists)
    }
    It 'does not block on a failed optional check' {
        $ctx = New-FakeContext -Checks @(
            (New-FakeCheck SourceExists Preflight $true), (New-FakeCheck SourceIsGitRepo Preflight $false -Optional))
        { Invoke-PCWatchPreflight $ctx } | Should -Not -Throw
    }
    It 'records a throwing check as error' {
        $ctx = New-FakeContext -Checks @(New-FakeCheck SourceExists Preflight $true -Throws)
        { Invoke-PCWatchPreflight $ctx } | Should -Throw
        $ctx.Errors['SourceExists'] | Should -Be 'boom'
    }
    It 'with -PreflightOnly runs no task and no later check' {
        $task = New-FakeTask WorkDirReady Prepare
        $post = New-FakeCheck ArchiveExists Post $true
        $ctx  = New-FakeContext -Checks @((New-FakeCheck SourceExists Preflight $true), $post) -Tasks @($task)
        $null = Invoke-PCWatchRun $ctx -PreflightOnly
        $ctx.ExitCode   | Should -Be 0
        $task.Box.Runs  | Should -Be 0
        $post.Box.Calls | Should -Be 0
    }
}

Describe 'Engine: Prepare' {
    It 'runs the tasks first, then the Prepare checks' {
        $log = [System.Collections.Generic.List[string]]::new()
        $chk = New-FakeCheck WorkDirWritable Prepare $true
        $ctx = New-FakeContext -Checks @($chk) -Tasks @(New-FakeTask WorkDirReady Prepare -Log $log)
        Invoke-PCWatchPrepare $ctx
        $log           | Should -Be @('WorkDirReady')
        $chk.Box.Calls | Should -Be 1
        $ctx.State     | Should -Be ([PCWatchTest.State]'WorkDirReady, WorkDirWritable')
    }
    It 'refuses a task whose Requires mask is not set' {
        $task = New-FakeTask OldOutputRemoved Prepare -Requires WorkDirReady
        $ctx  = New-FakeContext -Tasks @($task)
        { Invoke-PCWatchPrepare $ctx } | Should -Throw '*OldOutputRemoved blocked*WorkDirReady*'
        $task.Box.Runs | Should -Be 0
    }
    It 'a failing Prepare check stops before Execute (exit 20)' {
        $exec = New-FakeTask ArchiveBuilt Execute
        $ctx  = New-FakeContext -Checks @(New-FakeCheck WorkDirWritable Prepare $false) -Tasks @($exec)
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode  | Should -Be 20
        $exec.Box.Runs | Should -Be 0
    }
}

Describe 'Engine: Execute and Post' {
    It 'runs all Execute tasks in order, then the Post checks (exit 0)' {
        $log = [System.Collections.Generic.List[string]]::new()
        $ctx = New-FakeContext -Checks @(New-FakeCheck ArchiveExists Post $true) -Tasks @(
            (New-FakeTask WorkDirReady Execute -Log $log), (New-FakeTask ArchiveBuilt Execute -Log $log))
        $null = Invoke-PCWatchRun $ctx
        $log          | Should -Be @('WorkDirReady', 'ArchiveBuilt')
        $ctx.ExitCode | Should -Be 0
    }
    It 'stops at a failing task but still runs the Post checks (exit 30)' {
        $next = New-FakeTask ArchiveBuilt Execute
        $post = New-FakeCheck ArchiveExists Post $false
        $ctx  = New-FakeContext -Checks @($post) -Tasks @((New-FakeTask WorkDirReady Execute -Fails), $next)
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode   | Should -Be 30
        $next.Box.Runs  | Should -Be 0
        $post.Box.Calls | Should -Be 1
    }
    It 'a failing Post check gives exit 40' {
        $ctx  = New-FakeContext -Checks @(New-FakeCheck ArchiveNotEmpty Post $false) -Tasks @(New-FakeTask ArchiveBuilt Execute)
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 40
    }
    It 'works with states above bit 31 (Int64 enum)' {
        $ctx  = New-FakeContext -Tasks @(New-FakeTask Bit40 Execute)
        $null = Invoke-PCWatchRun $ctx
        [long]$ctx.State | Should -Be 1099511627776
        $ctx.State       | Should -Be ([PCWatchTest.State]::Bit40)
    }
    It 'writes one JSON object with step, exit code, mask and state names' {
        $ctx  = New-FakeContext -Checks @(New-FakeCheck SourceExists Preflight $true) -Tasks @(New-FakeTask ArchiveBuilt Execute)
        $out  = Invoke-PCWatchRun $ctx | ConvertFrom-Json
        $out.exitCode | Should -Be 0
        $out.mask     | Should -Be 65
        $out.states   | Should -Be 'SourceExists, ArchiveBuilt'
    }
}

Describe 'Engine: Rollback and Commit' {
    It 'undoes every task that ran, newest first, including the failed one (exit 30)' {
        $log = [System.Collections.Generic.List[string]]::new()
        $ctx = New-FakeContext -Tasks @(
            (New-FakeTask WorkDirReady Prepare -Undoable -Log $log),
            (New-FakeTask ArchiveBuilt Execute -Undoable -Fails -Log $log))
        $null = Invoke-PCWatchRun $ctx
        $log          | Should -Be @('WorkDirReady', 'ArchiveBuilt', 'undo ArchiveBuilt', 'undo WorkDirReady')
        $ctx.ExitCode | Should -Be 30
        $ctx.State    | Should -Be ([PCWatchTest.State]::None)
    }
    It 'does not undo a task that was blocked and never ran (exit 20)' {
        $blocked = New-FakeTask OldOutputRemoved Prepare -Requires DiskSpaceOk -Undoable
        $ctx  = New-FakeContext -Tasks @($blocked)
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 20
        $blocked.Box.Undos | Should -Be 0
    }
    It 'a failed Post check rolls back too (exit 40)' {
        $t    = New-FakeTask ArchiveBuilt Execute -Undoable
        $ctx  = New-FakeContext -Checks @(New-FakeCheck ArchiveNotEmpty Post $false) -Tasks @($t)
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 40
        $t.Box.Undos  | Should -Be 1
    }
    It 'keeps rolling back when an Undo fails and adds 5 to the exit code (35)' {
        $older = New-FakeTask WorkDirReady Prepare -Undoable
        $ctx   = New-FakeContext -Tasks @($older, (New-FakeTask ArchiveBuilt Execute -UndoFails -Fails))
        $null  = Invoke-PCWatchRun $ctx
        $ctx.ExitCode                 | Should -Be 35
        $older.Box.Undos              | Should -Be 1
        $ctx.Rollback['ArchiveBuilt'] | Should -BeLike 'FAILED*'
    }
    It 'marks a task without Undo as KEEP' {
        $ctx  = New-FakeContext -Tasks @((New-FakeTask WorkDirReady Prepare), (New-FakeTask ArchiveBuilt Execute -Fails))
        $null = Invoke-PCWatchRun $ctx
        $ctx.Rollback['WorkDirReady'] | Should -Be 'KEEP'
        $ctx.ExitCode                 | Should -Be 30
    }
    It 'with -NoRollback keeps all changes' {
        $t    = New-FakeTask WorkDirReady Prepare -Undoable
        $ctx  = New-FakeContext -Tasks @($t, (New-FakeTask ArchiveBuilt Execute -Fails))
        $null = Invoke-PCWatchRun $ctx -NoRollback
        $t.Box.Undos | Should -Be 0
    }
    It 'runs Commit only when everything passed, and no Undo' {
        $t    = New-FakeTask OldOutputRemoved Prepare -Undoable -Committable
        $ctx  = New-FakeContext -Tasks @($t)
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode  | Should -Be 0
        $t.Box.Commits | Should -Be 1
        $t.Box.Undos   | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
# Run record, messages, notification decision
# ---------------------------------------------------------------------------
Describe 'Notification decision and messages' {
    It 'notifies every repair' {
        Test-PCWatchShouldNotify @{ exitCode = 0 } @{ exitCode = 0; repairs = @('service restarted') } | Should -BeTrue
    }
    It 'notifies a first failure, but not the same failure again' {
        Test-PCWatchShouldNotify $null               @{ exitCode = 40; repairs = @() } | Should -BeTrue
        Test-PCWatchShouldNotify @{ exitCode = 40 } @{ exitCode = 40; repairs = @() } | Should -BeFalse
    }
    It 'notifies the recovery from a failure, but not a quiet OK' {
        Test-PCWatchShouldNotify @{ exitCode = 40 } @{ exitCode = 0; repairs = @() } | Should -BeTrue
        Test-PCWatchShouldNotify @{ exitCode = 0 }  @{ exitCode = 0; repairs = @() } | Should -BeFalse
        Test-PCWatchShouldNotify $null              @{ exitCode = 0; repairs = @() } | Should -BeFalse
    }
    It 'notifies findings when they appear or change, not when they stay the same' {
        Test-PCWatchShouldNotify $null                             @{ exitCode = 0; findings = @('a') }      | Should -BeTrue
        Test-PCWatchShouldNotify @{ exitCode = 0; findings = @() } @{ exitCode = 0; findings = @('a') }      | Should -BeTrue
        Test-PCWatchShouldNotify @{ exitCode = 0; findings = @('b', 'a') } @{ exitCode = 0; findings = @('a', 'b') } | Should -BeFalse
        Test-PCWatchShouldNotify @{ exitCode = 0; findings = @('a') } @{ exitCode = 0; findings = @() }      | Should -BeTrue
    }
    It 'reads an older last.json without a findings field' {
        $old = '{"exitCode":0,"repairs":[]}' | ConvertFrom-Json
        Test-PCWatchShouldNotify $old @{ exitCode = 0; repairs = @(); findings = @() } | Should -BeFalse
    }
    It 'formats OK, repaired, found and failed runs' {
        Format-PCWatchMessage @{ exitCode = 0; repairs = @() } -OkText 'Spooler OK'      | Should -Be 'Spooler OK'
        Format-PCWatchMessage @{ exitCode = 0; repairs = @('a', 'b') }                   | Should -Be 'Repaired: a; b'
        Format-PCWatchMessage @{ exitCode = 0; repairs = @('a'); findings = @('x') }     | Should -Be 'Repaired: a | Found: x'
        Format-PCWatchMessage @{ exitCode = 40; step = 'Post'; error = 'x'; repairs = @() } | Should -Be 'FAILED in Post (exit 40): x'
    }
}

Describe 'Complete-PCWatchRun (status files, event log, notification, housekeeping)' {
    BeforeAll {
        # A context as Invoke-PCWatchRun leaves it behind after a run.
        function New-DoneContext ([int]$Exit, [string[]]$Repairs = @(), [string[]]$Findings = @()) {
            $ctx = New-FakeContext
            $ctx.ExitCode = $Exit
            foreach ($r in $Repairs)  { $ctx.Repairs.Add($r) }
            foreach ($f in $Findings) { $ctx.Findings.Add($f) }
            if ($Exit -ne 0) { $ctx.Step = 'Post'; $ctx.Errors['_step'] = 'Post blocked' }
            $ctx
        }
        function Complete ($Ctx, [string]$Url = 'https://notify.example.invalid/topic') {
            Complete-PCWatchRun -Ctx $Ctx -Name 'FakeWatch' -Version '9.9.9' -DataDir $script:data `
                -KeepDays 30 -NotifyUrl $Url -OkText 'Fake OK' -HousekeepFolders 'logs', 'quarantine'
        }
    }

    BeforeEach {
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:data | Out-Null
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
    }

    It 'writes one JSON line per run and last.json (no temp file left)' {
        Complete (New-DoneContext 0)
        Complete (New-DoneContext 0)
        $lines = @(Get-ChildItem -LiteralPath (Join-Path $script:data 'logs') -Filter 'status-*.jsonl' | Get-Content)
        $lines.Count | Should -Be 2
        $rec = $lines[0] | ConvertFrom-Json
        $rec.exitCode | Should -Be 0
        $rec.script   | Should -Be 'FakeWatch'
        $rec.version  | Should -Be '9.9.9'
        Join-Path $script:data 'last.json'     | Should -Exist
        Join-Path $script:data 'last.json.tmp' | Should -Not -Exist
    }

    It 'a quiet OK run writes no event and sends nothing' {
        Complete (New-DoneContext 0)
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent       -Times 0 -Exactly
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 0 -Exactly
    }

    It 'a repair goes to the event log as warning 1001 and is notified' {
        Complete (New-DoneContext 0 -Repairs 'service restarted')
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 1 -Exactly -ParameterFilter {
            $Source -eq 'FakeWatch' -and $Type -eq 'Warning' -and $Id -eq 1001 -and $Text -eq 'Repaired: service restarted' }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly -ParameterFilter { $Title -like 'FakeWatch *' }
    }

    It 'the same failure twice is logged twice but notified once' {
        Complete (New-DoneContext 40)
        Complete (New-DoneContext 40)
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter { $Type -eq 'Error' -and $Id -eq 1002 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'findings are logged as 1003 every run but notified only when they change' {
        Complete (New-DoneContext 0 -Findings 'new extension: x')
        Complete (New-DoneContext 0 -Findings 'new extension: x')
        Complete (New-DoneContext 0 -Findings 'new extension: x', 'start page changed')
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 3 -Exactly -ParameterFilter { $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 2 -Exactly
    }

    It 'without a notify URL nothing is sent' {
        Complete (New-DoneContext 40) -Url ''
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 0 -Exactly
    }

    It 'a failing notification does not throw' {
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification { throw 'offline' }
        { Complete (New-DoneContext 40) } | Should -Not -Throw
    }

    It 'housekeeping removes entries older than KeepDays, keeps newer ones' {
        $q = Join-Path $script:data 'quarantine'
        foreach ($n in 'old', 'new') { New-Item -ItemType Directory -Path (Join-Path $q $n) -Force | Out-Null }
        (Get-Item -LiteralPath (Join-Path $q 'old')).LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(-40)
        Complete (New-DoneContext 0)
        Join-Path $q 'old' | Should -Not -Exist
        Join-Path $q 'new' | Should -Exist
    }
}

Describe 'Invoke-PCWatchScript' {
    It '-WhatIf runs no task and writes no status' {
        $t    = New-FakeTask ArchiveBuilt Execute
        $ctx  = New-FakeContext -Tasks @($t)
        $data = Join-Path $TestDrive 'whatif'
        $null = Invoke-PCWatchScript -Context $ctx -Name 'FakeWatch' -DataDir $data -Json -WhatIf
        $t.Box.Runs | Should -Be 0
        Join-Path $data 'last.json' | Should -Not -Exist
    }
    It 'a monitor run writes the status, an install run does not' {
        $data = Join-Path $TestDrive 'modes'
        $null = Invoke-PCWatchScript -Context (New-FakeContext) -Name 'FakeWatch' -DataDir $data -Json -Mode Install
        Join-Path $data 'last.json' | Should -Not -Exist
        $null = Invoke-PCWatchScript -Context (New-FakeContext) -Name 'FakeWatch' -DataDir $data -Json
        Join-Path $data 'last.json' | Should -Exist
    }
}

# ---------------------------------------------------------------------------
# Installer
# ---------------------------------------------------------------------------
Describe 'ConvertTo-PCWatchArgumentString' {
    It 'quotes only what needs quotes' {
        ConvertTo-PCWatchArgumentString @('-File', 'C:\ProgramData\PCWatch\X\Invoke-X.ps1', '-KeepDays', 30) |
            Should -Be '-File C:\ProgramData\PCWatch\X\Invoke-X.ps1 -KeepDays 30'
        ConvertTo-PCWatchArgumentString @('-DataDir', 'C:\My Data', '-NotifyUrl', 'https://h.example.invalid/t?a=1&b=2') |
            Should -Be '-DataDir "C:\My Data" -NotifyUrl "https://h.example.invalid/t?a=1&b=2"'
    }
    It 'doubles a trailing backslash inside quotes and quotes an empty value' {
        ConvertTo-PCWatchArgumentString @('C:\My Data\', '') | Should -Be '"C:\My Data\\" ""'
    }
    It 'refuses a double quote' {
        { ConvertTo-PCWatchArgumentString @('a"b') } | Should -Throw '*double quote*'
    }
}

Describe 'Installer (mocked scheduled task, event log and ACLs)' {
    BeforeEach {
        $root = Join-Path $TestDrive ('i-' + [guid]::NewGuid().ToString('N'))
        $script:src  = Join-Path $root 'src'
        $script:data = Join-Path (Join-Path $root 'PCWatch') 'FakeWatch'
        $script:self = Join-Path $script:src 'Invoke-FakeWatch.ps1'
        $script:mod  = Join-Path (Join-Path $script:data 'modules') 'PCWatch.Core'
        New-Item -ItemType Directory -Path $script:src | Out-Null
        Set-Content -LiteralPath $script:self -Value 'new script'

        $global:PCWatchFake = @{ Task = $null; EventSrc = $false; Locked = @(); Registered = 0; RegisterFails = $false; Args = '' }
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows        { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin          { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchScheduledTasks { $true }
        Mock -ModuleName PCWatch.Core Set-PCWatchLockdown {
            New-Item -ItemType Directory -Path $Path -Force | Out-Null
            $global:PCWatchFake.Locked += "$Path|$([bool]$NoRecurse)"
        }
        Mock -ModuleName PCWatch.Core Test-PCWatchLockdown       { Test-Path -LiteralPath $Path }
        Mock -ModuleName PCWatch.Core Test-PCWatchEventSource    { $global:PCWatchFake.EventSrc }
        Mock -ModuleName PCWatch.Core New-PCWatchEventSource     { $global:PCWatchFake.EventSrc = $true }
        Mock -ModuleName PCWatch.Core Remove-PCWatchEventSource  { $global:PCWatchFake.EventSrc = $false }
        Mock -ModuleName PCWatch.Core Test-PCWatchTask           { $null -ne $global:PCWatchFake.Task }
        Mock -ModuleName PCWatch.Core Export-PCWatchTask         { $global:PCWatchFake.Task }
        Mock -ModuleName PCWatch.Core Register-PCWatchTask {
            if ($global:PCWatchFake.RegisterFails) { throw 'task scheduler said no' }
            $global:PCWatchFake.Registered++
            $global:PCWatchFake.Args = $Arguments
            $global:PCWatchFake.Task = "<task $Name>"
        }
        Mock -ModuleName PCWatch.Core Unregister-PCWatchTask     { $global:PCWatchFake.Task = $null }
        Mock -ModuleName PCWatch.Core Restore-PCWatchTask        { $global:PCWatchFake.Task = $Xml }
        Mock -ModuleName PCWatch.Core Invoke-PCWatchTaskTestRun  { $true }

        function New-Install {
            $ctx = New-PCWatchInstallContext -StateType ([PCWatchTest.InstallState]) -Name 'FakeWatch' -Version '1.2.3' `
                -ScriptPath $script:self -DataDir $script:data -IntervalMinutes 15 `
                -ScriptArguments @('-KeepDays', 7, '-NotifyUrl', 'https://notify.example.invalid/t?x=1')
            $ctx.Json = $true
            $ctx
        }
    }

    AfterAll { Remove-Variable -Name PCWatchFake -Scope Global -ErrorAction SilentlyContinue }

    It 'a fresh install copies script and module, locks the folders and registers the task (exit 0)' {
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        Get-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') | Should -Be 'new script'
        Join-Path $script:mod 'PCWatch.Core.psd1' | Should -Exist
        Join-Path $script:mod 'PCWatch.Core.psm1' | Should -Exist
        @(Get-ChildItem -LiteralPath $script:data -Recurse -Filter '*.bak').Count | Should -Be 0
        $global:PCWatchFake.Locked     | Should -Be @("$(Split-Path -Parent $script:data)|True", "$($script:data)|False")
        $global:PCWatchFake.EventSrc   | Should -BeTrue
        $global:PCWatchFake.Registered | Should -Be 1
        $global:PCWatchFake.Args | Should -BeLike "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File *Invoke-FakeWatch.ps1* -DataDir *"
        $global:PCWatchFake.Args | Should -BeLike '* -KeepDays 7 -NotifyUrl "https://notify.example.invalid/t?x=1"'
    }

    It 'an update replaces the old copies and removes the backups (exit 0)' {
        New-Item -ItemType Directory -Path $script:mod -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') -Value 'old script'
        Set-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') -Value 'old module'
        $global:PCWatchFake.Task = '<old task>'
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        Get-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') | Should -Be 'new script'
        Get-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') | Should -Not -Be 'old module'
        "$($script:mod).bak" | Should -Not -Exist
        (Join-Path $script:data 'Invoke-FakeWatch.ps1.bak') | Should -Not -Exist
    }

    It 'a failed registration restores the old script, module and task (exit 30)' {
        New-Item -ItemType Directory -Path $script:mod -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') -Value 'old script'
        Set-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') -Value 'old module'
        $global:PCWatchFake.Task          = '<old task>'
        $global:PCWatchFake.EventSrc      = $true
        $global:PCWatchFake.RegisterFails = $true
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode                      | Should -Be 30
        $ctx.Rollback['TaskRegistered']    | Should -Be 'UNDONE'
        $ctx.Rollback['ScriptInstalled']   | Should -Be 'UNDONE'
        $ctx.Rollback['DataDirLocked']     | Should -Be 'KEEP'
        Get-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') | Should -Be 'old script'
        Get-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1')     | Should -Be 'old module'
        Join-Path $script:mod 'PCWatch.Core.psm1' | Should -Not -Exist
        "$($script:mod).bak"           | Should -Not -Exist
        $global:PCWatchFake.Task       | Should -Be '<old task>'
        $global:PCWatchFake.EventSrc   | Should -BeTrue        # existed before, stays
    }

    It 'a failed first install leaves no script, module or event source behind (exit 30)' {
        $global:PCWatchFake.RegisterFails = $true
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 30
        Join-Path $script:data 'Invoke-FakeWatch.ps1' | Should -Not -Exist
        $script:mod                    | Should -Not -Exist
        $global:PCWatchFake.EventSrc   | Should -BeFalse
        $global:PCWatchFake.Task       | Should -BeNullOrEmpty
    }

    It 'without admin rights stops in Preflight and changes nothing (exit 10)' {
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin { $false }
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        $script:data  | Should -Not -Exist
        Should -Invoke -ModuleName PCWatch.Core Register-PCWatchTask -Times 0 -Exactly
    }

    It 'refuses a state enum without the installer states' {
        { New-PCWatchInstallContext -StateType ([PCWatchTest.State]) -Name 'X' -ScriptPath $script:self -DataDir $script:data } |
            Should -Throw '*missing*RunningOnWindows*'
    }

    It 'uninstall removes the task (exit 0), and works when there is none' {
        $global:PCWatchFake.Task = '<task FakeWatch>'
        $ctx = New-PCWatchUninstallContext -StateType ([PCWatchTest.InstallState]) -Name 'FakeWatch'
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode            | Should -Be 0
        $global:PCWatchFake.Task | Should -BeNullOrEmpty

        $ctx = New-PCWatchUninstallContext -StateType ([PCWatchTest.InstallState]) -Name 'FakeWatch'
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
    }
}

Describe 'Log sink: config, Send-PCWatchLog and the run record' {
    BeforeAll {
        $script:tok = '0123456789abcdef-test-token'
        function Write-Sink ([string]$Path, [hashtable]$Cfg) { Set-Content -LiteralPath $Path -Value ($Cfg | ConvertTo-Json -Compress) }
        # the entries of a JSON array; Windows PowerShell 5.1 returns the array as one object, so enumerate it
        function ConvertFrom-JsonArray ([string]$Json) { $o = $Json | ConvertFrom-Json; @($o | ForEach-Object { $_ }) }
    }

    BeforeEach {
        $script:cfg = Join-Path $TestDrive ('sink-' + [guid]::NewGuid().ToString('N') + '.json')
        foreach ($v in 'PCWATCH_LOGSINK_URL', 'PCWATCH_LOGSINK_TOKEN', 'PCWATCH_LOGSINK_CONFIG') { Remove-Item "env:$v" -ErrorAction SilentlyContinue }
        $script:posts = [System.Collections.Generic.List[object]]::new()
        Mock -ModuleName PCWatch.Core Invoke-PCWatchLogPost {
            $script:posts.Add([pscustomobject]@{ Url = $Url; Token = $Token; Json = $Json; TimeoutSec = $TimeoutSec })
            [pscustomobject]@{ accepted = @(ConvertFrom-JsonArray $Json).Count }
        }
    }

    AfterEach {
        foreach ($v in 'PCWATCH_LOGSINK_URL', 'PCWATCH_LOGSINK_TOKEN', 'PCWATCH_LOGSINK_CONFIG') { Remove-Item "env:$v" -ErrorAction SilentlyContinue }
    }

    It 'Set-PCWatchLogSink writes the config, Get-PCWatchLogSink never shows the token' {
        $null = Set-PCWatchLogSink -Url 'http://sink.example.invalid:9000/api/v1/logs' -Token $script:tok -Path $script:cfg
        $s = Get-PCWatchLogSink -Path $script:cfg
        $s.Enabled  | Should -BeTrue
        $s.TokenSet | Should -BeTrue
        $s.Url      | Should -Be 'http://sink.example.invalid:9000/api/v1/logs'
        $s.PSObject.Properties.Name | Should -Not -Contain 'Token'
        ($s | Out-String) | Should -Not -Match $script:tok
        "$($script:cfg).tmp" | Should -Not -Exist
    }

    It 'refuses a bad URL or a short token and writes nothing' {
        { Set-PCWatchLogSink -Url 'sink:9000' -Token $script:tok -Path $script:cfg } | Should -Throw '*absolute http*'
        { Set-PCWatchLogSink -Url 'http://sink.example.invalid/x' -Token 'short' -Path $script:cfg } | Should -Throw '*16 characters*'
        $script:cfg | Should -Not -Exist
    }

    It '-Disable and -Enable keep URL and token' {
        $null = Set-PCWatchLogSink -Url 'http://sink.example.invalid/x' -Token $script:tok -Runs Changes -Path $script:cfg
        (Set-PCWatchLogSink -Disable -Path $script:cfg).Enabled | Should -BeFalse
        Send-PCWatchLog -Source 'T' -Message 'x' -ConfigPath $script:cfg | Should -Be 0
        $s = Set-PCWatchLogSink -Enable -Path $script:cfg
        $s.Enabled | Should -BeTrue
        $s.Runs    | Should -Be 'changes'
        (Get-PCWatchLogSink -Path $script:cfg -IncludeToken).Token | Should -Be $script:tok
    }

    It 'sends nothing without a sink' {
        Send-PCWatchLog -Source 'T' -Message 'x' -ConfigPath $script:cfg | Should -Be 0
        Should -Invoke -ModuleName PCWatch.Core Invoke-PCWatchLogPost -Times 0 -Exactly
    }

    It 'sends one entry with source, host, level, message and fields' {
        Write-Sink $script:cfg @{ url = 'http://sink.example.invalid/api/v1/logs'; token = $script:tok; enabled = $true; timeoutSec = 7 }
        Send-PCWatchLog -Source 'MyScript' -Level warning -Message 'disk almost full' -Fields @{ drive = 'C' } -ConfigPath $script:cfg | Should -Be 1
        $script:posts.Count | Should -Be 1
        $p = $script:posts[0]
        $p.Token      | Should -Be $script:tok
        $p.TimeoutSec | Should -Be 7
        $e = @(ConvertFrom-JsonArray $p.Json)
        $e.Count        | Should -Be 1
        $e[0].source    | Should -Be 'MyScript'
        $e[0].level     | Should -Be 'warning'
        $e[0].message   | Should -Be 'disk almost full'
        $e[0].fields.drive | Should -Be 'C'
        $p.Json        | Should -Match '"time":"\d{4}-\d{2}-\d{2}T'
    }

    It 'a batch goes in one request' {
        Write-Sink $script:cfg @{ url = 'http://sink.example.invalid/x'; token = $script:tok; enabled = $true }
        $batch = 1..3 | ForEach-Object { New-PCWatchLogEntry -Source 'B' -Message "step $_" }
        Send-PCWatchLog -Entry $batch -ConfigPath $script:cfg | Should -Be 3
        $script:posts.Count | Should -Be 1
    }

    It 'environment variables win over the file, parameters over both' {
        Write-Sink $script:cfg @{ url = 'http://file.example.invalid/x'; token = 'file-token-0123456789'; enabled = $true }
        $env:PCWATCH_LOGSINK_URL = 'http://env.example.invalid/x'
        $env:PCWATCH_LOGSINK_TOKEN = 'env-token-0123456789'
        $null = Send-PCWatchLog -Source 'E' -Message 'a' -ConfigPath $script:cfg
        $null = Send-PCWatchLog -Source 'E' -Message 'b' -ConfigPath $script:cfg -Url 'http://param.example.invalid/x' -Token 'param-token-0123456789'
        $script:posts[0].Url   | Should -Be 'http://env.example.invalid/x'
        $script:posts[0].Token | Should -Be 'env-token-0123456789'
        $script:posts[1].Url   | Should -Be 'http://param.example.invalid/x'
        $script:posts[1].Token | Should -Be 'param-token-0123456789'
    }

    It 'environment variables alone are enough' {
        $env:PCWATCH_LOGSINK_URL = 'http://env.example.invalid/x'
        $env:PCWATCH_LOGSINK_TOKEN = 'env-token-0123456789'
        Send-PCWatchLog -Source 'E' -Message 'a' -ConfigPath $script:cfg | Should -Be 1
    }

    It 'refuses a source the receiver would refuse' {
        { New-PCWatchLogEntry -Source '../x' -Message 'a' } | Should -Throw '*-Source*'
    }

    Context 'Complete-PCWatchRun' {
        BeforeEach {
            $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:data | Out-Null
            Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
            Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
            $env:PCWATCH_LOGSINK_CONFIG = $script:cfg
        }
        It 'sends every run as an entry with the run record (runs = all)' {
            Write-Sink $script:cfg @{ url = 'http://sink.example.invalid/x'; token = $script:tok; enabled = $true; runs = 'all' }
            $ok = New-FakeContext; $ok.ExitCode = 0
            $bad = New-FakeContext; $bad.ExitCode = 40; $bad.Step = 'Post'; $bad.Errors['_step'] = 'Post blocked'
            Complete-PCWatchRun -Ctx $ok -Name 'FakeWatch' -Version '9.9.9' -DataDir $script:data -OkText 'Fake OK'
            Complete-PCWatchRun -Ctx $ok -Name 'FakeWatch' -Version '9.9.9' -DataDir $script:data -OkText 'Fake OK'
            Complete-PCWatchRun -Ctx $bad -Name 'FakeWatch' -Version '9.9.9' -DataDir $script:data -OkText 'Fake OK'
            $script:posts.Count | Should -Be 3
            $first = (ConvertFrom-JsonArray $script:posts[0].Json)[0]
            $first.source          | Should -Be 'FakeWatch'
            $first.level           | Should -Be 'info'
            $first.message         | Should -Be 'Fake OK'
            $first.fields.version  | Should -Be '9.9.9'
            $first.fields.exitCode | Should -Be 0
            $last = (ConvertFrom-JsonArray $script:posts[2].Json)[0]
            $last.level   | Should -Be 'error'
            $last.message | Should -Match 'FAILED in Post'
        }
        It 'runs = changes sends only what would be notified' {
            Write-Sink $script:cfg @{ url = 'http://sink.example.invalid/x'; token = $script:tok; enabled = $true; runs = 'changes' }
            $ok = New-FakeContext; $ok.ExitCode = 0
            $found = New-FakeContext; $found.ExitCode = 0; $found.Findings.Add('new extension: x')
            Complete-PCWatchRun -Ctx $ok -Name 'FakeWatch' -DataDir $script:data
            Complete-PCWatchRun -Ctx $found -Name 'FakeWatch' -DataDir $script:data
            Complete-PCWatchRun -Ctx $found -Name 'FakeWatch' -DataDir $script:data
            $script:posts.Count | Should -Be 1
            (ConvertFrom-JsonArray $script:posts[0].Json)[0].level | Should -Be 'warning'
        }
        It 'a failing receiver only warns, the run and its status line stay' {
            Write-Sink $script:cfg @{ url = 'http://sink.example.invalid/x'; token = $script:tok; enabled = $true }
            Mock -ModuleName PCWatch.Core Invoke-PCWatchLogPost { throw 'connection refused' }
            $ok = New-FakeContext; $ok.ExitCode = 0
            { Complete-PCWatchRun -Ctx $ok -Name 'FakeWatch' -DataDir $script:data } | Should -Not -Throw
            Join-Path $script:data 'last.json' | Should -Exist
            $ok.ExitCode | Should -Be 0
        }
        It 'no config: nothing is sent' {
            $ok = New-FakeContext; $ok.ExitCode = 0
            Complete-PCWatchRun -Ctx $ok -Name 'FakeWatch' -DataDir $script:data
            Should -Invoke -ModuleName PCWatch.Core Invoke-PCWatchLogPost -Times 0 -Exactly
        }
    }
}

Describe 'Log sink: reading back (Get-PCWatchLog, Get-PCWatchLogSource)' {
    BeforeEach {
        foreach ($v in 'PCWATCH_LOGSINK_URL', 'PCWATCH_LOGSINK_TOKEN', 'PCWATCH_LOGSINK_CONFIG') { Remove-Item "env:$v" -ErrorAction SilentlyContinue }
        $script:cfg = Join-Path $TestDrive ('sink-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $script:cfg -Value (@{ url = 'http://sink.example.invalid/api/v1/logs/'; token = '0123456789abcdef-test'; enabled = $true } | ConvertTo-Json)
        $script:today = [DateTime]::UtcNow.Date.ToString('yyyy-MM-dd')
        $script:yday  = [DateTime]::UtcNow.Date.AddDays(-1).ToString('yyyy-MM-dd')
        $script:gets = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName PCWatch.Core Invoke-PCWatchLogGet {
            $script:gets.Add($Url)
            if ($Url -like '*/sources') {
                return [pscustomobject]@{ sources = @(
                    [pscustomobject]@{ name = 'BackupWatch'; days = @($script:yday, $script:today); bytes = 900; last_received = '2026-12-19T10:00:00Z' },
                    [pscustomobject]@{ name = 'nas'; days = @($script:today); bytes = 100; last_received = '2026-12-19T09:00:00Z' }) }
            }
            $src = if ($Url -match 'source=([^&]+)') { [Uri]::UnescapeDataString($Matches[1]) } else { '' }
            $day = if ($Url -match 'day=([0-9-]+)') { $Matches[1] } else { '' }
            $h = if ($day -eq $script:today) { '10' } else { '08' }
            [pscustomobject]@{ entries = @([pscustomobject]@{ received = "$($day)T$($h):00:00Z"; source = $src; host = 'PC1'; level = 'error'; message = "$src $day"; fields = [pscustomobject]@{ exitCode = 30 } }) }
        }
    }
    AfterEach { foreach ($v in 'PCWATCH_LOGSINK_URL', 'PCWATCH_LOGSINK_TOKEN', 'PCWATCH_LOGSINK_CONFIG') { Remove-Item "env:$v" -ErrorAction SilentlyContinue } }

    It 'lists the sources' {
        $s = @(Get-PCWatchLogSource -ConfigPath $script:cfg)
        $s.Count | Should -Be 2
        $s[0].Name | Should -Be 'BackupWatch'
        $s[0].Days.Count | Should -Be 2
        $script:gets[0] | Should -Be 'http://sink.example.invalid/api/v1/logs/sources'
    }

    It 'reads today of every source by default, asking only for stored days' {
        $e = @(Get-PCWatchLog -ConfigPath $script:cfg)
        $e.Count | Should -Be 2
        @($script:gets | Where-Object { $_ -like '*entries*' }).Count | Should -Be 2
        $e[0].Level | Should -Be 'error'
        $e[0].Fields.exitCode | Should -Be 30
        $e[0].Received.Kind | Should -Be 'Utc'
    }

    It '-Days 2 adds yesterday, sorted oldest first; filters go to the receiver' {
        $e = @(Get-PCWatchLog -Source BackupWatch -Days 2 -Level Error -Text 'disk full' -Last 50 -ConfigPath $script:cfg)
        $e.Count | Should -Be 2
        $e[0].Message | Should -Be "BackupWatch $($script:yday)"
        $e[1].Message | Should -Be "BackupWatch $($script:today)"
        $q = @($script:gets | Where-Object { $_ -like '*entries*' })[0]
        $q | Should -Match 'source=BackupWatch&day=\d{4}-\d{2}-\d{2}&limit=50&level=error&q=disk%20full'
    }

    It 'a day nobody stored asks nothing' {
        @(Get-PCWatchLog -Source nas -Day ([DateTime]::UtcNow.AddDays(-3)) -ConfigPath $script:cfg).Count | Should -Be 0
        @($script:gets | Where-Object { $_ -like '*entries*' }).Count | Should -Be 0
    }

    It 'without a configured sink it says so' {
        { Get-PCWatchLog -ConfigPath (Join-Path $TestDrive 'none.json') } | Should -Throw '*Set-PCWatchLogSink*'
    }

    It '-Url reads another receiver' {
        $null = Get-PCWatchLogSource -Url 'http://other.example.invalid/api/v1/logs' -ConfigPath (Join-Path $TestDrive 'none.json')
        $script:gets[0] | Should -Be 'http://other.example.invalid/api/v1/logs/sources'
    }
}
