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

        $global:PCWatchFake = @{ Task = $null; EventSrc = $false; Locked = @(); Registered = 0; RegisterFails = $false; Args = ''; Asserts = 0; AssertFailAt = 0 }
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows        { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin          { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchScheduledTasks { $true }
        Mock -ModuleName PCWatch.Core Set-PCWatchLockdown {
            New-Item -ItemType Directory -Path $Path -Force | Out-Null
            $global:PCWatchFake.Locked += "$Path|$([bool]$NoRecurse)"
        }
        Mock -ModuleName PCWatch.Core Test-PCWatchLockdown       { Test-Path -LiteralPath $Path }
        # the real check needs NTFS owners and ACLs; AssertFailAt = n makes the n-th call refuse
        Mock -ModuleName PCWatch.Core Assert-PCWatchCodePath {
            $global:PCWatchFake.Asserts++
            if ($global:PCWatchFake.AssertFailAt -eq $global:PCWatchFake.Asserts) { throw 'code path is not safe for a SYSTEM task: test' }
            $true }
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

    It 'an unsafe code path stops the install before any file or the task is touched (exit 20)' {
        New-Item -ItemType Directory -Path $script:mod -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') -Value 'old script'
        Set-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') -Value 'old module'
        $global:PCWatchFake.Task         = '<old task>'
        $global:PCWatchFake.AssertFailAt = 1
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 20
        $ctx.Errors['DataDirLocked'] | Should -BeLike '*not safe*'
        $global:PCWatchFake.Registered | Should -Be 0
        $global:PCWatchFake.Task       | Should -Be '<old task>'
        Get-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') | Should -Be 'old script'
        Get-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') | Should -Be 'old module'
    }

    It 'a code path that is unsafe after the copy restores the old files and leaves the task alone (exit 20)' {
        New-Item -ItemType Directory -Path $script:mod -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') -Value 'old script'
        Set-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') -Value 'old module'
        $global:PCWatchFake.Task         = '<old task>'
        $global:PCWatchFake.AssertFailAt = 2
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 20
        $ctx.Rollback['ScriptInstalled'] | Should -Be 'UNDONE'
        $global:PCWatchFake.Registered | Should -Be 0
        $global:PCWatchFake.Task       | Should -Be '<old task>'
        Get-Content -LiteralPath (Join-Path $script:data 'Invoke-FakeWatch.ps1') | Should -Be 'old script'
        Get-Content -LiteralPath (Join-Path $script:mod 'PCWatch.Core.psd1') | Should -Be 'old module'
        "$($script:mod).bak" | Should -Not -Exist
    }

    It 'installed files that differ from their source are refused (exit 20)' {
        Mock -ModuleName PCWatch.Core Install-PCWatchFiles {
            $i = (& (Get-Module PCWatch.Core) { $script:Install })
            New-Item -ItemType Directory -Path $i.ModuleTarget -Force | Out-Null
            Set-Content -LiteralPath $i.InstallPath -Value 'tampered'
            foreach ($f in 'PCWatch.Core.psd1', 'PCWatch.Core.psm1') { Copy-Item -LiteralPath (Join-Path $i.ModuleSource $f) -Destination (Join-Path $i.ModuleTarget $f) }
        }
        $ctx  = New-Install
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 20
        $ctx.Errors['ScriptInstalled'] | Should -BeLike '*differs from its source*'
        $global:PCWatchFake.Registered | Should -Be 0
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


# ---------------------------------------------------------------------------
# Lockdown: mocked icacls (all platforms)
# ---------------------------------------------------------------------------
Describe 'Set-PCWatchLockdown (mocked icacls)' {
    BeforeEach {
        $script:dir = Join-Path $TestDrive ('l-' + [guid]::NewGuid().ToString('N'))
        $global:IcaclsCalls = [System.Collections.Generic.List[string]]::new()
        $global:IcaclsFailOn = ''
        Mock -ModuleName PCWatch.Core Get-PCWatchExtraSids { @() }
    }
    AfterAll { Remove-Variable -Name IcaclsCalls, IcaclsFailOn -Scope Global -ErrorAction SilentlyContinue }

    It 'an empty folder needs no reset and is not an error' {
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Mock Invoke-PCWatchIcacls { $global:IcaclsCalls.Add(($IcaclsArgs -join ' ')); [pscustomobject]@{ ExitCode = 0; Output = '' } }
            { Set-PCWatchLockdown $D } | Should -Not -Throw
        }
        @($global:IcaclsCalls | Where-Object { $_ -like '*/reset*' }).Count | Should -Be 0
        @($global:IcaclsCalls | Where-Object { $_ -like '*/setowner*/L*/T*' }).Count | Should -Be 1
    }
    It 'a folder with content is reset without following links' {
        New-Item -ItemType Directory -Path $script:dir | Out-Null
        Set-Content -LiteralPath (Join-Path $script:dir 'a.txt') -Value 'x'
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Mock Invoke-PCWatchIcacls { $global:IcaclsCalls.Add(($IcaclsArgs -join ' ')); [pscustomobject]@{ ExitCode = 0; Output = '' } }
            { Set-PCWatchLockdown $D } | Should -Not -Throw
        }
        @($global:IcaclsCalls | Where-Object { $_ -like '*/reset /T /C /Q /L' }).Count | Should -Be 1
    }
    It 'a failed reset of existing content is an error' {
        New-Item -ItemType Directory -Path $script:dir | Out-Null
        Set-Content -LiteralPath (Join-Path $script:dir 'a.txt') -Value 'x'
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Mock Invoke-PCWatchIcacls {
                if ($IcaclsArgs -contains '/reset') { [pscustomobject]@{ ExitCode = 5; Output = 'Access is denied' } }
                else { [pscustomobject]@{ ExitCode = 0; Output = '' } } }
            { Set-PCWatchLockdown $D } | Should -Throw '*icacls reset failed*Access is denied*'
        }
    }
    It 'a failed owner change and a failed grant are errors' {
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Mock Invoke-PCWatchIcacls { [pscustomobject]@{ ExitCode = 1; Output = 'nope' } }
            { Set-PCWatchLockdown $D } | Should -Throw '*icacls setowner failed*'
            Mock Invoke-PCWatchIcacls {
                if ($IcaclsArgs -contains '/grant:r') { [pscustomobject]@{ ExitCode = 1; Output = 'nope' } } else { [pscustomobject]@{ ExitCode = 0; Output = '' } } }
            { Set-PCWatchLockdown $D } | Should -Throw '*icacls grant failed*'
        }
    }
    It 'other accounts that still have a rule on the folder are removed' {
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Mock Get-PCWatchExtraSids { @('S-1-5-21-1-2-3-500') }
            Mock Invoke-PCWatchIcacls { $global:IcaclsCalls.Add(($IcaclsArgs -join ' ')); [pscustomobject]@{ ExitCode = 0; Output = '' } }
            Set-PCWatchLockdown $D
        }
        @($global:IcaclsCalls | Where-Object { $_ -like '* /remove:g *S-1-5-21-1-2-3-500 /Q' }).Count | Should -Be 1
    }
    It '-NoRecurse touches only the folder itself' {
        New-Item -ItemType Directory -Path $script:dir | Out-Null
        Set-Content -LiteralPath (Join-Path $script:dir 'a.txt') -Value 'x'
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Mock Invoke-PCWatchIcacls { $global:IcaclsCalls.Add(($IcaclsArgs -join ' ')); [pscustomobject]@{ ExitCode = 0; Output = '' } }
            Set-PCWatchLockdown $D -NoRecurse
        }
        @($global:IcaclsCalls | Where-Object { $_ -like '*/reset*' -or $_ -like '* /T*' }).Count | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
# Lockdown on real NTFS ACLs (Windows, elevated; the CI runner is both)
# ---------------------------------------------------------------------------
BeforeDiscovery {
    $script:RealAcl = $false
    if ($env:OS -eq 'Windows_NT') {
        $script:RealAcl = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}

Describe 'Lockdown with real NTFS ACLs' -Skip:(-not $script:RealAcl) {
    BeforeEach {
        $script:dir = Join-Path $TestDrive ('real-' + [guid]::NewGuid().ToString('N'))
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:dir) { cmd.exe /c "rmdir `"$($script:dir)\junction`" 2>nul" | Out-Null }
    }

    It 'new install: a fresh folder gets Administrators as owner, protected rules and a clean tree' {
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Set-PCWatchLockdown $D
            $problem = Get-PCWatchAclProblem $D $script:WriteBits -RequireProtected
            if ($problem) { throw ($problem + "`n" + ((& icacls.exe $D) -join "`n") + "`n" + ((Get-Acl -LiteralPath $D).Access | ForEach-Object { '{0} {1} {2} inh={3}' -f $_.IdentityReference, $_.FileSystemRights, $_.AccessControlType, $_.IsInherited }) -join "`n") }
            Test-PCWatchLockdown $D | Should -BeTrue
            ((Test-PCWatchCodeTree $D) -join '; ') | Should -BeNullOrEmpty
        }
    }
    It 'upgrade: old content that users could change is taken back' {
        New-Item -ItemType Directory -Path (Join-Path $script:dir 'modules') -Force | Out-Null
        $f = Join-Path $script:dir 'modules\old.ps1'
        Set-Content -LiteralPath $f -Value 'old'
        & icacls.exe $f /grant '*S-1-5-32-545:(F)' | Out-Null
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            @(Test-PCWatchCodeTree $D).Count | Should -BeGreaterThan 0       # the sanity check sees the open permission
            Set-PCWatchLockdown $D
            ((Test-PCWatchCodeTree $D) -join '; ') | Should -BeNullOrEmpty
            Test-PCWatchLockdown $D | Should -BeTrue
        }
    }
    It 'a link inside the tree is reported and never followed' {
        $target = Join-Path $TestDrive ('target-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        & icacls.exe $target /grant '*S-1-5-32-545:(OI)(CI)F' | Out-Null
        New-Item -ItemType Directory -Path $script:dir -Force | Out-Null
        cmd.exe /c "mklink /J `"$($script:dir)\junction`" `"$target`"" | Out-Null
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir; T = $target } {
            param($D, $T)
            try { Set-PCWatchLockdown $D } catch { Write-Verbose $_.Exception.Message }
            ((Test-PCWatchCodeTree $D) -join ' ') | Should -BeLike '*reparse point*'
            (Get-Acl -LiteralPath $T).Access.IdentityReference.Value | Should -Contain "$(([Security.Principal.SecurityIdentifier]'S-1-5-32-545').Translate([Security.Principal.NTAccount]).Value)"
        }
    }
    It 'a folder below one that normal users control is refused' {
        InModuleScope PCWatch.Core -Parameters @{ D = $script:dir } {
            param($D)
            Set-PCWatchLockdown $D
            { Assert-PCWatchCodePath $D $null } | Should -Throw '*not safe for a SYSTEM task*'
        }
    }
}

Describe 'Findings and collectors' {
    It 'a finding has the fixed shape and a stable id' {
        $f = New-PCWatchFinding -Category 'Disk space' -Level HINT -Title '3 drives are almost full' -Actions 'Free space'
        $f.Schema | Should -Be 1
        $f.Actions | Should -Be @('Free space')
        $f.Id | Should -Match '^disk-space\.[0-9a-f]{8}$'
        # digits are masked, so a changing count keeps the id; another wording does not
        (New-PCWatchFinding -Category 'Disk space' -Level HINT -Title '7 drives are almost full').Id | Should -Be $f.Id
        (New-PCWatchFinding -Category 'Disk space' -Level HINT -Title 'A drive is full').Id | Should -Not -Be $f.Id
        (New-PCWatchFinding -Category 'Disk space' -Level HINT -Title 'x' -Id 'disk.full').Id | Should -Be 'disk.full'
        $f.PSObject.Properties.Name | Should -Contain 'Cause'
        $f.PSObject.Properties.Name | Should -Contain 'Evidence'
    }
    It 'a collector name is registered once' {
        $r = New-PCWatchCollectorRegistry
        Register-PCWatchCollector -Registry $r -Name 'A' -Reader { 1 } -Analyser { @() }
        { Register-PCWatchCollector -Registry $r -Name 'A' -Reader { 1 } -Analyser { @() } } | Should -Throw '*already registered*'
    }
    It 'the runner isolates collectors and sorts the outcome' {
        $r = New-PCWatchCollectorRegistry
        Register-PCWatchCollector -Registry $r -Name 'Good' -Reader { param($c) [pscustomobject]@{ N = $c.N } } `            -Analyser { param($raw, $c) New-PCWatchFinding -Category 'Good' -Level PROBLEM -Title ('n is {0}' -f $raw.N) } `            -Details { param($raw, $c) 'detail line' }
        Register-PCWatchCollector -Registry $r -Name 'Throws' -Reader { throw 'boom' } -Analyser { @() }
        Register-PCWatchCollector -Registry $r -Name 'NoData' -Reader { $null } -Analyser { @() }
        Register-PCWatchCollector -Registry $r -Name 'NoBattery' -Reader { [pscustomobject]@{ NotApplicable = $true } } -Analyser { @() }
        Register-PCWatchCollector -Registry $r -Name 'Off' -Reader { throw 'must not run' } -Analyser { @() } -When { param($c) $false }
        $seen = [Collections.Generic.List[string]]::new()
        $res = Invoke-PCWatchCollectors -Registry $r -Ctx ([pscustomobject]@{ N = 5 }) -Progress { param($i, $n, $name) $seen.Add("$i/$n $name") }
        @($res.Findings).Count | Should -Be 1
        $res.Findings[0].Title | Should -Be 'n is 5'
        $res.Findings[0].Source | Should -Be 'Good'
        $res.NotChecked | Should -Be @('Throws', 'NoData')
        $res.NotApplicable | Should -Be @('NoBattery')
        $res.Details[0].Lines | Should -Be @('detail line')
        $res.Modules | Should -Be 4
        $seen[0] | Should -Be '1/4 Good'
    }
    It 'the runner gives findings of older shape an id and a source' {
        $r = New-PCWatchCollectorRegistry
        Register-PCWatchCollector -Registry $r -Name 'Old' -Reader { 1 } -Analyser { [pscustomobject]@{ Category = 'Old'; Level = 'HINT'; Title = 'old 2'; Actions = @() } }
        $f = (Invoke-PCWatchCollectors -Registry $r -Ctx $null).Findings[0]
        $f.Source | Should -Be 'Old'
        $f.Id | Should -Be (Get-PCWatchFindingId 'Old' 'old 9')
    }
    It 'collector files load from a folder, a broken one is reported by name' {
        $d = Join-Path $TestDrive 'collectors'
        $null = New-Item -ItemType Directory $d
        Set-Content (Join-Path $d 'a.ps1') -Value '@{ Name = "FromFile"; Reader = { 1 }; Analyser = { param($raw, $c) New-PCWatchFinding -Category "F" -Level HINT -Title "hi" } }'
        Set-Content (Join-Path $d 'b.ps1') -Value 'throw "broken"'
        Set-Content (Join-Path $d 'c.txt') -Value 'ignored'
        $r = New-PCWatchCollectorRegistry
        Import-PCWatchCollectors $r $d | Should -Be @('b.ps1')
        @($r.Collectors).Count | Should -Be 1
        (Invoke-PCWatchCollectors -Registry $r -Ctx $null).Findings[0].Source | Should -Be 'FromFile'
        @(Import-PCWatchCollectors $r (Join-Path $TestDrive 'missing')).Count | Should -Be 0
    }
}

Describe 'Collector command names' {
    It 'the runner calls a collector part given as a name through -Invoker' {
        $r = New-PCWatchCollectorRegistry
        Register-PCWatchCollector -Registry $r -Name 'Named' -Reader 'Read-It' -Analyser 'Analyse-It' -Details 'Detail-It'
        $calls = [Collections.Generic.List[string]]::new()
        $invoker = { param($Name, $First, $Second) $calls.Add("$Name/$($PSBoundParameters.ContainsKey('Second'))"); if ($Name -eq 'Analyse-It') { New-PCWatchFinding -Category 'N' -Level HINT -Title 't' } else { 1 } }.GetNewClosure()
        $res = Invoke-PCWatchCollectors -Registry $r -Ctx 'c' -Invoker $invoker
        $calls | Should -Be @('Read-It/False', 'Analyse-It/True', 'Detail-It/True')
        $res.Findings[0].Source | Should -Be 'Named'
    }
}

Describe 'Anonymising text' {
    BeforeAll {
        $script:Ue = [string][char]0xFC
        function Hide ([string]$Text, [string[]]$Names = @(), [string[]]$Hosts = @()) {
            ConvertTo-PCWatchAnonymousText -Anonymizer (New-PCWatchAnonymizer -Names $Names -Hosts $Hosts -KeepHosts '(?i)(?:^|\.)example\.org$' -KeepNumbers '^610\d{6}$') -Text $Text
        }
    }
    It 'masks <In>' -ForEach @(
        @{ In = 'C:\Users\max.m\x.log and max.m again'; Out = 'C:\Users\<NAME-1>\x.log and <NAME-1> again' }
        @{ In = 'https://www.example.org/a?session=1'; Out = 'https://www.example.org/a?<QUERY><SECRET>' }
        @{ In = 'https://u:pw@www.example.org/a'; Out = 'https://<SECRET>@www.example.org/a' }
        @{ In = 'password=a,b;c d'; Out = 'password=<SECRET>' }
        @{ In = '{"password":"a\"b","port":1}'; Out = '{"password":"<SECRET>","port":1}' }
        @{ In = 'Authorization: Bearer abc.def'; Out = 'Authorization: <SECRET>' }
        @{ In = 'mail a.b@example.com!'; Out = 'mail <MAIL-1>!' }
        @{ In = 'to 192.168.1.23, 127.0.0.1'; Out = 'to <IP-1>, 127.0.0.1' }
        @{ In = 'from fe80::1c2d:3e4f at 12:52:03'; Out = 'from <IP-1> at 12:52:03' }
        @{ In = 'mac 00:11:22:33:44:55'; Out = 'mac <ID-1>' }
        @{ In = 'host nas01.lan:8080 refused'; Out = 'host <HOST-1>:8080 refused' }
        @{ In = '<Name>Max Muster</Name>'; Out = '<Name><TEXT></Name>' }
        @{ In = 'id 12 345 678 901, no 93/815/08152'; Out = 'id <NUMBER-1>, no <NUMBER-2>' }
        @{ In = 'code 610001050, 1012345678'; Out = 'code 610001050, <NUMBER-1>' }
        @{ In = 'loading "C:\x\Max Muster.pfx"'; Out = 'loading "C:\x\<FILE-1>.pfx"' }
    ) { Hide $In | Should -Be $Out }
    It 'leaves <_> alone' -ForEach @(
        'at java.net.Socket.connect(Socket.java:633)', '2026-01-10 08:15:01,120 INFO [main] a.b.C - started', '27.12.2026 08:15 Error 0x80100069',
        'port=24848 timeout:30000', 'os.name=Windows 11, java.version=17.0.9', 'http://localhost:24848/status', 'CKR_PIN_INCORRECT', 'C:\Users\Public\x'
    ) { Hide $_ | Should -Be $_ }
    It 'masks a known name in every spelling' {
        $moji = [Text.Encoding]::GetEncoding(28591).GetString([Text.Encoding]::UTF8.GetBytes("M${Ue}ller"))
        $r = Hide "M${Ue}ller, MUELLER, $moji, M%C3%BCller, xm${Ue}llerx" "Max M${Ue}ller"
        $r | Should -Not -Match "(?i)ller"
    }
    It 'masks a short name only as a word' { Hide 'Jo joins Jo' 'Jo' | Should -Be '<NAME-1> joins <NAME-1>' }
    It 'does not mask everyday words that are also account names' { Hide 'user started, admin ok' 'user', 'admin' | Should -Be 'user started, admin ok' }
    It 'gives a computer one placeholder' { Hide 'on LAB-PC01 and lab-pc01.x' @() 'LAB-PC01' | Should -Be 'on <HOST-1> and <HOST-1>.x' }
    It 'is stable: a second pass changes nothing' {
        $once = Hide "user=max, CN=Max Muster, O=Muster GmbH, 192.168.1.2 https://a.example.net/x?y=z"
        Hide $once | Should -Be $once
    }
    It 'counts what it masked and takes an empty text' {
        $a = New-PCWatchAnonymizer
        ConvertTo-PCWatchAnonymousText -Anonymizer $a -Text '' | Should -Be ''
        $null = ConvertTo-PCWatchAnonymousText -Anonymizer $a -Text '192.168.1.2 192.168.1.2'
        $a.Counts['IP'] | Should -Be 2
        $a.Map.Count | Should -Be 1
    }
}
