# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-SpoolerWatch.ps1.
# Nothing here touches a real spooler: every system access (service, jobs, spool folder,
# event log, notification) is mocked, the spool folder is a folder in $TestDrive.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-SpoolerWatch.ps1"

    function New-FakeCheck ([State]$State, [string]$Phase, [bool]$Pass, [switch]$Optional, [switch]$Throws) {
        $box = @{ Pass = $Pass; Calls = 0 }
        [pscustomobject]@{
            State = $State; Phase = $Phase; Optional = $Optional.IsPresent; Hint = "fake $State"; Box = $box
            Test  = if ($Throws) { { throw 'boom' } } else { { $box.Calls++; $box.Pass }.GetNewClosure() }
        }
    }

    function New-FakeTask ([State]$State, [string]$Phase, [State]$Requires = 'None', [switch]$Fails,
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
        $ctx = New-CheckContext -Checks $Checks -Tasks $Tasks
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }

    # Sample print job as Get-RawPrintJobs returns it (made-up printer and documents).
    function New-SampleJob ([int]$Id, [int]$Age, [string]$Status = 'Normal') {
        [pscustomobject]@{ Printer = 'Office-Laser'; Id = $Id; Status = $Status; AgeMinutes = $Age; Document = "doc-$Id.pdf" }
    }

    # Spool file in the fake spool folder with a given age.
    function New-SpoolFile ([string]$Dir, [string]$Name, [int]$AgeMinutes) {
        $p = Join-Path $Dir $Name
        Set-Content -LiteralPath $p -Value 'spool data'
        (Get-Item -LiteralPath $p).LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes(-$AgeMinutes)
        $p
    }
}

# ---------------------------------------------------------------------------
# Engine (from the powershell-check-script template, with this script's states)
# ---------------------------------------------------------------------------
Describe 'Engine: Preflight' {
    It 'sets exactly the bits whose check passed and blocks on a missing one' {
        $ctx = New-FakeContext -Checks @(
            (New-FakeCheck SpoolerServiceFound Preflight $true), (New-FakeCheck SpoolDirFound Preflight $false))
        { Invoke-Preflight $ctx } | Should -Throw '*Preflight blocked*SpoolDirFound*'
        $ctx.State | Should -Be ([State]::SpoolerServiceFound)
    }
    It 'does not block on a failed optional check' {
        $ctx = New-FakeContext -Checks @(
            (New-FakeCheck SpoolerServiceFound Preflight $true), (New-FakeCheck SpoolerWasRunning Preflight $false -Optional))
        { Invoke-Preflight $ctx } | Should -Not -Throw
    }
    It 'records a throwing check as error' {
        $ctx = New-FakeContext -Checks @(New-FakeCheck SpoolerServiceFound Preflight $true -Throws)
        { Invoke-Preflight $ctx } | Should -Throw
        $ctx.Errors['SpoolerServiceFound'] | Should -Be 'boom'
    }
    It 'with -PreflightOnly runs no task and no later check' {
        $task = New-FakeTask QuarantineReady Prepare
        $post = New-FakeCheck SpoolerIsRunning Post $true
        $ctx  = New-FakeContext -Checks @((New-FakeCheck SpoolerServiceFound Preflight $true), $post) -Tasks @($task)
        $null = Invoke-Main $ctx -PreflightOnly
        $ctx.ExitCode   | Should -Be 0
        $task.Box.Runs  | Should -Be 0
        $post.Box.Calls | Should -Be 0
    }
}

Describe 'Engine: Prepare' {
    It 'runs the tasks first, then the Prepare checks' {
        $log = [System.Collections.Generic.List[string]]::new()
        $chk = New-FakeCheck QuarantineWritable Prepare $true
        $ctx = New-FakeContext -Checks @($chk) -Tasks @(New-FakeTask QuarantineReady Prepare -Log $log)
        Invoke-Prepare $ctx
        $log           | Should -Be @('QuarantineReady')
        $chk.Box.Calls | Should -Be 1
        $ctx.State     | Should -Be ([State]'QuarantineReady, QuarantineWritable')
    }
    It 'refuses a task whose Requires mask is not set' {
        $task = New-FakeTask StuckJobsCleared Prepare -Requires QuarantineReady
        $ctx  = New-FakeContext -Tasks @($task)
        { Invoke-Prepare $ctx } | Should -Throw '*StuckJobsCleared blocked*QuarantineReady*'
        $task.Box.Runs | Should -Be 0
    }
    It 'a failing Prepare check stops before Execute (exit 20)' {
        $exec = New-FakeTask StuckJobsCleared Execute
        $ctx  = New-FakeContext -Checks @(New-FakeCheck QuarantineWritable Prepare $false) -Tasks @($exec)
        $null = Invoke-Main $ctx
        $ctx.ExitCode  | Should -Be 20
        $exec.Box.Runs | Should -Be 0
    }
}

Describe 'Engine: Execute and Post' {
    It 'runs all Execute tasks in order, then the Post checks (exit 0)' {
        $log = [System.Collections.Generic.List[string]]::new()
        $ctx = New-FakeContext -Checks @(New-FakeCheck SpoolerIsRunning Post $true) -Tasks @(
            (New-FakeTask StartTypeAuto Execute -Log $log), (New-FakeTask SpoolerHealthy Execute -Log $log))
        $null = Invoke-Main $ctx
        $log          | Should -Be @('StartTypeAuto', 'SpoolerHealthy')
        $ctx.ExitCode | Should -Be 0
    }
    It 'stops at a failing task but still runs the Post checks (exit 30)' {
        $next = New-FakeTask SpoolerHealthy Execute
        $post = New-FakeCheck SpoolerIsRunning Post $false
        $ctx  = New-FakeContext -Checks @($post) -Tasks @((New-FakeTask StartTypeAuto Execute -Fails), $next)
        $null = Invoke-Main $ctx
        $ctx.ExitCode   | Should -Be 30
        $next.Box.Runs  | Should -Be 0
        $post.Box.Calls | Should -Be 1
    }
    It 'a failing Post check gives exit 40' {
        $ctx  = New-FakeContext -Checks @(New-FakeCheck NoStuckJobs Post $false) -Tasks @(New-FakeTask StuckJobsCleared Execute)
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 40
    }
}

Describe 'Engine: Rollback and Commit' {
    It 'undoes every task that ran, newest first, including the failed one (exit 30)' {
        $log = [System.Collections.Generic.List[string]]::new()
        $ctx = New-FakeContext -Tasks @(
            (New-FakeTask QuarantineReady Prepare -Undoable -Log $log),
            (New-FakeTask StuckJobsCleared Execute -Undoable -Fails -Log $log))
        $null = Invoke-Main $ctx
        $log          | Should -Be @('QuarantineReady', 'StuckJobsCleared', 'undo StuckJobsCleared', 'undo QuarantineReady')
        $ctx.ExitCode | Should -Be 30
        $ctx.State    | Should -Be ([State]::None)
    }
    It 'does not undo a task that was blocked and never ran (exit 20)' {
        $blocked = New-FakeTask QuarantineReady Prepare -Requires SpoolDirFound -Undoable
        $ctx  = New-FakeContext -Tasks @($blocked)
        $null = Invoke-Main $ctx
        $ctx.ExitCode      | Should -Be 20
        $blocked.Box.Undos | Should -Be 0
    }
    It 'a failed Post check rolls back too (exit 40)' {
        $t    = New-FakeTask StuckJobsCleared Execute -Undoable
        $ctx  = New-FakeContext -Checks @(New-FakeCheck NoStuckJobs Post $false) -Tasks @($t)
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 40
        $t.Box.Undos  | Should -Be 1
    }
    It 'keeps rolling back when an Undo fails and adds 5 to the exit code (35)' {
        $older = New-FakeTask QuarantineReady Prepare -Undoable
        $ctx   = New-FakeContext -Tasks @($older, (New-FakeTask StuckJobsCleared Execute -UndoFails -Fails))
        $null  = Invoke-Main $ctx
        $ctx.ExitCode                     | Should -Be 35
        $older.Box.Undos                  | Should -Be 1
        $ctx.Rollback['StuckJobsCleared'] | Should -BeLike 'FAILED*'
    }
    It 'marks a task without Undo as KEEP' {
        $ctx  = New-FakeContext -Tasks @((New-FakeTask QuarantineReady Prepare), (New-FakeTask SpoolerHealthy Execute -Fails))
        $null = Invoke-Main $ctx
        $ctx.Rollback['QuarantineReady'] | Should -Be 'KEEP'
        $ctx.ExitCode                    | Should -Be 30
    }
    It 'with -NoRollback keeps all changes' {
        $t    = New-FakeTask QuarantineReady Prepare -Undoable
        $ctx  = New-FakeContext -Tasks @($t, (New-FakeTask SpoolerHealthy Execute -Fails))
        $null = Invoke-Main $ctx -NoRollback
        $t.Box.Undos | Should -Be 0
    }
    It 'runs Commit only when everything passed, and no Undo' {
        $t    = New-FakeTask QuarantineReady Prepare -Undoable -Committable
        $ctx  = New-FakeContext -Tasks @($t)
        $null = Invoke-Main $ctx
        $ctx.ExitCode  | Should -Be 0
        $t.Box.Commits | Should -Be 1
        $t.Box.Undos   | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'Select-StuckJobs' {
    It 'treats jobs older than the max age as stuck, whatever their status' {
        $r = Select-StuckJobs @((New-SampleJob 1 61 'Printing'), (New-SampleJob 2 59 'Printing')) 60 5
        @($r | ForEach-Object { $_.Id }) | Should -Be @(1)
    }
    It 'treats Error, Deleting and Blocked jobs as stuck after the grace time only' {
        $jobs = @((New-SampleJob 1 6 'Error, Printing'), (New-SampleJob 2 4 'Error'),
                  (New-SampleJob 3 10 'Deleting'), (New-SampleJob 4 10 'Blocked'), (New-SampleJob 5 10 'Paused'))
        $r = Select-StuckJobs $jobs 60 5
        @($r | ForEach-Object { $_.Id }) | Should -Be @(1, 3, 4)
    }
    It 'returns an empty list for no jobs' {
        @(Select-StuckJobs @() 60 5).Count    | Should -Be 0
        @(Select-StuckJobs $null 60 5).Count  | Should -Be 0
    }
}

Describe 'Select-SpoolFiles' {
    BeforeAll {
        $now   = [DateTime]::UtcNow
        $files = @('00012.SPL', '00012.SHD', 'FP00012.SPL', '100012.SPL', '00013.SPL') | ForEach-Object {
            [pscustomobject]@{ Name = $_; FullName = "X:\spool\$_"; LastWriteTimeUtc = $now }
        }
        $old = [pscustomobject]@{ Name = '00099.SHD'; FullName = 'X:\spool\00099.SHD'; LastWriteTimeUtc = $now.AddHours(-5) }
    }
    It 'picks all files of a stuck job id, but not a longer id ending in the same digits' {
        $r = Select-SpoolFiles $files @(12) $now.AddHours(-1)
        @($r | ForEach-Object { $_.Name }) | Should -Be @('00012.SPL', '00012.SHD', 'FP00012.SPL')
    }
    It 'picks orphaned files older than the cutoff' {
        $r = Select-SpoolFiles (@($files) + $old) @() $now.AddHours(-1)
        @($r | ForEach-Object { $_.Name }) | Should -Be @('00099.SHD')
    }
    It 'returns nothing when nothing is stuck or old' {
        @(Select-SpoolFiles $files @() $now.AddHours(-1)).Count | Should -Be 0
    }
}

Describe 'Notification and messages' {
    It 'notifies every repair' {
        Test-ShouldNotify @{ exitCode = 0 } @{ exitCode = 0; repairs = @('spooler restarted (Stopped)') } | Should -BeTrue
    }
    It 'notifies a first failure, but not the same failure again' {
        Test-ShouldNotify $null          @{ exitCode = 40; repairs = @() } | Should -BeTrue
        Test-ShouldNotify @{ exitCode = 40 } @{ exitCode = 40; repairs = @() } | Should -BeFalse
    }
    It 'notifies the recovery from a failure, but not a quiet OK' {
        Test-ShouldNotify @{ exitCode = 40 } @{ exitCode = 0; repairs = @() } | Should -BeTrue
        Test-ShouldNotify @{ exitCode = 0 }  @{ exitCode = 0; repairs = @() } | Should -BeFalse
        Test-ShouldNotify $null              @{ exitCode = 0; repairs = @() } | Should -BeFalse
    }
    It 'formats OK, repaired and failed runs' {
        Format-RunMessage @{ exitCode = 0; repairs = @() } | Should -Be 'Spooler OK'
        Format-RunMessage @{ exitCode = 0; repairs = @('a', 'b') } | Should -Be 'Repaired: a; b'
        Format-RunMessage @{ exitCode = 40; step = 'Post'; error = 'x'; repairs = @() } | Should -Be 'FAILED in Post (exit 40): x'
    }
    It 'maps CIM start modes back to Set-Service start types' {
        ConvertTo-StartupType 'Auto'     | Should -Be 'Automatic'
        ConvertTo-StartupType 'Manual'   | Should -Be 'Manual'
        ConvertTo-StartupType 'Disabled' | Should -Be 'Disabled'
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake spooler
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake spooler)' {
    BeforeEach {
        $script:sys   = @{ State = 'Running'; StartMode = 'Auto'; Responds = $true; Stops = 0; Starts = 0; Restarts = 0; Fixes = $true }
        $script:spool = Join-Path $TestDrive ('spool-' + [guid]::NewGuid().ToString('N'))
        $script:data  = Join-Path $TestDrive ('data-'  + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:spool | Out-Null

        Mock Test-IsWindows   { $true }
        Mock Test-IsAdmin     { $true }
        Mock Test-PrintModule { $true }
        Mock Get-SpoolDir     { $script:spool }
        Mock Get-SpoolerInfo  { [pscustomobject]@{ Exists = $true; State = $script:sys.State; StartMode = $script:sys.StartMode } }
        Mock Test-SpoolerResponds { $script:sys.State -eq 'Running' -and $script:sys.Responds }
        Mock Get-RawPrintJobs { @() }
        Mock Stop-Spooler     { $script:sys.State = 'Stopped'; $script:sys.Stops++ }
        Mock Start-Spooler    { $script:sys.State = 'Running'; $script:sys.Starts++ }
        Mock Restart-Spooler  {
            $script:sys.Restarts++
            $script:sys.State = 'Running'
            if ($script:sys.Fixes) { $script:sys.Responds = $true }
        }
        Mock Set-SpoolerStartMode { $script:sys.StartMode = if ($Mode -eq 'Automatic') { 'Auto' } else { $Mode } }
    }

    It 'a healthy spooler: all green, nothing repaired, no quarantine left behind' {
        $ctx  = New-ScriptContext -Data $script:data -MaxAge 60 -Grace 5
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        Should -Invoke Restart-Spooler -Times 0 -Exactly
        Should -Invoke Stop-Spooler    -Times 0 -Exactly
        @(Get-ChildItem -LiteralPath (Join-Path $script:data 'quarantine') -ErrorAction SilentlyContinue).Count | Should -Be 0
    }

    It 'a stopped spooler gets restarted (exit 0)' {
        $script:sys.State = 'Stopped'
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 0
        $ctx.Repairs  | Should -Contain 'spooler restarted (Stopped)'
        Should -Invoke Restart-Spooler -Times 1 -Exactly
    }

    It 'a hung spooler (running, not answering) gets restarted (exit 0)' {
        $script:sys.Responds = $false
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 0
        $ctx.Repairs  | Should -Contain 'spooler restarted (not responding)'
    }

    It 'a disabled spooler is set back to Automatic and started (exit 0)' {
        $script:sys.StartMode = 'Disabled'
        $script:sys.State     = 'Stopped'
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode        | Should -Be 0
        $script:sys.StartMode | Should -Be 'Auto'
        $ctx.Repairs         | Should -Contain 'start type Disabled -> Automatic'
    }

    It 'a stuck job is moved to quarantine, a fresh job stays (exit 0)' {
        $null = New-SpoolFile $script:spool '00012.SPL' 120
        $null = New-SpoolFile $script:spool '00012.SHD' 120
        $null = New-SpoolFile $script:spool '00013.SPL' 1
        Mock Get-RawPrintJobs {
            $jobs = @(New-SampleJob 13 1 'Printing')
            if (Test-Path -LiteralPath (Join-Path $script:spool '00012.SPL')) { $jobs += New-SampleJob 12 120 'Error' }
            $jobs
        }
        $ctx  = New-ScriptContext -Data $script:data -MaxAge 60 -Grace 5
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 0
        Join-Path $script:spool '00012.SPL' | Should -Not -Exist
        Join-Path $script:spool '00013.SPL' | Should -Exist
        @(Get-ChildItem -LiteralPath (Join-Path $script:data 'quarantine') -Recurse -File |
            ForEach-Object { $_.Name } | Sort-Object) | Should -Be @('00012.SHD', '00012.SPL')
        $script:sys.Stops  | Should -Be 1
        $script:sys.Starts | Should -Be 1
        $ctx.Repairs | Should -Contain 'cleared 1 stuck job(s), moved 2 spool file(s) to quarantine'
    }

    It 'when the restart does not help, the moved files are put back (exit 30, rollback)' {
        $null = New-SpoolFile $script:spool '00012.SPL' 120
        $script:sys.Responds = $false
        $script:sys.Fixes    = $false
        Mock Get-RawPrintJobs {
            if (Test-Path -LiteralPath (Join-Path $script:spool '00012.SPL')) { @(New-SampleJob 12 120 'Error') } else { @() }
        }
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode                     | Should -Be 30
        $ctx.Rollback['SpoolerHealthy']   | Should -Be 'KEEP'
        $ctx.Rollback['StuckJobsCleared'] | Should -Be 'UNDONE'
        Join-Path $script:spool '00012.SPL' | Should -Exist
    }

    It 'not on Windows: stops in Preflight (exit 10) and touches nothing' {
        Mock Test-IsWindows { $false }
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Stop-Spooler         -Times 0 -Exactly
        Should -Invoke Restart-Spooler      -Times 0 -Exactly
        Should -Invoke Set-SpoolerStartMode -Times 0 -Exactly
    }

    It '-WhatIf changes nothing' {
        $script:sys.State = 'Stopped'
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-Main $ctx -WhatIf
        Should -Invoke Restart-Spooler -Times 0 -Exactly
        $script:sys.State | Should -Be 'Stopped'
    }
}

Describe 'After a monitor run (status, event log, notification)' {
    BeforeAll {
        # A context as Invoke-Main leaves it behind after a run.
        function New-DoneContext ([int]$Exit, [string[]]$Repairs) {
            $ctx = New-CheckContext -Checks @() -Tasks @()
            $ctx.Json     = $true
            $ctx.ExitCode = $Exit
            $ctx.Repairs  = [System.Collections.Generic.List[string]]::new()
            foreach ($r in $Repairs) { $ctx.Repairs.Add($r) }
            $ctx.Cfg = @{ DataDir = $script:data }
            if ($Exit -ne 0) { $ctx.Step = 'Post'; $ctx.Errors['_step'] = 'Post blocked' }
            $ctx
        }
    }

    BeforeEach {
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:data | Out-Null
        Mock Write-SpoolerEvent {}
        Mock Send-Notification  {}
        $NotifyUrl = 'https://notify.example.invalid/topic'
        $KeepDays  = 30
    }

    It 'writes one JSON line per run and last.json' {
        Complete-MonitorRun (New-DoneContext 0 @())
        Complete-MonitorRun (New-DoneContext 0 @())
        $lines = @(Get-ChildItem -LiteralPath (Join-Path $script:data 'logs') -Filter 'status-*.jsonl' |
                   Get-Content)
        $lines.Count | Should -Be 2
        ($lines[0] | ConvertFrom-Json).exitCode | Should -Be 0
        Join-Path $script:data 'last.json'     | Should -Exist
        Join-Path $script:data 'last.json.tmp' | Should -Not -Exist
    }

    It 'a repair goes to the event log as warning and is notified' {
        Complete-MonitorRun (New-DoneContext 0 @('spooler restarted (Stopped)'))
        Should -Invoke Write-SpoolerEvent -Times 1 -Exactly -ParameterFilter { $Type -eq 'Warning' -and $Id -eq 1001 }
        Should -Invoke Send-Notification  -Times 1 -Exactly
    }

    It 'the same failure twice is logged twice but notified once' {
        Complete-MonitorRun (New-DoneContext 40 @())
        Complete-MonitorRun (New-DoneContext 40 @())
        Should -Invoke Write-SpoolerEvent -Times 2 -Exactly -ParameterFilter { $Type -eq 'Error' }
        Should -Invoke Send-Notification  -Times 1 -Exactly
    }

    It 'without -NotifyUrl nothing is sent' {
        $NotifyUrl = ''
        Complete-MonitorRun (New-DoneContext 40 @())
        Should -Invoke Send-Notification -Times 0 -Exactly
    }
}
