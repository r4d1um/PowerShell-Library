# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-SpoolerWatch.ps1.
# Nothing here touches a real spooler: every system access (service, jobs, spool folder,
# event log, notification) is mocked, the spool folder is a folder in $TestDrive.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-SpoolerWatch.ps1"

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

Describe 'Small helpers' {
    It 'maps CIM start modes back to Set-Service start types' {
        ConvertTo-StartupType 'Auto'     | Should -Be 'Automatic'
        ConvertTo-StartupType 'Manual'   | Should -Be 'Manual'
        ConvertTo-StartupType 'Disabled' | Should -Be 'Disabled'
    }
    It 'stores the monitor settings in the task arguments, the notify URL only when given' {
        Get-TaskArguments 60 5 30 '' | Should -Be @('-MaxJobAgeMinutes', 60, '-ErrorGraceMinutes', 5, '-KeepDays', 30)
        @(Get-TaskArguments 60 5 30 'https://notify.example.invalid/t')[-2..-1] | Should -Be @('-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'SpoolerWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'SpoolerWatch' } | Should -Not -Throw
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

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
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
        $null = Invoke-PCWatchRun $ctx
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
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        $ctx.Repairs  | Should -Contain 'spooler restarted (Stopped)'
        Should -Invoke Restart-Spooler -Times 1 -Exactly
    }

    It 'a hung spooler (running, not answering) gets restarted (exit 0)' {
        $script:sys.Responds = $false
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        $ctx.Repairs  | Should -Contain 'spooler restarted (not responding)'
    }

    It 'a disabled spooler is set back to Automatic and started (exit 0)' {
        $script:sys.StartMode = 'Disabled'
        $script:sys.State     = 'Stopped'
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx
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
        $null = Invoke-PCWatchRun $ctx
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
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode                     | Should -Be 30
        $ctx.Rollback['SpoolerHealthy']   | Should -Be 'KEEP'
        $ctx.Rollback['StuckJobsCleared'] | Should -Be 'UNDONE'
        Join-Path $script:spool '00012.SPL' | Should -Exist
    }

    Context 'rollback when a file step fails' {
        BeforeEach {
            $script:moves   = 0
            $script:failOn  = @()
            $script:failBack = ''
            $script:startsFail = 0
            Mock Move-Item {
                param($LiteralPath, $Destination)
                $script:moves++
                if ($script:failOn -contains $script:moves) { throw 'disk error' }
                if ($script:failBack -and $LiteralPath -like '*quarantine*' -and (Split-Path -Leaf $LiteralPath) -eq $script:failBack) { throw 'disk error (restore)' }
                [System.IO.File]::Move($LiteralPath, $Destination)     # the real move, without re-entering the mock
            }
            Mock Start-Spooler {
                if ($script:startsFail -gt 0) { $script:startsFail--; throw 'start failed' }
                $script:sys.State = 'Running'; $script:sys.Starts++
            }
            Mock Get-RawPrintJobs {
                @(Get-ChildItem -LiteralPath $script:spool -File -Filter '*.SPL' | ForEach-Object { New-SampleJob ([int]($_.BaseName)) 120 'Error' })
            }
            $null = New-SpoolFile $script:spool '00012.SPL' 120
            $null = New-SpoolFile $script:spool '00013.SPL' 120
        }

        It 'the first move fails: the spooler is running again, nothing is lost (exit 30)' {
            $script:failOn = @(1)
            $ctx  = New-ScriptContext -Data $script:data -MaxAge 60 -Grace 5
            $ctx.Json = $true
            $null = Invoke-PCWatchRun $ctx
            $ctx.ExitCode | Should -Be 30
            $ctx.Rollback['StuckJobsCleared'] | Should -Be 'UNDONE'
            $script:sys.State | Should -Be 'Running'
            Join-Path $script:spool '00012.SPL' | Should -Exist
            Join-Path $script:spool '00013.SPL' | Should -Exist
        }
        It 'a later move fails: the files already moved come back (exit 30)' {
            $script:failOn = @(2)
            $ctx  = New-ScriptContext -Data $script:data -MaxAge 60 -Grace 5
            $ctx.Json = $true
            $null = Invoke-PCWatchRun $ctx
            $ctx.ExitCode | Should -Be 30
            $ctx.Rollback['StuckJobsCleared'] | Should -Be 'UNDONE'
            $script:sys.State | Should -Be 'Running'
            Join-Path $script:spool '00012.SPL' | Should -Exist
            Join-Path $script:spool '00013.SPL' | Should -Exist
        }
        It 'a service that was stopped before stays stopped after the rollback (exit 30)' {
            $script:sys.State = 'Stopped'
            $script:failOn = @(2)
            $ctx  = New-ScriptContext -Data $script:data -MaxAge 60 -Grace 5
            $ctx.Json = $true
            $null = Invoke-PCWatchRun $ctx
            $ctx.ExitCode | Should -Be 30
            $ctx.Rollback['StuckJobsCleared'] | Should -Be 'UNDONE'
            $script:sys.State | Should -Be 'Stopped'
            Join-Path $script:spool '00012.SPL' | Should -Exist
        }
        It 'a failed restore is reported as incomplete (exit 35) but the service is still brought back' {
            $script:startsFail = 1        # Start-Spooler after the moves fails -> rollback
            $script:failBack   = '00012.SPL'   # this file cannot be moved back
            $ctx  = New-ScriptContext -Data $script:data -MaxAge 60 -Grace 5
            $ctx.Json = $true
            $null = Invoke-PCWatchRun $ctx
            $ctx.ExitCode | Should -Be 35
            $ctx.Rollback['StuckJobsCleared'] | Should -BeLike 'FAILED*restore*'
            $script:sys.State | Should -Be 'Running'
            Join-Path $script:spool '00013.SPL' | Should -Exist
        }
    }

    It 'not on Windows: stops in Preflight (exit 10) and touches nothing' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Stop-Spooler         -Times 0 -Exactly
        Should -Invoke Restart-Spooler      -Times 0 -Exactly
        Should -Invoke Set-SpoolerStartMode -Times 0 -Exactly
    }

    It '-WhatIf changes nothing' {
        $script:sys.State = 'Stopped'
        $ctx  = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx -WhatIf
        Should -Invoke Restart-Spooler -Times 0 -Exactly
        $script:sys.State | Should -Be 'Stopped'
    }

    It 'a whole run as the scheduled task does it: status as SpoolerWatch, repair in event log and notified' {
        $script:sys.State = 'Stopped'
        $ctx  = New-ScriptContext -Data $script:data
        $null = Invoke-PCWatchScript -Context $ctx -Name 'SpoolerWatch' -Version $script:Version -DataDir $script:data `
                    -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Spooler OK' -HousekeepFolders 'logs', 'quarantine' -Json
        $ctx.ExitCode | Should -Be 0
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script  | Should -Be 'SpoolerWatch'
        $last.version | Should -Be $script:Version
        @($last.repairs) | Should -Be @('spooler restarted (Stopped)')
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 1 -Exactly -ParameterFilter {
            $Source -eq 'SpoolerWatch' -and $Type -eq 'Warning' -and $Id -eq 1001 -and $Text -eq 'Repaired: spooler restarted (Stopped)' }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'a healthy run reports Spooler OK and sends nothing' {
        $ctx  = New-ScriptContext -Data $script:data
        $null = Invoke-PCWatchScript -Context $ctx -Name 'SpoolerWatch' -DataDir $script:data `
                    -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Spooler OK' -Json
        (Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json).exitCode | Should -Be 0
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 0 -Exactly
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent       -Times 0 -Exactly
    }
}
