# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-RebootWatch.ps1.
# Nothing here reads a real event log or registry: System log events come from
# tests/fixtures/*.json, boot time, Fast Startup and pending-restart values from a fake PC
# (hashtable), the clock is fixed at 2026-12-01 12:00 UTC. Windows/admin checks, event log
# writing and notification are mocked in PCWatch.Core.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-RebootWatch.ps1"

    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:Now      = [DateTime]::new(2026, 12, 1, 12, 0, 0, [DateTimeKind]::Utc)
    $script:Reset    = 'unexpected shutdown - power loss, hard reset or freeze (Windows started again 2026-11-27 18:31 UTC)'
    $script:Blue     = 'bluescreen 0x0000009F DRIVER_POWER_STATE_FAILURE (Windows started again 2026-11-29 07:45 UTC)'
    $script:Button   = 'switched off by holding the power button (Windows started again 2026-11-30 21:10 UTC)'

    # System log events as Get-SystemEvents returns them. Windows PowerShell 5.1's
    # ConvertFrom-Json writes a whole array as ONE object to the pipeline, so it is assigned
    # first and enumerated with foreach, never piped on directly.
    function Read-EventFixture ([string]$File) {
        $parsed = Get-Content -LiteralPath (Join-Path $script:Fixtures $File) -Raw | ConvertFrom-Json
        @(foreach ($e in @($parsed)) {
            $data = @{}
            foreach ($p in $e.data.PSObject.Properties) { $data[$p.Name] = [string]$p.Value }
            [pscustomobject]@{ Id = [int]$e.id; Provider = [string]$e.provider; TimeUtc = ConvertTo-UtcDate $e.timeUtc; Data = $data }
        })
    }

    function New-FakeEvent ([int]$Id, [string]$Provider, [DateTime]$TimeUtc, [hashtable]$Data = @{}) {
        [pscustomobject]@{ Id = $Id; Provider = $Provider; TimeUtc = $TimeUtc; Data = $Data }
    }

    function New-Context {
        $ctx = New-ScriptContext -MaxUptime 14 -Crash 7 -RebootGrace 3
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'Crash events' {
    It 'groups the events of one restart and tells bluescreen, power button and hard reset apart' {
        $i = @(Get-CrashIncidents (Read-EventFixture 'events-crashes.json'))
        @($i | ForEach-Object { $_.Kind }) | Should -Be @('Unexpected', 'Unexpected', 'Bluescreen', 'PowerButton')
        $i[2].BugCheck | Should -Be 0x9F
        $i[2].TimeUtc  | Should -Be ([DateTime]::new(2026, 11, 29, 7, 45, 10, [DateTimeKind]::Utc))
    }
    It 'reports the unplanned restarts of the last 7 days, oldest first' {
        @(Get-CrashFindings (Read-EventFixture 'events-crashes.json') $script:Now 7) |
            Should -Be @($script:Reset, $script:Blue, $script:Button)
    }
    It 'looks further back with a longer window' {
        @(Get-CrashFindings (Read-EventFixture 'events-crashes.json') $script:Now 14).Count | Should -Be 4
    }
    It 'a quiet PC and an unrelated event 1001 give no findings' {
        @(Get-CrashFindings (Read-EventFixture 'events-quiet.json') $script:Now 7).Count | Should -Be 0
        @(Get-CrashFindings @() $script:Now 7).Count | Should -Be 0
    }
    It 'a bluescreen without a crash dump is recognised from Kernel-Power 41 alone' {
        $e = New-FakeEvent 41 'Microsoft-Windows-Kernel-Power' $script:Now.AddDays(-1) @{ BugcheckCode = '278'; PowerButtonTimestamp = '0' }
        @(Get-CrashFindings @($e) $script:Now 7) | Should -Be @('bluescreen 0x00000116 VIDEO_TDR_FAILURE (Windows started again 2026-11-30 12:00 UTC)')
    }
    It 'events more than 10 minutes apart are separate restarts' {
        $a = New-FakeEvent 6008 'EventLog' $script:Now.AddHours(-5)
        $b = New-FakeEvent 6008 'EventLog' $script:Now.AddHours(-5).AddMinutes(11)
        @(Get-CrashIncidents @($a, $b)).Count | Should -Be 2
    }
    It 'gives the same text on every run, so it is notified once' {
        $a = @(Get-CrashFindings (Read-EventFixture 'events-crashes.json') $script:Now 7)
        $b = @(Get-CrashFindings (Read-EventFixture 'events-crashes.json') $script:Now.AddHours(20) 7)
        $b | Should -Be $a
    }
    It 'reads bug check codes in decimal and hex, unknown codes without a name' {
        ConvertTo-EventNumber '159'                       | Should -Be 159
        ConvertTo-EventNumber '0x0000009f (0x3, 0x4)'     | Should -Be 159
        ConvertTo-EventNumber 'n/a'                       | Should -Be 0
        Format-BugCheck 0x1000007E                        | Should -Be '0x1000007E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED'
        Format-BugCheck 0xDEAD                            | Should -Be '0x0000DEAD'
    }
}

Describe 'Uptime and Fast Startup' {
    It 'Fast Startup is on with its switch set and hibernation not turned off' {
        Test-FastStartupOn @{ HiberbootEnabled = 1 }                       | Should -BeTrue
        Test-FastStartupOn @{ HiberbootEnabled = 1; HibernateEnabled = 1 } | Should -BeTrue
        Test-FastStartupOn @{ HiberbootEnabled = 1; HibernateEnabled = 0 } | Should -BeFalse
        Test-FastStartupOn @{ HiberbootEnabled = 0 }                       | Should -BeFalse
        Test-FastStartupOn @{}                                             | Should -BeFalse
    }
    It 'reports a PC running longer than the limit, with the Fast Startup hint when it is on' {
        @(Get-UptimeFindings $script:Now.AddDays(-13) $script:Now 14 $true).Count | Should -Be 0
        @(Get-UptimeFindings $script:Now.AddDays(-21) $script:Now 14 $true) |
            Should -Be @('not restarted for more than 14 days (running since 2026-11-10) - Fast Startup is on, so Shut down does not restart Windows - use Restart')
        @(Get-UptimeFindings $script:Now.AddDays(-21) $script:Now 14 $false) |
            Should -Be @('not restarted for more than 14 days (running since 2026-11-10) - use Restart')
    }
    It 'formats the uptime in days and hours' {
        Format-Uptime $script:Now.AddHours(-50) $script:Now | Should -Be '2 d 2 h'
    }
}

Describe 'Pending restart' {
    It 'names what is waiting: files, a program installation, a new computer name' {
        $v = @{
            PendingFileRenameOperations = [string[]]@('\??\C:\Program Files\Example\old.dll', '')
            UpdateExeVolatile           = 1
            ActiveComputerName          = 'LAB-PC'
            PendingComputerName         = 'LAB-PC2'
        }
        @(Get-PendingRestartReasons $v) | Should -Be @('files to replace or delete', 'a program installation', 'a new computer name')
    }
    It 'nothing waiting gives no reasons' {
        @(Get-PendingRestartReasons @{ UpdateExeVolatile = 0; ActiveComputerName = 'LAB-PC'; PendingComputerName = 'LAB-PC' }).Count | Should -Be 0
        @(Get-PendingRestartReasons @{ PendingFileRenameOperations = [string[]]@('') }).Count | Should -Be 0
        @(Get-PendingRestartReasons @{}).Count | Should -Be 0
    }
    It 'lists at most 3 file names for the log, without the \??\ and ! prefixes' {
        $v = @{ PendingFileRenameOperations = [string[]]@('\??\C:\Temp\a.tmp', '', '\??\C:\x\b.dll', '!\??\C:\x\c.dll', '\??\C:\x\d.dll') }
        @(Get-PendingFileNames $v) | Should -Be @('C:\Temp\a.tmp', 'C:\x\b.dll', 'C:\x\c.dll')
    }
    It 'reports a pending restart only when the PC has run longer than the grace time' {
        @(Get-PendingRestartFindings @('files to replace or delete') $script:Now.AddDays(-1) $script:Now 3).Count | Should -Be 0
        @(Get-PendingRestartFindings @('files to replace or delete', 'a program installation') $script:Now.AddDays(-5) $script:Now 3) |
            Should -Be @('restart needed to finish files to replace or delete, a program installation, not restarted for more than 3 days - use Restart')
        @(Get-PendingRestartFindings @() $script:Now.AddDays(-30) $script:Now 3).Count | Should -Be 0
    }
}

Describe 'Small helpers' {
    It 'stores the monitor settings in the task arguments, the URL only when given' {
        Get-TaskArguments 14 7 3 30 '' | Should -Be @('-MaxUptimeDays', 14, '-CrashDays', 7, '-RebootGraceDays', 3, '-KeepDays', 30)
        @(Get-TaskArguments 14 7 3 30 'https://notify.example.invalid/t')[-2..-1] | Should -Be @('-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'keeps at most 25 findings plus a count of the rest' {
        $r = @(Limit-Findings @(1..30 | ForEach-Object { "finding $_" }))
        $r.Count | Should -Be 26
        $r[-1]   | Should -Be '... and 5 more (see the log)'
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'RebootWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'RebootWatch' } | Should -Not -Throw
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake PC
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake PC)' {
    BeforeEach {
        $script:sys = @{
            Events   = 'events-quiet.json'
            BootDays = 2
            Fast     = @{ HiberbootEnabled = 1 }
            Pending  = @{}
        }
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Get-UtcNow               { $script:Now }
        Mock Test-SystemLog           { $true }
        Mock Get-SystemEvents         { Read-EventFixture $script:sys.Events }
        Mock Get-LastBootUtc          { $script:Now.AddDays(-$script:sys.BootDays) }
        Mock Get-FastStartupValues    { $script:sys.Fast }
        Mock Get-PendingRestartValues { $script:sys.Pending }
    }

    It 'a healthy PC: all green, mask 0x0F, no findings' {
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        [long]$ctx.State    | Should -Be 0x0F
        $ctx.Findings.Count | Should -Be 0
        $ctx.Repairs.Count  | Should -Be 0
    }

    It 'asks the event log one day further back than the crash window' {
        $null = Invoke-PCWatchRun (New-Context)
        Should -Invoke Get-SystemEvents -Times 1 -Exactly -ParameterFilter { $SinceUtc -eq $script:Now.AddDays(-8) }
    }

    It 'a troubled PC: crashes, long uptime with Fast Startup and a pending restart (exit 0)' {
        $script:sys.Events   = 'events-crashes.json'
        $script:sys.BootDays = 21
        $script:sys.Pending  = @{ PendingFileRenameOperations = [string[]]@('\??\C:\Program Files\Example\old.dll', '') }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            $script:Reset, $script:Blue, $script:Button,
            'not restarted for more than 14 days (running since 2026-11-10) - Fast Startup is on, so Shut down does not restart Windows - use Restart',
            'restart needed to finish files to replace or delete, not restarted for more than 3 days - use Restart')
    }

    It 'a source that can not be read is a finding, the others are still checked (exit 0)' {
        Mock Get-SystemEvents         { throw 'The RPC server is unavailable' }
        Mock Get-FastStartupValues    { throw 'registry not readable' }
        Mock Get-PendingRestartValues { throw 'registry not readable' }
        $script:sys.BootDays = 30
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'could not read the System event log: The RPC server is unavailable',
            'could not read the Fast Startup setting: registry not readable',
            'not restarted for more than 14 days (running since 2026-11-01) - use Restart',
            'could not check for a pending restart: registry not readable')
    }

    It 'without the boot time, uptime and pending restart are skipped, not guessed' {
        Mock Get-LastBootUtc { throw 'CIM not available' }
        $script:sys.Pending = @{ UpdateExeVolatile = 1 }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @('could not read the last boot time: CIM not available')
    }

    It 'without a readable System log: stops in Preflight (exit 10)' {
        Mock Test-SystemLog { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Get-SystemEvents -Times 0 -Exactly
    }

    It 'not on Windows: stops in Preflight (exit 10)' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        $script:sys.Events = 'events-crashes.json'
        foreach ($run in 1..2) {
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'RebootWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Restarts OK' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script     | Should -Be 'RebootWatch'
        $last.version    | Should -Be $script:Version
        @($last.findings).Count | Should -Be 3
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter {
            $Source -eq 'RebootWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'a new crash changes the findings and is notified again' {
        $script:sys.Events = 'events-quiet.json'
        $ctx  = New-Context
        $null = Invoke-PCWatchScript -Context $ctx -Name 'RebootWatch' -DataDir $script:data `
                    -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Restarts OK' -Json
        $script:sys.Events = 'events-crashes.json'
        $ctx  = New-Context
        $null = Invoke-PCWatchScript -Context $ctx -Name 'RebootWatch' -DataDir $script:data `
                    -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Restarts OK' -Json
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }
}
