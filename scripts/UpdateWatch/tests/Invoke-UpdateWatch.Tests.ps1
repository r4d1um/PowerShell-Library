# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-UpdateWatch.ps1.
# Nothing here touches a real Windows Update: services, update history, pending updates,
# restart flags, pause and policies come from a fake PC (hashtable + tests/fixtures/*.json),
# the clock is fixed at 2026-12-01 12:00 UTC. Windows/admin checks, event log and
# notification are mocked in PCWatch.Core.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-UpdateWatch.ps1"

    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:Now      = [DateTime]::new(2026, 12, 1, 12, 0, 0, [DateTimeKind]::Utc)
    $script:CU11     = '2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5099911)'
    $script:CU09     = '2026-09 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5099711)'

    # A JSON array from tests/fixtures as a list of objects. Windows PowerShell 5.1's
    # ConvertFrom-Json writes a whole array as ONE object to the pipeline, so it is assigned
    # first and enumerated with foreach, never piped on directly.
    function Read-FixtureArray ([string]$File) {
        $parsed = Get-Content -LiteralPath (Join-Path $script:Fixtures $File) -Raw | ConvertFrom-Json
        @(foreach ($e in @($parsed)) { $e })
    }

    # Update history as Get-UpdateHistory returns it.
    function Read-HistoryFixture ([string]$File) {
        @(foreach ($e in Read-FixtureArray $File) {
            [pscustomobject]@{ Title = [string]$e.title; DateUtc = ConvertTo-UtcDate $e.dateUtc; Result = [int]$e.result; HResult = [int]$e.hresult }
        })
    }

    # Pending updates as Get-PendingUpdates returns them.
    function Read-PendingFixture ([string]$File = 'pending.json') {
        @(foreach ($e in Read-FixtureArray $File) {
            [pscustomobject]@{ Title = [string]$e.title; ReleasedUtc = ConvertTo-UtcDate $e.releasedUtc; Downloaded = [bool]$e.downloaded }
        })
    }

    # A service as Get-UpdateServiceInfo returns it.
    function New-FakeService ([string]$Name, [string]$StartMode) {
        if ($StartMode -eq 'Missing') { return [pscustomobject]@{ Name = $Name; Exists = $false; State = 'Missing'; StartMode = 'Missing' } }
        [pscustomobject]@{ Name = $Name; Exists = $true; State = 'Stopped'; StartMode = $StartMode }
    }

    function New-Context ([switch]$NoRepair, [switch]$NoSearch) {
        $ctx = New-ScriptContext -Repair (-not $NoRepair) -Search (-not $NoSearch) -MaxDays 40 -PendingGrace 14 -RebootGrace 3 -FailDays 14
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'ConvertTo-UtcDate' {
    It 'reads ISO strings with a time zone as UTC' {
        $d = ConvertTo-UtcDate '2026-12-20T10:00:00Z'
        $d.Kind | Should -Be 'Utc'
        $d      | Should -Be ([DateTime]::new(2026, 12, 20, 10, 0, 0, [DateTimeKind]::Utc))
        (ConvertTo-UtcDate '2026-12-20T12:00:00+02:00').Hour | Should -Be 10
    }
    It 'takes dates without a time zone as UTC, as the update agent stores them' {
        $d = ConvertTo-UtcDate ([DateTime]::new(2026, 11, 12, 3, 0, 0, [DateTimeKind]::Unspecified))
        $d.Kind | Should -Be 'Utc'
        $d.Hour | Should -Be 3
    }
    It 'converts local dates to UTC' {
        $local = [DateTime]::new(2026, 11, 12, 3, 0, 0, [DateTimeKind]::Local)
        ConvertTo-UtcDate $local | Should -Be $local.ToUniversalTime()
    }
    It 'returns nothing for no date or text that is no date' {
        ConvertTo-UtcDate $null      | Should -BeNullOrEmpty
        ConvertTo-UtcDate 'no date'  | Should -BeNullOrEmpty
    }
}

Describe 'Services' {
    It 'repairs only disabled services that have a known default' {
        $svc = @((New-FakeService wuauserv Disabled), (New-FakeService BITS Manual), (New-FakeService CryptSvc Disabled), (New-FakeService UsoSvc Disabled))
        $r = @(Select-ServiceRepairs $svc)
        @($r | ForEach-Object { "$($_.Name)=$($_.To)" }) | Should -Be @('wuauserv=Manual', 'CryptSvc=Automatic')
    }
    It 'reports a disabled report-only service and missing services' {
        $svc = @((New-FakeService wuauserv Manual), (New-FakeService BITS Missing), (New-FakeService CryptSvc Auto), (New-FakeService UsoSvc Disabled))
        @(Get-ServiceFindings $svc) | Should -Be @(
            'service BITS (Background Intelligent Transfer Service) not found',
            'service UsoSvc (Update Orchestrator Service) is disabled - not changed automatically')
    }
    It 'with -NoRepair reports every disabled service instead' {
        $svc = @((New-FakeService wuauserv Disabled), (New-FakeService BITS Manual), (New-FakeService CryptSvc Auto), (New-FakeService UsoSvc Auto))
        @(Get-ServiceFindings $svc).Count     | Should -Be 0
        @(Get-ServiceFindings $svc -NoRepair) | Should -Be @('service wuauserv (Windows Update) is disabled')
    }
    It 'maps the default start types to sc.exe values' {
        ConvertTo-ScStartMode 'Manual'           | Should -Be 'demand'
        ConvertTo-ScStartMode 'Automatic'        | Should -Be 'auto'
        ConvertTo-ScStartMode 'AutomaticDelayed' | Should -Be 'delayed-auto'
        { ConvertTo-ScStartMode 'Boot' }         | Should -Throw
    }
}

Describe 'Get-HistoryFindings' {
    It 'a PC that is up to date gives no findings (a failure that installed later does not count)' {
        # 30-day window: the .NET failure on 2026-11-11 is inside it, its install a few hours later too
        @(Get-HistoryFindings (Read-HistoryFixture 'history-healthy.json') $script:Now 40 30).Count | Should -Be 0
    }
    It 'a stale PC: no install for too long and the failed update, definition updates do not count' {
        @(Get-HistoryFindings (Read-HistoryFixture 'history-stale.json') $script:Now 40 14) | Should -Be @(
            "no Windows update installed for more than 40 days (last: 2026-09-10 $($script:CU09))",
            "update failed: $($script:CU11) (failed, 0x800F0922)")
    }
    It 'the last install is the newest real update, not a definition update' {
        (Get-LastInstall (Read-HistoryFixture 'history-stale.json')).Title | Should -Be $script:CU09
    }
    It 'ignores failures older than the failure window' {
        @(Get-HistoryFindings (Read-HistoryFixture 'history-stale.json') $script:Now 40 3) |
            Should -Not -Contain "update failed: $($script:CU11) (failed, 0x800F0922)"
    }
    It 'an empty history is a finding' {
        @(Get-HistoryFindings @() $script:Now 40 14) | Should -Be @('no successfully installed Windows update in the update history')
    }
    It 'gives the same text on every run (no ages or counts), so it is notified once' {
        $a = @(Get-HistoryFindings (Read-HistoryFixture 'history-stale.json') $script:Now 40 14)
        $b = @(Get-HistoryFindings (Read-HistoryFixture 'history-stale.json') $script:Now.AddDays(5) 40 14)
        $b | Should -Be $a
    }
}

Describe 'Pending, restart, pause and policies' {
    It 'reports only updates offered for longer than the grace time' {
        @(Get-PendingFindings (Read-PendingFixture) $script:Now 14) | Should -Be @("update waiting for more than 14 days: $($script:CU11)")
        @(Get-PendingFindings (Read-PendingFixture) $script:Now 3).Count | Should -Be 2
        @(Get-PendingFindings @() $script:Now 14).Count | Should -Be 0
    }
    It 'reports a needed restart only when the PC has run longer than the grace time' {
        @(Get-RebootFindings @('Windows Update') $script:Now.AddDays(-1) $script:Now 3).Count | Should -Be 0
        $f = @(Get-RebootFindings @('Windows Update', 'component servicing') $script:Now.AddDays(-10) $script:Now 3)
        $f | Should -Be @('restart needed to finish updates (Windows Update, component servicing), not restarted for more than 3 days - use Restart, Shut down does not finish updates')
        @(Get-RebootFindings @() $script:Now.AddDays(-30) $script:Now 3).Count | Should -Be 0
    }
    It 'reports an active pause with its end day, not an expired one' {
        @(Get-PauseFindings @{ PauseUpdatesExpiryTime = '2026-12-20T10:00:00Z' } $script:Now) | Should -Be @('updates are paused until 2026-12-20')
        @(Get-PauseFindings @{ PauseQualityUpdatesEndTime = '2026-11-20T10:00:00Z' } $script:Now).Count | Should -Be 0
        @(Get-PauseFindings @{ PauseFeatureUpdatesEndTime = '2027-06-01T00:00:00Z' } $script:Now).Count | Should -Be 0
        @(Get-PauseFindings @{} $script:Now).Count | Should -Be 0
    }
    It 'reports policies that stop or slow down updates' {
        @(Get-PolicyFindings @{ NoAutoUpdate = 1; AUOptions = 2; DisableWindowsUpdateAccess = 1; UseWUServer = 1; WUServer = 'http://wsus.example.invalid:8530' }) | Should -Be @(
            'policy: automatic updates are turned off (NoAutoUpdate)',
            'policy: updates are not installed automatically (AUOptions 2)',
            'policy: access to Windows Update is blocked (DisableWindowsUpdateAccess)',
            'policy: updates come from an update server (WSUS) instead of Windows Update: http://wsus.example.invalid:8530')
        @(Get-PolicyFindings @{ NoAutoUpdate = 0; AUOptions = 4 }).Count | Should -Be 0
        @(Get-PolicyFindings @{ UseWUServer = 1 }) | Should -Be @('policy: updates come from an update server (WSUS) instead of Windows Update')
    }
}

Describe 'Small helpers' {
    It 'stores the monitor settings in the task arguments, switches and URL only when given' {
        Get-TaskArguments 40 14 3 14 30 '' | Should -Be @('-MaxDaysWithoutUpdate', 40, '-PendingGraceDays', 14, '-RebootGraceDays', 3, '-FailureDays', 14, '-KeepDays', 30)
        @(Get-TaskArguments 40 14 3 14 30 'https://notify.example.invalid/t' $true $true)[-4..-1] |
            Should -Be @('-NoRepair', '-NoSearch', '-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'keeps at most 25 findings plus a count of the rest' {
        $many = @(1..30 | ForEach-Object { "finding $_" })
        $r = @(Limit-Findings $many)
        $r.Count | Should -Be 26
        $r[-1]   | Should -Be '... and 5 more (see the log)'
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'UpdateWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'UpdateWatch' } | Should -Not -Throw
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake PC
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake PC)' {
    BeforeEach {
        $script:sys = @{
            Services = @{ wuauserv = 'Manual'; BITS = 'Manual'; CryptSvc = 'Auto'; UsoSvc = 'Auto' }
            FailOn   = ''
            Log      = [System.Collections.Generic.List[string]]::new()
            History  = 'history-healthy.json'
            Reboot   = @()
            BootDays = 1
            Pause    = @{}
            Policy   = @{}
        }
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Get-UtcNow       { $script:Now }
        Mock Test-UpdateAgent { $true }
        Mock Get-UpdateServiceInfo {
            @(foreach ($n in 'wuauserv', 'BITS', 'CryptSvc', 'UsoSvc') {
                if ($script:sys.Services.ContainsKey($n)) { New-FakeService $n $script:sys.Services[$n] } else { New-FakeService $n 'Missing' }
            })
        }
        Mock Set-UpdateServiceStartMode {
            if ($script:sys.FailOn -eq $Name -and $Mode -ne 'disabled') { throw "access denied: $Name" }
            $script:sys.Services[$Name] = @{ 'demand' = 'Manual'; 'auto' = 'Auto'; 'delayed-auto' = 'Auto'; 'disabled' = 'Disabled' }[$Mode]
            $script:sys.Log.Add("$Name=$Mode")
        }
        Mock Get-UpdateHistory      { Read-HistoryFixture $script:sys.History }
        Mock Get-PendingUpdates     { @() }
        Mock Get-RebootReasons      { $script:sys.Reboot }
        Mock Get-LastBootUtc        { $script:Now.AddDays(-$script:sys.BootDays) }
        Mock Get-UpdatePauseValues  { $script:sys.Pause }
        Mock Get-UpdatePolicyValues { $script:sys.Policy }
    }

    It 'an up-to-date PC: all green, mask 0xFF, nothing repaired, no findings' {
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        [long]$ctx.State    | Should -Be 0xFF
        $ctx.Repairs.Count  | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Set-UpdateServiceStartMode -Times 0 -Exactly
    }

    It 'disabled update services get their default start type back (exit 0)' {
        $script:sys.Services.wuauserv = 'Disabled'
        $script:sys.Services.CryptSvc = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        @($script:sys.Log) | Should -Be @('wuauserv=demand', 'CryptSvc=auto')
        @($ctx.Repairs) | Should -Be @(
            'start type of wuauserv (Windows Update) Disabled -> Manual',
            'start type of CryptSvc (Cryptographic Services) Disabled -> Automatic')
        $ctx.Findings.Count | Should -Be 0
    }

    It 'a disabled report-only service is a finding and stays as it is' {
        $script:sys.Services.UsoSvc = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode   | Should -Be 0
        @($ctx.Findings) | Should -Be @('service UsoSvc (Update Orchestrator Service) is disabled - not changed automatically')
        $script:sys.Services.UsoSvc | Should -Be 'Disabled'
    }

    It 'with -NoRepair nothing is changed, the disabled service and the skipped search are findings (exit 0)' {
        $script:sys.Services.wuauserv = 'Disabled'
        $ctx  = New-Context -NoRepair
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        Should -Invoke Set-UpdateServiceStartMode -Times 0 -Exactly
        Should -Invoke Get-PendingUpdates         -Times 0 -Exactly
        @($ctx.Findings) | Should -Be @(
            'service wuauserv (Windows Update) is disabled',
            'could not search for pending updates: the Windows Update service is disabled')
    }

    It 'when a repair fails, the services changed before are set back to Disabled (exit 30, rollback)' {
        $script:sys.Services.wuauserv = 'Disabled'
        $script:sys.Services.CryptSvc = 'Disabled'
        $script:sys.FailOn = 'CryptSvc'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode                    | Should -Be 30
        $ctx.Rollback['ServicesEnabled'] | Should -Be 'UNDONE'
        $script:sys.Services.wuauserv    | Should -Be 'Disabled'
        @($script:sys.Log)               | Should -Be @('wuauserv=demand', 'wuauserv=disabled')
        Should -Invoke Get-UpdateHistory -Times 0 -Exactly
    }

    It 'a stale PC: no install for too long, failed update, waiting update, overdue restart, pause and policy' {
        $script:sys.History  = 'history-stale.json'
        $script:sys.Reboot   = @('Windows Update')
        $script:sys.BootDays = 12
        $script:sys.Pause    = @{ PauseUpdatesExpiryTime = '2026-12-20T10:00:00Z' }
        $script:sys.Policy   = @{ NoAutoUpdate = 1 }
        Mock Get-PendingUpdates { Read-PendingFixture }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            "no Windows update installed for more than 40 days (last: 2026-09-10 $($script:CU09))",
            "update failed: $($script:CU11) (failed, 0x800F0922)",
            "update waiting for more than 14 days: $($script:CU11)",
            'restart needed to finish updates (Windows Update), not restarted for more than 3 days - use Restart, Shut down does not finish updates',
            'updates are paused until 2026-12-20',
            'policy: automatic updates are turned off (NoAutoUpdate)')
    }

    It 'a source that can not be read is a finding, the others are still checked (exit 0)' {
        Mock Get-UpdateHistory      { throw 'COM error 0x80070422' }
        Mock Get-PendingUpdates     { throw 'timed out after 150 s' }
        Mock Get-RebootReasons      { throw 'registry not readable' }
        Mock Get-UpdatePolicyValues { throw 'registry not readable' }
        $script:sys.Pause = @{ PauseQualityUpdatesEndTime = '2026-12-05T00:00:00Z' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'could not read the update history: COM error 0x80070422',
            'could not search for pending updates: timed out after 150 s',
            'could not check for a pending restart: registry not readable',
            'updates are paused until 2026-12-05',
            'could not read the update policies: registry not readable')
    }

    It '-NoSearch does not ask Windows Update for pending updates' {
        $ctx  = New-Context -NoSearch
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 0
        Should -Invoke Get-PendingUpdates -Times 0 -Exactly
    }

    It 'without the Windows Update service: stops in Preflight (exit 10) and changes nothing' {
        $script:sys.Services.Remove('wuauserv')
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Set-UpdateServiceStartMode -Times 0 -Exactly
    }

    It 'not on Windows: stops in Preflight (exit 10) and changes nothing' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $script:sys.Services.wuauserv = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Set-UpdateServiceStartMode -Times 0 -Exactly
    }

    It '-WhatIf changes nothing' {
        $script:sys.Services.wuauserv = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx -WhatIf
        Should -Invoke Set-UpdateServiceStartMode -Times 0 -Exactly
        $script:sys.Services.wuauserv | Should -Be 'Disabled'
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        $script:sys.History = 'history-stale.json'
        foreach ($run in 1..2) {
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'UpdateWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Windows Update OK' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script     | Should -Be 'UpdateWatch'
        $last.version    | Should -Be $script:Version
        @($last.findings).Count | Should -Be 2
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter {
            $Source -eq 'UpdateWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'a repair is logged as such and always notified' {
        $script:sys.Services.wuauserv = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchScript -Context $ctx -Name 'UpdateWatch' -DataDir $script:data `
                    -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Windows Update OK' -Json
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 1 -Exactly -ParameterFilter {
            $Type -eq 'Warning' -and $Id -eq 1001 -and $Text -eq 'Repaired: start type of wuauserv (Windows Update) Disabled -> Manual' }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }
}
