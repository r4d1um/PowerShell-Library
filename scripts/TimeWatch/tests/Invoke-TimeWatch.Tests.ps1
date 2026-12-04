# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-TimeWatch.ps1.
# Nothing here touches a real service, the registry, the event log, w32tm or the network: the
# Windows Time settings and the clock changes come from tests/fixtures/*.json, the service, the
# scheduled task, the time zone and the clock offset from a fake PC (hashtable), and the time
# server answers are real SNTP packets built from that offset. Changing the start type and
# w32tm /resync change that fake PC. Windows/admin checks, event log writing and notification are
# mocked in PCWatch.Core.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-TimeWatch.ps1"

    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:Now      = [DateTime]::new(2026, 12, 4, 8, 0, 0, [DateTimeKind]::Utc)

    # Windows PowerShell 5.1's ConvertFrom-Json writes a whole array as ONE object to the
    # pipeline, so it is assigned first and enumerated with foreach, never piped on directly.
    function Read-JsonFixture ([string]$File) {
        $parsed = Get-Content -LiteralPath (Join-Path $script:Fixtures $File) -Raw | ConvertFrom-Json
        @(foreach ($x in @($parsed)) { $x })
    }

    # PowerShell 7's ConvertFrom-Json turns ISO dates into DateTime, 5.1 leaves text; the script
    # takes both, so the values are passed on as they come.
    function Read-ChangeFixture ([string]$File) {
        @(foreach ($c in @(Read-JsonFixture $File)) {
            [pscustomobject]@{ TimeUtc = ConvertTo-UtcDate $c.timeUtc; OldTime = $c.oldTime; NewTime = $c.newTime }
        })
    }

    function Read-ConfigFixture ([string]$File) {
        $c = @(Read-JsonFixture $File)[0]
        [pscustomobject]@{ Type = [string]$c.type; NtpServer = [string]$c.ntpServer; MaxPos = [long]$c.maxPos; MaxNeg = [long]$c.maxNeg }
    }

    # A time server answer for a clock that is $Offset seconds behind (negative: ahead), with 20 ms
    # round trip and 1 ms in the server.
    function New-FakeSntp ([double]$Offset, [DateTime]$SentUtc = $script:Now, [int]$Stratum = 2, [int]$Leap = 0,
                           [int]$Mode = 4, [switch]$WrongOrigin) {
        $request  = New-SntpRequest $SentUtc
        $answer   = [byte[]]::new(48)
        $answer[0] = [byte](($Leap -shl 6) -bor (4 -shl 3) -bor $Mode)
        $answer[1] = [byte]$Stratum
        if (-not $WrongOrigin) { [Array]::Copy($request, 40, $answer, 24, 8) }
        $t2 = $SentUtc.AddTicks([long](($Offset + 0.010) * 10000000))
        $t3 = $t2.AddTicks(10000)
        [Array]::Copy([byte[]](ConvertTo-NtpTimestamp $t2), 0, $answer, 32, 8)
        [Array]::Copy([byte[]](ConvertTo-NtpTimestamp $t3), 0, $answer, 40, 8)
        [pscustomobject]@{ Request = $request; Answer = $answer; SentUtc = $SentUtc; ReceivedUtc = $SentUtc.AddTicks(200000) }
    }

    function New-FakeClock ([double]$Offset, [bool]$Ok = $true, [string]$Message = '') {
        [pscustomobject]@{ Ok = $Ok; Offset = $Offset; Error = $Message }
    }

    function New-Context ([switch]$NoRepair, [string]$Zone = '') {
        $ctx = New-ScriptContext -Repair (-not $NoRepair) -Server 'time.windows.com' -MaxOffset 60 -Zone $Zone
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'NTP timestamps' {
    It 'writes seconds since 1900 and the fraction big endian' {
        $b = [byte[]](ConvertTo-NtpTimestamp ([DateTime]::new(2026, 1, 1, 0, 0, 0, 500, [DateTimeKind]::Utc)))
        ($b | ForEach-Object { '{0:X2}' -f $_ }) -join '' | Should -Be 'ED00378080000000'
    }
    It 'reads back what it wrote, to the tick, also after 2036 (era 1)' {
        foreach ($d in [DateTime]::new(2026, 12, 4, 8, 0, 0, [DateTimeKind]::Utc).AddTicks(1234567),
                       [DateTime]::new(2040, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddTicks(9876543)) {
            $back = ConvertFrom-NtpTimestamp ([byte[]](ConvertTo-NtpTimestamp $d)) 0
            [Math]::Abs(($back - $d).Ticks) | Should -BeLessOrEqual 1
        }
    }
    It 'an all-zero timestamp is no time' {
        ConvertFrom-NtpTimestamp ([byte[]]::new(8)) 0 | Should -BeNullOrEmpty
    }
    It 'builds a version 4 client request with the send time' {
        $r = [byte[]](New-SntpRequest $script:Now)
        $r.Length | Should -Be 48
        $r[0]     | Should -Be 0x23
        ConvertFrom-NtpTimestamp $r 40 | Should -Be $script:Now
    }
}

Describe 'Clock offset from an SNTP answer' {
    It 'positive when this clock is behind, negative when it is ahead' {
        $q = New-FakeSntp 120
        $o = Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc
        $o | Should -BeGreaterThan 119.99
        $o | Should -BeLessThan 120.01
        $q = New-FakeSntp -3600.5
        $o = Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc
        $o | Should -BeGreaterThan -3600.51
        $o | Should -BeLessThan -3600.49
    }
    It 'refuses answers that can not be trusted' {
        $q = New-FakeSntp 0 -Stratum 0
        { Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc } | Should -Throw '*refused*'
        $q = New-FakeSntp 0 -Leap 3
        { Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc } | Should -Throw '*not synchronized*'
        $q = New-FakeSntp 0 -Mode 3
        { Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc } | Should -Throw '*not from a time server*'
        $q = New-FakeSntp 0 -WrongOrigin
        { Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc } | Should -Throw '*does not belong*'
        { Get-NtpOffsetSeconds ([byte[]]::new(12)) $null $script:Now $script:Now } | Should -Throw '*short answer*'
    }
}

Describe 'Small helpers' {
    It 'reads event dates with 9 fraction digits as UTC' {
        $d = ConvertTo-UtcDate '2026-12-04T09:00:00.123456789Z'
        $d.Kind  | Should -Be ([DateTimeKind]::Utc)
        $d.Ticks | Should -Be ([DateTime]::new(2026, 12, 4, 9, 0, 0, [DateTimeKind]::Utc).AddTicks(1234567).Ticks)
        ConvertTo-UtcDate 'not a date' | Should -BeNullOrEmpty
        ConvertTo-UtcDate $null        | Should -BeNullOrEmpty
    }
    It 'reads a registry DWORD of 0xFFFFFFFF (-1 in PowerShell) as no limit' {
        ConvertTo-UInt32 (-1)   | Should -Be 4294967295
        ConvertTo-UInt32 54000  | Should -Be 54000
        ConvertTo-UInt32 $null  | Should -Be 4294967295
    }
    It 'writes durations in whole units' {
        Format-Seconds 60    | Should -Be '1 minute'
        Format-Seconds 90    | Should -Be '90 seconds'
        Format-Seconds 300   | Should -Be '5 minutes'
        Format-Seconds 3600  | Should -Be '1 hour'
        Format-Seconds 54000 | Should -Be '15 hours'
        Format-Seconds 1     | Should -Be '1 second'
    }
    It 'writes the offset with a sign' {
        Format-Offset 0.123 | Should -Be '+0.12 s'
        Format-Offset -75   | Should -Be '-75.00 s'
    }
    It 'stores the monitor settings in the task arguments, optional ones only when given' {
        Get-TaskArguments 30 '' | Should -Be @('-KeepDays', 30, '-TimeServer', 'time.windows.com', '-MaxOffsetSeconds', 60)
        Get-TaskArguments 30 'https://notify.example.invalid/t' $true 'pool.ntp.org' 120 'W. Europe Standard Time' |
            Should -Be @('-KeepDays', 30, '-TimeServer', 'pool.ntp.org', '-MaxOffsetSeconds', 120, '-NoRepair',
                         '-ExpectedTimeZone', 'W. Europe Standard Time', '-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'TimeWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'TimeWatch' } | Should -Not -Throw
    }
}

Describe 'Findings' {
    BeforeAll {
        $script:standalone = Read-ConfigFixture 'config-standalone.json'
        $script:domain     = Read-ConfigFixture 'config-domain.json'
    }

    It 'the service: disabled and missing, but stopped is normal (trigger start)' {
        @(Get-ServiceFindings ([pscustomobject]@{ Exists = $true; State = 'Stopped'; StartMode = 'Manual' })).Count | Should -Be 0
        @(Get-ServiceFindings ([pscustomobject]@{ Exists = $true; State = 'Stopped'; StartMode = 'Disabled' })) |
            Should -Be @('service W32Time (Windows Time) is disabled - Windows never sets the clock')
        @(Get-ServiceFindings ([pscustomobject]@{ Exists = $false; State = 'Missing'; StartMode = 'Missing' })) |
            Should -Be @('service W32Time (Windows Time) not found - Windows never sets the clock')
    }
    It 'the settings: NoSync and an empty time server, a domain member is fine' {
        @(Get-ConfigFindings $script:standalone).Count | Should -Be 0
        @(Get-ConfigFindings $script:domain).Count     | Should -Be 0
        @(Get-ConfigFindings (Read-ConfigFixture 'config-nosync.json')) |
            Should -Be @('Windows Time is set not to synchronize (Type NoSync) - "Set time automatically" is off')
        @(Get-ConfigFindings ([pscustomobject]@{ Type = 'NTP'; NtpServer = ' '; MaxPos = 1; MaxNeg = 1 })) |
            Should -Be @('Windows Time has no time server set (NtpServer is empty)')
    }
    It 'the weekly task only matters outside a domain' {
        @(Get-SyncTaskFindings 'Disabled' $script:standalone) |
            Should -Be @('scheduled task SynchronizeTime is disabled - Windows does not set the clock once a week')
        @(Get-SyncTaskFindings 'Ready' $script:standalone).Count  | Should -Be 0
        @(Get-SyncTaskFindings 'Disabled' $script:domain).Count   | Should -Be 0
        @(Get-SyncTaskFindings 'Missing' $script:standalone).Count | Should -Be 0
    }
    It 'the clock: right, behind, ahead, not reachable' {
        @(Get-ClockFindings (New-FakeClock 59.9) 'time.windows.com' 60 $script:standalone).Count | Should -Be 0
        @(Get-ClockFindings (New-FakeClock 75) 'time.windows.com' 60 $script:standalone) |
            Should -Be @('the clock is more than 1 minute behind (compared with time.windows.com)')
        @(Get-ClockFindings (New-FakeClock -400) 'time.windows.com' 300 $null) |
            Should -Be @('the clock is more than 5 minutes ahead (compared with time.windows.com)')
        @(Get-ClockFindings (New-FakeClock 0 $false 'no answer (TimedOut)') 'time.windows.com' 60 $null) |
            Should -Be @('could not compare the clock with the time server time.windows.com: no answer (TimedOut)')
        @(Get-ClockFindings $null 'time.windows.com' 60 $null).Count | Should -Be 0
    }
    It 'says when the offset is more than Windows Time corrects by itself' {
        @(Get-ClockFindings (New-FakeClock 172800) 'time.windows.com' 60 $script:standalone) |
            Should -Be @('the clock is more than 1 minute behind (compared with time.windows.com) - more than Windows Time corrects by itself (15 hours), set the date and time by hand')
        @(Get-ClockFindings (New-FakeClock 172800) 'time.windows.com' 60 $script:domain) |
            Should -Be @('the clock is more than 1 minute behind (compared with time.windows.com)')
    }
    It 'the time zone, only when one is expected' {
        $zone = [pscustomobject]@{ Id = 'UTC'; DisplayName = '(UTC) Coordinated Universal Time' }
        @(Get-TimeZoneFindings $zone '').Count    | Should -Be 0
        @(Get-TimeZoneFindings $zone 'UTC').Count | Should -Be 0
        @(Get-TimeZoneFindings $zone 'W. Europe Standard Time') | Should -Be @('the time zone is UTC, expected W. Europe Standard Time')
    }
    It 'big clock corrections, forward and back, ignore small ones and broken dates' {
        @(Select-ClockJumps (Read-ChangeFixture 'clock-changes-small.json')).Count | Should -Be 0
        $jumps = @(Select-ClockJumps (Read-ChangeFixture 'clock-changes-cmos.json'))
        $jumps.Count | Should -Be 2
        [Math]::Round($jumps[0].Seconds) | Should -Be 86400
        [Math]::Round($jumps[1].Seconds) | Should -Be -7200
        @(Get-JumpFindings $jumps) | Should -Be @(
            'the clock was corrected by more than 1 hour in the last 7 days - if it is wrong after every start, the mainboard battery (CMOS) may be empty')
        @(Get-JumpFindings @()).Count | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake PC
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake PC)' {
    BeforeEach {
        $script:sys = @{
            Service     = @{ Exists = $true; State = 'Stopped'; StartMode = 'Manual' }
            Config      = Read-ConfigFixture 'config-standalone.json'
            TaskState   = 'Ready'
            Zone        = [pscustomobject]@{ Id = 'W. Europe Standard Time'; DisplayName = '(UTC+01:00) Example' }
            Changes     = Read-ChangeFixture 'clock-changes-small.json'
            Offset      = 0.05         # seconds this clock is behind
            Reachable   = $true
            ResyncWorks = $true        # does w32tm /resync set the clock?
        }
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Get-UtcNow { $script:Now }
        Mock Get-TimeServiceInfo {
            $s = $script:sys.Service
            [pscustomobject]@{ Exists = $s.Exists; State = $s.State; StartMode = $s.StartMode }
        }
        Mock Set-TimeServiceStartMode {
            $script:sys.Service.StartMode = @{ auto = 'Auto'; demand = 'Manual'; disabled = 'Disabled' }[$Mode]
        }
        Mock Start-TimeService {
            if ($script:sys.Service.StartMode -eq 'Disabled') { throw 'The service can not be started because it is disabled' }
            $script:sys.Service.State = 'Running'
        }
        Mock Invoke-TimeResync {
            $limit = if ($script:sys.Offset -gt 0) { $script:sys.Config.MaxPos } else { $script:sys.Config.MaxNeg }
            if (-not $script:sys.ResyncWorks -or [Math]::Abs($script:sys.Offset) -gt $limit) {
                throw 'w32tm /resync failed (-2147023436): The computer did not resync because no time data was available.'
            }
            $script:sys.Offset = 0.01
        }
        Mock Invoke-SntpQuery {
            if (-not $script:sys.Reachable) { throw 'no answer (TimedOut)' }
            New-FakeSntp $script:sys.Offset
        }
        Mock Get-TimeConfig        { $script:sys.Config }
        Mock Get-SyncTaskState     { $script:sys.TaskState }
        Mock Get-LocalTimeZoneInfo { $script:sys.Zone }
        Mock Get-ClockChangeEvents { $script:sys.Changes }
    }

    It 'a healthy PC: all green, mask 0x3F, nothing repaired, no findings, one time server query' {
        $ctx  = New-Context -Zone 'W. Europe Standard Time'
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        [long]$ctx.State    | Should -Be 0x3F
        $ctx.Repairs.Count  | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Invoke-SntpQuery          -Times 1 -Exactly
        Should -Invoke Set-TimeServiceStartMode  -Times 0 -Exactly
        Should -Invoke Invoke-TimeResync         -Times 0 -Exactly
    }

    It 'the clock is 5 minutes behind, Windows Time sets it: repaired, no findings' {
        $script:sys.Offset = 300
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        @($ctx.Repairs)     | Should -Be @('clock set by Windows Time (was more than 1 minute behind)')
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Start-TimeService -Times 1 -Exactly
        Should -Invoke Invoke-TimeResync -Times 1 -Exactly
        Should -Invoke Invoke-SntpQuery  -Times 2 -Exactly
    }

    It 'the clock is ahead and w32tm can not set it: no repair, one finding (exit 0)' {
        $script:sys.Offset      = -90
        $script:sys.ResyncWorks = $false
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        [long]$ctx.State   | Should -Be 0x3F
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('the clock is more than 1 minute ahead (compared with time.windows.com)')
    }

    It 'the clock is two days behind: more than Windows Time corrects, and the big jump hint' {
        $script:sys.Offset  = 172800
        $script:sys.Changes = Read-ChangeFixture 'clock-changes-cmos.json'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @(
            'the clock is more than 1 minute behind (compared with time.windows.com) - more than Windows Time corrects by itself (15 hours), set the date and time by hand',
            'the clock was corrected by more than 1 hour in the last 7 days - if it is wrong after every start, the mainboard battery (CMOS) may be empty')
    }

    It 'Windows Time disabled and the clock off: start type back to Manual, then the clock is set' {
        $script:sys.Service.StartMode = 'Disabled'
        $script:sys.Offset = 120
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        @($ctx.Repairs)     | Should -Be @(
            'service W32Time (Windows Time): start type Disabled -> Manual',
            'clock set by Windows Time (was more than 1 minute behind)')
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Set-TimeServiceStartMode -Times 1 -Exactly -ParameterFilter { $Mode -eq 'demand' }
    }

    It 'with -NoRepair nothing is changed and the problems stay findings (exit 0)' {
        $script:sys.Service.StartMode = 'Disabled'
        $script:sys.Offset = 120
        $ctx  = New-Context -NoRepair
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @(
            'service W32Time (Windows Time) is disabled - Windows never sets the clock',
            'the clock is more than 1 minute behind (compared with time.windows.com)')
        Should -Invoke Set-TimeServiceStartMode -Times 0 -Exactly
        Should -Invoke Start-TimeService        -Times 0 -Exactly
        Should -Invoke Invoke-TimeResync        -Times 0 -Exactly
        Should -Invoke Invoke-SntpQuery         -Times 1 -Exactly
    }

    It 'settings and task that keep Windows from setting the clock, and another time zone' {
        $script:sys.Config    = Read-ConfigFixture 'config-nosync.json'
        $script:sys.TaskState = 'Disabled'
        $script:sys.Zone      = [pscustomobject]@{ Id = 'UTC'; DisplayName = '(UTC) Coordinated Universal Time' }
        $ctx  = New-Context -Zone 'W. Europe Standard Time'
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'Windows Time is set not to synchronize (Type NoSync) - "Set time automatically" is off',
            'the time zone is UTC, expected W. Europe Standard Time')
    }

    It 'the weekly task disabled outside a domain is a finding' {
        $script:sys.TaskState = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        @($ctx.Findings) | Should -Be @('scheduled task SynchronizeTime is disabled - Windows does not set the clock once a week')
    }

    It 'the time server can not be reached: one finding, w32tm is not asked (exit 0)' {
        $script:sys.Reachable = $false
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('could not compare the clock with the time server time.windows.com: no answer (TimedOut)')
        Should -Invoke Invoke-TimeResync -Times 0 -Exactly
    }

    It 'a source that can not be read is a finding, the others are still checked (exit 0)' {
        Mock Get-TimeConfig        { throw 'registry not readable' }
        Mock Get-LocalTimeZoneInfo { throw 'no time zone' }
        Mock Get-ClockChangeEvents { throw 'The RPC server is unavailable' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'could not read the Windows Time settings: registry not readable',
            'could not read the time zone: no time zone',
            'could not read the clock changes from the System log: The RPC server is unavailable')
        Should -Invoke Get-SyncTaskState -Times 0 -Exactly
    }

    It 'a failed run sets the start type back to Disabled (rollback, exit 30)' {
        $script:sys.Service.StartMode = 'Disabled'
        Mock Get-TimeStatus { throw 'boom' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode                    | Should -Be 30
        $script:sys.Service.StartMode    | Should -Be 'Disabled'
        $ctx.Rollback['ServiceRepaired'] | Should -Be 'UNDONE'
        $ctx.Rollback['ClockResynced']   | Should -Be 'KEEP'
    }

    It 'without Windows Time: stops in Preflight (exit 10)' {
        $script:sys.Service = @{ Exists = $false; State = 'Missing'; StartMode = 'Missing' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Invoke-SntpQuery -Times 0 -Exactly
    }

    It 'not on Windows: stops in Preflight (exit 10)' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        $script:sys.TaskState = 'Disabled'
        foreach ($run in 1..2) {
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'TimeWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Clock OK' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script            | Should -Be 'TimeWatch'
        $last.version           | Should -Be $script:Version
        @($last.findings).Count | Should -Be 1
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter {
            $Source -eq 'TimeWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'every repair is notified, also when the findings stay the same' {
        foreach ($run in 1..2) {
            $script:sys.Offset = 300
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'TimeWatch' -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Clock OK' -Json
        }
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter { $Id -eq 1001 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 2 -Exactly
    }
}
