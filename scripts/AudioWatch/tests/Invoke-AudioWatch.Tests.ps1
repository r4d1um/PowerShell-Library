# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-AudioWatch.ps1.
# Nothing here touches a real service, sound device, registry or the Core Audio API: playback
# and sound devices come from tests/fixtures/*.json, services and the volume from a fake PC
# (hashtable). Changing a start type and starting a service change that fake PC. Windows/admin
# checks, event log writing and notification are mocked in PCWatch.Core.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-AudioWatch.ps1"

    $script:Fixtures  = Join-Path $PSScriptRoot 'fixtures'
    $script:SpeakerId = '{0.0.0.00000000}.{00000000-0000-0000-0000-0000000000a1}'

    # Windows PowerShell 5.1's ConvertFrom-Json writes a whole array as ONE object to the
    # pipeline, so it is assigned first and enumerated with foreach, never piped on directly.
    function Read-JsonFixture ([string]$File) {
        $parsed = Get-Content -LiteralPath (Join-Path $script:Fixtures $File) -Raw | ConvertFrom-Json
        @(foreach ($x in @($parsed)) { $x })
    }

    function Read-PlaybackFixture ([string]$File) {
        @(foreach ($e in @(Read-JsonFixture $File)) {
            [pscustomobject]@{ Id = [string]$e.id; Name = [string]$e.name; State = [string]$e.state }
        })
    }

    function Read-SoundDeviceFixture ([string]$File) {
        @(foreach ($d in @(Read-JsonFixture $File)) {
            [pscustomobject]@{ Name = [string]$d.name; ProblemCode = [int]$d.problemCode }
        })
    }

    function New-FakeService ([string]$Name, [string]$State = 'Running', [string]$StartMode = 'Auto', [bool]$Exists = $true) {
        [pscustomobject]@{ Name = $Name; Exists = $Exists; State = $State; StartMode = $StartMode }
    }

    function New-FakeVolume ([int]$Percent = 40, [bool]$Muted = $false, [string]$Id = $script:SpeakerId) {
        [pscustomobject]@{ Id = $Id; Percent = $Percent; Muted = $Muted }
    }

    function New-Context ([switch]$NoRepair) {
        $ctx = New-ScriptContext -Repair (-not $NoRepair)
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'Audio services' {
    It 'running services need no repair and give no findings' {
        $s = @((New-FakeService 'AudioEndpointBuilder'), (New-FakeService 'Audiosrv'))
        @(Select-ServiceRepairs $s).Count | Should -Be 0
        @(Get-ServiceFindings $s).Count   | Should -Be 0
        Test-AudioRunning $s              | Should -BeTrue
    }
    It 'a stopped service is started, a disabled one gets its start type back first' {
        $s = @((New-FakeService 'AudioEndpointBuilder' 'Stopped' 'Disabled'), (New-FakeService 'Audiosrv' 'Stopped'))
        $r = @(Select-ServiceRepairs $s)
        @($r | ForEach-Object { $_.Name }) | Should -Be @('AudioEndpointBuilder', 'Audiosrv')
        $r[0].Enable | Should -BeTrue
        $r[0].To     | Should -Be 'Automatic'
        $r[1].Enable | Should -BeFalse
        $r[1].Start  | Should -BeTrue
        Test-AudioRunning $s | Should -BeFalse
    }
    It 'reports missing, disabled and stopped services' {
        $s = @((New-FakeService 'AudioEndpointBuilder' 'Stopped' 'Disabled'), (New-FakeService 'Audiosrv' -Exists $false))
        @(Get-ServiceFindings $s) | Should -Be @(
            'service AudioEndpointBuilder (Windows Audio Endpoint Builder) is disabled - no sound at all',
            'service Audiosrv (Windows Audio) not found - no sound at all')
        @(Get-ServiceFindings @((New-FakeService 'AudioEndpointBuilder'), (New-FakeService 'Audiosrv' 'Stopped' 'Manual'))) |
            Should -Be @('service Audiosrv (Windows Audio) is not running - no sound at all')
        @(Select-ServiceRepairs @(New-FakeService 'Audiosrv' -Exists $false)).Count | Should -Be 0
    }
    It 'maps the default start type to sc.exe' {
        ConvertTo-ScStartMode 'Automatic' | Should -Be 'auto'
        ConvertTo-ScStartMode 'Disabled'  | Should -Be 'disabled'
        { ConvertTo-ScStartMode 'Sometimes' } | Should -Throw '*unknown start type*'
    }
}

Describe 'Sound devices' {
    It 'devices without a problem give no findings' {
        @(Get-SoundDeviceFindings (Read-SoundDeviceFixture 'sound-devices-healthy.json')).Count | Should -Be 0
    }
    It 'names the Device Manager problem in plain words' {
        @(Get-SoundDeviceFindings (Read-SoundDeviceFixture 'sound-devices-no-driver.json')) |
            Should -Be @('sound device High Definition Audio Device has no driver installed (Device Manager code 28)')
        @(Get-SoundDeviceFindings @([pscustomobject]@{ Name = 'Example Audio'; ProblemCode = 99 })) |
            Should -Be @('sound device Example Audio has a problem (Device Manager code 99)')
    }
    It 'no sound hardware at all' {
        @(Get-SoundDeviceFindings @()) | Should -Be @('no sound device found - Device Manager lists no sound hardware')
    }
}

Describe 'Playback devices' {
    It 'reads the state from the low four bits of DeviceState' {
        ConvertTo-EndpointState 1          | Should -Be 'Active'
        ConvertTo-EndpointState 0x10000001 | Should -Be 'Active'
        ConvertTo-EndpointState 0x10000002 | Should -Be 'Disabled'
        ConvertTo-EndpointState 4          | Should -Be 'NotPresent'
        ConvertTo-EndpointState 8          | Should -Be 'Unplugged'
        ConvertTo-EndpointState 0          | Should -Be 'Unknown'
    }
    It 'names a device as the Sound settings do' {
        Format-EndpointName 'Speakers' 'Example High Definition Audio' | Should -Be 'Speakers (Example High Definition Audio)'
        Format-EndpointName 'Speakers' ''                              | Should -Be 'Speakers'
        Format-EndpointName '' 'Example USB Headset'                   | Should -Be 'Example USB Headset'
        Format-EndpointName '' ''                                      | Should -Be 'unknown playback device'
    }
    It 'takes the registry key name from a Core Audio device id' {
        Get-EndpointKey '{0.0.0.00000000}.{00000000-0000-0000-0000-0000000000A1}' | Should -Be '{00000000-0000-0000-0000-0000000000a1}'
        Get-EndpointKey 'nonsense' | Should -Be ''
    }
    It 'an active device gives no findings, disabled and removed ones neither' {
        @(Get-PlaybackFindings (Read-PlaybackFixture 'playback-healthy.json')).Count | Should -Be 0
    }
    It 'none active: one finding, plus every disabled and unplugged device, removed ones ignored' {
        @(Get-PlaybackFindings (Read-PlaybackFixture 'playback-none-active.json')) | Should -Be @(
            'no playback device is active - check that speakers or headphones are plugged in and switched on',
            'playback device Example Monitor (Example Display Audio) is disabled (Sound settings)',
            'playback device Speakers (Example High Definition Audio) is unplugged')
    }
    It 'no playback device, or only removed ones' {
        $none = 'no playback device found - no speakers or headphones are set up'
        @(Get-PlaybackFindings @()) | Should -Be @($none)
        @(Get-PlaybackFindings @([pscustomobject]@{ Id = '{x}'; Name = 'Headphones'; State = 'NotPresent' })) | Should -Be @($none)
    }
}

Describe 'Volume' {
    BeforeAll { $script:eps = Read-PlaybackFixture 'playback-healthy.json' }

    It 'a normal volume gives no findings' {
        @(Get-VolumeFindings (New-FakeVolume 40) $script:eps).Count | Should -Be 0
        @(Get-VolumeFindings (New-FakeVolume 5) $script:eps).Count  | Should -Be 0
    }
    It 'muted, and turned almost all the way down, name the default device' {
        @(Get-VolumeFindings (New-FakeVolume 40 $true) $script:eps) |
            Should -Be @('Speakers (Example High Definition Audio): the sound is muted')
        @(Get-VolumeFindings (New-FakeVolume 4) $script:eps) |
            Should -Be @('Speakers (Example High Definition Audio): the volume is turned almost all the way down (below 5 %)')
    }
    It 'an unknown device id and no default device' {
        @(Get-VolumeFindings (New-FakeVolume 0 $true '{0.0.0.00000000}.{00000000-0000-0000-0000-0000000000ff}') $script:eps) |
            Should -Be @('default playback device: the sound is muted')
        @(Get-VolumeFindings $null $script:eps) | Should -Be @('no default playback device is set (Sound settings)')
    }
    It 'the Core Audio interop type compiles' {
        Initialize-AudioInterop
        'PCWatch.AudioWatch.DefaultPlayback' -as [type] | Should -Not -BeNullOrEmpty
        { Initialize-AudioInterop } | Should -Not -Throw          # a second call reuses the type
    }
}

Describe 'Small helpers' {
    It 'stores the monitor settings in the task arguments, optional ones only when given' {
        Get-TaskArguments 30 '' | Should -Be @('-KeepDays', 30)
        Get-TaskArguments 30 'https://notify.example.invalid/t' $true |
            Should -Be @('-KeepDays', 30, '-NoRepair', '-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'keeps at most 25 findings plus a count of the rest' {
        $r = @(Limit-Findings @(1..30 | ForEach-Object { "finding $_" }))
        $r.Count | Should -Be 26
        $r[-1]   | Should -Be '... and 5 more (see the log)'
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'AudioWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'AudioWatch' } | Should -Not -Throw
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake PC
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake PC)' {
    BeforeEach {
        $script:sys = @{
            Services   = @{
                AudioEndpointBuilder = @{ Exists = $true; State = 'Running'; StartMode = 'Auto' }
                Audiosrv             = @{ Exists = $true; State = 'Running'; StartMode = 'Auto' }
            }
            StartWorks = $true         # does starting a service that is not disabled work?
            Devices    = Read-SoundDeviceFixture 'sound-devices-healthy.json'
            Playback   = Read-PlaybackFixture 'playback-healthy.json'
            Volume     = New-FakeVolume 40
        }
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Get-AudioServiceInfo {
            @(foreach ($n in 'AudioEndpointBuilder', 'Audiosrv') {
                $s = $script:sys.Services[$n]
                [pscustomobject]@{ Name = $n; Exists = $s.Exists; State = $s.State; StartMode = $s.StartMode }
            })
        }
        Mock Set-AudioServiceStartMode {
            $script:sys.Services[$Name].StartMode = @{ auto = 'Auto'; demand = 'Manual'; disabled = 'Disabled' }[$Mode]
        }
        Mock Start-AudioService {
            $s = $script:sys.Services[$Name]
            if ($s.StartMode -eq 'Disabled') { throw 'The service can not be started because it is disabled' }
            if (-not $script:sys.StartWorks) { throw 'Time out has expired' }
            $s.State = 'Running'
        }
        Mock Get-SoundDeviceInfo       { $script:sys.Devices }
        Mock Get-PlaybackDeviceInfo    { $script:sys.Playback }
        Mock Get-DefaultPlaybackVolume { $script:sys.Volume }
    }

    It 'a healthy PC: all green, mask 0x1F, nothing repaired, no findings' {
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        [long]$ctx.State    | Should -Be 0x1F
        $ctx.Repairs.Count  | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Set-AudioServiceStartMode -Times 0 -Exactly
        Should -Invoke Start-AudioService        -Times 0 -Exactly
        Should -Invoke Get-DefaultPlaybackVolume -Times 1 -Exactly
    }

    It 'Windows Audio stopped, starting helps: repaired, no findings' {
        $script:sys.Services.Audiosrv.State = 'Stopped'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        @($ctx.Repairs)     | Should -Be @('service Audiosrv (Windows Audio): started')
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Start-AudioService -Times 1 -Exactly -ParameterFilter { $Name -eq 'Audiosrv' }
    }

    It 'both services disabled: start type back to Automatic, started in order' {
        foreach ($n in 'AudioEndpointBuilder', 'Audiosrv') {
            $script:sys.Services[$n].State     = 'Stopped'
            $script:sys.Services[$n].StartMode = 'Disabled'
        }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        @($ctx.Repairs)     | Should -Be @(
            'service AudioEndpointBuilder (Windows Audio Endpoint Builder): start type Disabled -> Automatic, started',
            'service Audiosrv (Windows Audio): start type Disabled -> Automatic, started')
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Set-AudioServiceStartMode -Times 2 -Exactly -ParameterFilter { $Mode -eq 'auto' }
    }

    It 'disabled while still running: only the start type is a repair' {
        $script:sys.Services.Audiosrv.StartMode = 'Disabled'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        @($ctx.Repairs)     | Should -Be @('service Audiosrv (Windows Audio): start type Disabled -> Automatic')
        $ctx.Findings.Count | Should -Be 0
    }

    It 'the service does not start: no repair, one finding, the volume is not read (exit 0)' {
        $script:sys.Services.Audiosrv.State = 'Stopped'
        $script:sys.StartWorks = $false
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        [long]$ctx.State   | Should -Be 0x1F
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('service Audiosrv (Windows Audio) is not running - no sound at all')
        Should -Invoke Get-DefaultPlaybackVolume -Times 0 -Exactly
    }

    It 'with -NoRepair nothing is changed and the problem stays a finding (exit 0)' {
        $script:sys.Services.Audiosrv.State     = 'Stopped'
        $script:sys.Services.Audiosrv.StartMode = 'Disabled'
        $ctx  = New-Context -NoRepair
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('service Audiosrv (Windows Audio) is disabled - no sound at all')
        Should -Invoke Set-AudioServiceStartMode -Times 0 -Exactly
        Should -Invoke Start-AudioService        -Times 0 -Exactly
    }

    It 'no driver and nothing plugged in: findings, the volume is not read' {
        $script:sys.Devices  = Read-SoundDeviceFixture 'sound-devices-no-driver.json'
        $script:sys.Playback = Read-PlaybackFixture 'playback-none-active.json'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'sound device High Definition Audio Device has no driver installed (Device Manager code 28)',
            'no playback device is active - check that speakers or headphones are plugged in and switched on',
            'playback device Example Monitor (Example Display Audio) is disabled (Sound settings)',
            'playback device Speakers (Example High Definition Audio) is unplugged')
        Should -Invoke Get-DefaultPlaybackVolume -Times 0 -Exactly
    }

    It 'muted: one finding, nothing changed' {
        $script:sys.Volume = New-FakeVolume 60 $true
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('Speakers (Example High Definition Audio): the sound is muted')
    }

    It 'a source that can not be read is a finding, the others are still checked (exit 0)' {
        Mock Get-SoundDeviceInfo       { throw 'WMI not available' }
        Mock Get-PlaybackDeviceInfo    { throw 'access denied' }
        Mock Get-DefaultPlaybackVolume { throw 'Class not registered' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'could not read the sound devices: WMI not available',
            'could not read the playback devices: access denied',
            'could not read the volume: Class not registered')
    }

    It 'without Windows Audio: stops in Preflight (exit 10)' {
        $script:sys.Services.Audiosrv = @{ Exists = $false; State = 'Missing'; StartMode = 'Missing' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Start-AudioService -Times 0 -Exactly
    }

    It 'not on Windows: stops in Preflight (exit 10)' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        $script:sys.Volume = New-FakeVolume 60 $true
        foreach ($run in 1..2) {
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'AudioWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Sound OK' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script            | Should -Be 'AudioWatch'
        $last.version           | Should -Be $script:Version
        @($last.findings).Count | Should -Be 1
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter {
            $Source -eq 'AudioWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'every repair is notified, also when the findings stay the same' {
        foreach ($run in 1..2) {
            $script:sys.Services.Audiosrv.State = 'Stopped'
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'AudioWatch' -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Sound OK' -Json
        }
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter { $Id -eq 1001 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 2 -Exactly
    }
}
