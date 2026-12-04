#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches the sound of this PC: the Windows audio services, the sound hardware and its
    drivers, the playback devices (speakers, headphones) and whether the sound is muted or
    turned almost all the way down.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    AudioWatch repairs only the audio services, because Windows needs them for any sound at all
    and they are meant to run all the time. Everything else is reported as a finding:

      Preflight  Windows, admin, service "Audiosrv" (Windows Audio) exists
      Execute    ServicesRepaired - a disabled audio service gets its default start type
                                    (Automatic) back, a stopped one is started
                                    (Undo: Disabled again; skipped with -NoRepair)
                 StatusCollected  - read-only: audio services, sound devices and their drivers,
                                    playback devices, volume and mute of the default playback
                                    device -> findings

    Findings go to the Application event log (source AudioWatch, ID 1003) on every run and, with
    -NotifyUrl, as a POST (e.g. https://ntfy.sh/<topic>) only when the set of findings changes.
    Repairs are logged with ID 1001 and always notified.

    -Install copies the script and the PCWatch.Core module to <DataDir>, registers the event
    source and the scheduled task. -Uninstall removes the scheduled task (logs stay).

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks and change nothing.
.PARAMETER Json
    Print no coloured report; write one compact JSON object to stdout instead.
.PARAMETER NoRollback
    On a failure keep every change (for debugging).
.PARAMETER NoRepair
    Change nothing at all: no start type changes, no service starts.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "AudioWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
.PARAMETER Uninstall
    Remove the scheduled task. Logs and the event log source stay.
.PARAMETER IntervalMinutes
    Install only: how often the scheduled task runs. Default 60.
.PARAMETER KeepDays
    Logs older than this are deleted after each monitor run. Default 30.
.PARAMETER NotifyUrl
    Optional URL that gets an HTTP POST with a one-line text on a repair or when the findings
    change (e.g. an ntfy topic URL). Stored in the scheduled task - treat it like a password,
    never commit it.
.PARAMETER DataDir
    Folder for the installed script, logs and status files.
    Default: %ProgramData%\PCWatch\AudioWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM and the
    PCWatch.Core module.
.EXAMPLE
    ./Invoke-AudioWatch.ps1 -PreflightOnly                     # only the Preflight checks
    ./Invoke-AudioWatch.ps1 -NoRepair                          # full report, change nothing
    ./Invoke-AudioWatch.ps1 -Install -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-AudioWatch.ps1 -Uninstall
    ./Invoke-AudioWatch.ps1 -Json                              # machine-readable result on stdout
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions and task script blocks, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$NoRepair,
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateRange(15, 1440)][int]$IntervalMinutes = 60,
    [ValidateRange(1, 365)][int]$KeepDays          = 30,
    [string]$NotifyUrl = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'AudioWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'AudioWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'AudioWatch'
$script:Version = '1.0.0'

# PCWatch.Core: next to the installed copy, or in the repository two folders up.
$coreManifest = @(
    (Join-Path $PSScriptRoot 'modules/PCWatch.Core/PCWatch.Core.psd1'),
    (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1')
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $coreManifest) {
    throw "PCWatch.Core not found: expected $PSScriptRoot\modules\PCWatch.Core or the repository's modules folder"
}
Import-Module $coreManifest -Force

# === CONFIG 1: shared bitmask - one bit per check/task, append only =========
[Flags()] enum State {
    None                    = 0
    # Preflight checks (all modes)
    RunningOnWindows        = 1          # 0x0001
    RunningAsAdmin          = 2          # 0x0002
    # Preflight checks (monitor)
    AudioServiceFound       = 4          # 0x0004
    # Execute (monitor)
    ServicesRepaired        = 8          # 0x0008  task (repair)
    StatusCollected         = 16         # 0x0010  task (read-only)
    # Install
    ScheduledTasksAvailable = 32         # 0x0020  preflight check
    DataDirLocked           = 64         # 0x0040  prepare task
    ScriptInstalled         = 128        # 0x0080  prepare task
    EventSourceReady        = 256        # 0x0100  prepare task
    TaskRegistered          = 512        # 0x0200  execute task
    TaskExists              = 1024       # 0x0400  post check
    TaskRunsCleanly         = 2048       # 0x0800  post check (optional)
    # Uninstall
    TaskRemoved             = 4096       # 0x1000  execute task
    TaskGone                = 8192       # 0x2000  post check
}

# The services every sound needs, in start order (Windows Audio depends on the endpoint builder),
# with the start type Windows 10/11 ships them with.
$script:AudioServices = @(
    [pscustomobject]@{ Name = 'AudioEndpointBuilder'; Display = 'Windows Audio Endpoint Builder'; Default = 'Automatic' }
    [pscustomobject]@{ Name = 'Audiosrv';             Display = 'Windows Audio';                  Default = 'Automatic' }
)

# Value names under MMDevices\Audio\Render\{id}\Properties: device description ("Speakers")
# and the name of the hardware it belongs to ("Example High Definition Audio").
$script:PropDeviceDesc = '{a45c254e-df1c-4efd-8020-67d146a850e0},2'
$script:PropDeviceName = '{b3f8fa53-0004-438e-9003-51a46e139bfc},6'

# Below this the sound counts as turned almost all the way down.
$script:MinVolumePercent = 5

$script:MaxFindings = 25

# Device Manager problem codes of sound devices, as plain text.
$script:ProblemCodes = @{
    1  = 'is not configured correctly'
    3  = 'has a driver that may be damaged'
    10 = 'can not start'
    18 = 'needs its driver installed again'
    19 = 'has damaged registry settings'
    22 = 'is disabled in Device Manager'
    24 = 'is not present or not working'
    28 = 'has no driver installed'
    31 = 'is not working properly'
    43 = 'was stopped by Windows after it reported problems'
}

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log writing, notification and scheduled task are in PCWatch.Core)

# Name, Exists, State (Running, Stopped, ...), StartMode (Auto, Manual, Disabled) of every audio service.
function Get-AudioServiceInfo {
    @(foreach ($s in $script:AudioServices) {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
        if ($svc) { [pscustomobject]@{ Name = $s.Name; Exists = $true; State = [string]$svc.State; StartMode = [string]$svc.StartMode } }
        else      { [pscustomobject]@{ Name = $s.Name; Exists = $false; State = 'Missing'; StartMode = 'Missing' } }
    })
}

# sc.exe instead of Set-Service: the same call works on Windows PowerShell 5.1 and PowerShell 7.
function Set-AudioServiceStartMode ([string]$Name, [ValidateSet('demand', 'auto', 'disabled')][string]$Mode) {
    $out = & sc.exe config $Name start= $Mode 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config $Name start= $Mode failed ($LASTEXITCODE): $out" }
}

# Starts a service and waits at most $TimeoutSec for it to run.
function Start-AudioService ([string]$Name, [int]$TimeoutSec = 30) {
    $sc = [System.ServiceProcess.ServiceController]::new($Name)
    try {
        if ($sc.Status -ne 'Running') {
            if ($sc.Status -ne 'StartPending') { $sc.Start() }
            $sc.WaitForStatus('Running', [TimeSpan]::FromSeconds($TimeoutSec))
        }
    } finally { $sc.Dispose() }
}

# Sound hardware (Device Manager: Sound, video and game controllers): Name, ProblemCode (0 = fine).
function Get-SoundDeviceInfo {
    @(Get-CimInstance -ClassName Win32_SoundDevice -ErrorAction Stop | ForEach-Object {
        $code = 0
        if ($_.PSObject.Properties['ConfigManagerErrorCode'] -and $null -ne $_.ConfigManagerErrorCode) { $code = [int]$_.ConfigManagerErrorCode }
        [pscustomobject]@{ Name = [string]$_.Name; ProblemCode = $code }
    })
}

# Playback devices from the registry: Id ({guid}), Name, State (Active, Disabled, NotPresent,
# Unplugged, Unknown).
function Get-PlaybackDeviceInfo {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
    if (-not (Test-Path -LiteralPath $root)) { return @() }
    @(foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
        $reg   = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        $props = Get-ItemProperty -LiteralPath "$($k.PSPath)\Properties" -ErrorAction SilentlyContinue
        $value = 0
        if ($reg -and $reg.PSObject.Properties['DeviceState']) { $value = [long]$reg.DeviceState }
        $desc = ''
        $name = ''
        if ($props) {
            $p = $props.PSObject.Properties[$script:PropDeviceDesc]
            if ($p) { $desc = [string]$p.Value }
            $p = $props.PSObject.Properties[$script:PropDeviceName]
            if ($p) { $name = [string]$p.Value }
        }
        [pscustomobject]@{
            Id    = [string]$k.PSChildName
            Name  = Format-EndpointName $desc $name
            State = ConvertTo-EndpointState $value
        }
    })
}

# Core Audio (IMMDeviceEnumerator, IAudioEndpointVolume) as a small C# type. Plain C# 5 so that
# Windows PowerShell 5.1 compiles it too. Every method keeps its HRESULT ([PreserveSig]).
$script:AudioInteropSource = @'
using System;
using System.Runtime.InteropServices;

namespace PCWatch.AudioWatch {
    [ComImport, Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IAudioEndpointVolume {
        [PreserveSig] int RegisterControlChangeNotify(IntPtr notify);
        [PreserveSig] int UnregisterControlChangeNotify(IntPtr notify);
        [PreserveSig] int GetChannelCount(out uint count);
        [PreserveSig] int SetMasterVolumeLevel(float level, ref Guid context);
        [PreserveSig] int SetMasterVolumeLevelScalar(float level, ref Guid context);
        [PreserveSig] int GetMasterVolumeLevel(out float level);
        [PreserveSig] int GetMasterVolumeLevelScalar(out float level);
        [PreserveSig] int SetChannelVolumeLevel(uint channel, float level, ref Guid context);
        [PreserveSig] int SetChannelVolumeLevelScalar(uint channel, float level, ref Guid context);
        [PreserveSig] int GetChannelVolumeLevel(uint channel, out float level);
        [PreserveSig] int GetChannelVolumeLevelScalar(uint channel, out float level);
        [PreserveSig] int SetMute([MarshalAs(UnmanagedType.Bool)] bool mute, ref Guid context);
        [PreserveSig] int GetMute([MarshalAs(UnmanagedType.Bool)] out bool mute);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMMDevice {
        [PreserveSig] int Activate(ref Guid iid, int clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object iface);
        [PreserveSig] int OpenPropertyStore(int access, out IntPtr properties);
        [PreserveSig] int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
        [PreserveSig] int GetState(out int state);
    }

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMMDeviceEnumerator {
        [PreserveSig] int EnumAudioEndpoints(int dataFlow, int stateMask, out IntPtr devices);
        [PreserveSig] int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
    }

    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    class MMDeviceEnumerator { }

    public class VolumeInfo {
        public string Id;
        public float Level;
        public bool Muted;
    }

    public static class DefaultPlayback {
        const int ERender = 0;
        const int EConsole = 0;
        const int ClsctxAll = 23;
        const int ENotFound = unchecked((int)0x80070490);

        // Volume and mute of the default playback device; null when there is none.
        public static VolumeInfo Read() {
            IMMDeviceEnumerator enumerator = (IMMDeviceEnumerator)(new MMDeviceEnumerator());
            IMMDevice device;
            int hr = enumerator.GetDefaultAudioEndpoint(ERender, EConsole, out device);
            if (hr == ENotFound) { return null; }
            Marshal.ThrowExceptionForHR(hr);
            string id;
            Marshal.ThrowExceptionForHR(device.GetId(out id));
            Guid iid = typeof(IAudioEndpointVolume).GUID;
            object activated;
            Marshal.ThrowExceptionForHR(device.Activate(ref iid, ClsctxAll, IntPtr.Zero, out activated));
            IAudioEndpointVolume volume = (IAudioEndpointVolume)activated;
            float level;
            Marshal.ThrowExceptionForHR(volume.GetMasterVolumeLevelScalar(out level));
            bool muted;
            Marshal.ThrowExceptionForHR(volume.GetMute(out muted));
            VolumeInfo info = new VolumeInfo();
            info.Id = id;
            info.Level = level;
            info.Muted = muted;
            return info;
        }
    }
}
'@

function Initialize-AudioInterop {
    if (-not ('PCWatch.AudioWatch.DefaultPlayback' -as [type])) {
        Add-Type -TypeDefinition $script:AudioInteropSource -Language CSharp
    }
}

# Default playback device: Id ({0.0.0.00000000}.{guid}), Percent (0-100), Muted; $null when none.
function Get-DefaultPlaybackVolume {
    Initialize-AudioInterop
    $v = ('PCWatch.AudioWatch.DefaultPlayback' -as [type])::Read()     # type exists only after Add-Type
    if ($null -eq $v) { return $null }
    [pscustomobject]@{ Id = [string]$v.Id; Percent = [int][Math]::Round([double]$v.Level * 100); Muted = [bool]$v.Muted }
}

# === Pure logic (no I/O) ====================================================

# The low four bits of DeviceState are the state; Windows sets flags in the high bits.
function ConvertTo-EndpointState ([long]$Value) {
    switch ($Value -band 0xF) {
        1       { 'Active' }
        2       { 'Disabled' }
        4       { 'NotPresent' }
        8       { 'Unplugged' }
        default { 'Unknown' }
    }
}

# "Speakers (Example High Definition Audio)", as the Sound settings show it.
function Format-EndpointName ([string]$Description, [string]$Device) {
    if ($Description -and $Device) { return '{0} ({1})' -f $Description, $Device }
    if ($Description) { return $Description }
    if ($Device) { return $Device }
    'unknown playback device'
}

# The {guid} at the end of a Core Audio device id, which is the device's registry key name.
function Get-EndpointKey ([string]$Id) {
    if ($Id -match '(\{[0-9A-Fa-f-]{36}\})\s*$') { return $Matches[1].ToLowerInvariant() }
    ''
}

function Find-Service ([object[]]$Services, [string]$Name) {
    @($Services | Where-Object { $null -ne $_ -and $_.Name -eq $Name }) | Select-Object -First 1
}

# Services worth repairing: Name, Display, Enable (start type back to the default), Start.
function Select-ServiceRepairs ([object[]]$Services, [object[]]$Watch = $script:AudioServices) {
    @(foreach ($w in @($Watch | Where-Object { $null -ne $_ })) {
        $s = Find-Service $Services $w.Name
        if (-not $s -or -not $s.Exists) { continue }
        $enable = $s.StartMode -eq 'Disabled'
        $start  = $s.State -ne 'Running'
        if ($enable -or $start) {
            [pscustomobject]@{ Name = $w.Name; Display = $w.Display; To = $w.Default; Enable = $enable; Start = $start }
        }
    })
}

# sc.exe start type for a default start type from $script:AudioServices.
function ConvertTo-ScStartMode ([string]$StartType) {
    switch ($StartType) {
        'Manual'    { 'demand' }
        'Automatic' { 'auto' }
        'Disabled'  { 'disabled' }
        default     { throw "unknown start type: $StartType" }
    }
}

# Missing, disabled and stopped audio services, as they are now.
function Get-ServiceFindings ([object[]]$Services, [object[]]$Watch = $script:AudioServices) {
    @(foreach ($w in @($Watch | Where-Object { $null -ne $_ })) {
        $s = Find-Service $Services $w.Name
        if (-not $s -or -not $s.Exists) { "service $($w.Name) ($($w.Display)) not found - no sound at all"; continue }
        if ($s.StartMode -eq 'Disabled') { "service $($w.Name) ($($w.Display)) is disabled - no sound at all" }
        elseif ($s.State -ne 'Running')  { "service $($w.Name) ($($w.Display)) is not running - no sound at all" }
    })
}

function Test-AudioRunning ([object[]]$Services) {
    @($script:AudioServices | Where-Object {
        $s = Find-Service $Services $_.Name
        -not ($s -and $s.Exists -and $s.State -eq 'Running')
    }).Count -eq 0
}

function Format-ProblemCode ([int]$Code) {
    if ($script:ProblemCodes.ContainsKey($Code)) { return $script:ProblemCodes[$Code] }
    'has a problem'
}

# No sound hardware at all, or hardware Device Manager reports a problem for.
function Get-SoundDeviceFindings ([object[]]$Devices) {
    $all = @($Devices | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) { return @('no sound device found - Device Manager lists no sound hardware') }
    @(foreach ($d in $all) {
        if ([int]$d.ProblemCode -ne 0) {
            'sound device {0} {1} (Device Manager code {2})' -f $d.Name, (Format-ProblemCode ([int]$d.ProblemCode)), [int]$d.ProblemCode
        }
    })
}

# Playback devices that are there (not removed hardware).
function Select-KnownEndpoints ([object[]]$Endpoints) {
    @($Endpoints | Where-Object { $null -ne $_ -and $_.State -ne 'NotPresent' })
}

# No playback device, or none active (with every disabled and unplugged one).
function Get-PlaybackFindings ([object[]]$Endpoints) {
    $known = @(Select-KnownEndpoints $Endpoints)
    if ($known.Count -eq 0) { return @('no playback device found - no speakers or headphones are set up') }
    if (@($known | Where-Object State -eq 'Active').Count -gt 0) { return @() }
    $out = @('no playback device is active - check that speakers or headphones are plugged in and switched on')
    foreach ($e in @($known | Where-Object State -eq 'Disabled'))  { $out += "playback device $($e.Name) is disabled (Sound settings)" }
    foreach ($e in @($known | Where-Object State -eq 'Unplugged')) { $out += "playback device $($e.Name) is unplugged" }
    $out
}

# Name of the default playback device from the endpoint list.
function Get-DefaultEndpointName ($Volume, [object[]]$Endpoints) {
    $key = Get-EndpointKey $Volume.Id
    $e   = @($Endpoints | Where-Object { $null -ne $_ -and $key -and ([string]$_.Id).ToLowerInvariant() -eq $key }) | Select-Object -First 1
    if ($e) { return $e.Name }
    'default playback device'
}

# Muted, or turned almost all the way down. The text holds no percentage, so it stays the same
# while the problem stays (and is notified once).
function Get-VolumeFindings ($Volume, [object[]]$Endpoints, [int]$MinPercent = $script:MinVolumePercent) {
    if ($null -eq $Volume) { return @('no default playback device is set (Sound settings)') }
    $name = Get-DefaultEndpointName $Volume $Endpoints
    if ($Volume.Muted) { return @("${name}: the sound is muted") }
    if ([int]$Volume.Percent -lt $MinPercent) { return @("${name}: the volume is turned almost all the way down (below $MinPercent %)") }
    @()
}

# Keeps the notification short: at most $Max findings plus a count of the rest.
function Limit-Findings ([string[]]$Findings, [int]$Max = $script:MaxFindings) {
    $all = @($Findings | Where-Object { $_ })
    if ($all.Count -le $Max) { return $all }
    @($all[0..($Max - 1)]) + "... and $($all.Count - $Max) more (see the log)"
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$Keep, [string]$Url, [bool]$NoRep = $false) {
    $a = @('-KeepDays', $Keep)
    if ($NoRep) { $a += '-NoRepair' }
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === Repair (calls the I/O functions) =======================================

# Sets disabled audio services back to Automatic and starts stopped ones, in start order. Changed
# start types go to $Changed (for Undo). A service only counts as repaired when it runs
# afterwards; a failure only warns. Returns the repair texts.
function Invoke-ServiceRepair ($Changed) {
    @(foreach ($r in @(Select-ServiceRepairs (Get-AudioServiceInfo))) {
        $what = @()
        try {
            if ($r.Enable) {
                Set-AudioServiceStartMode $r.Name (ConvertTo-ScStartMode $r.To)
                $Changed.Add($r)
                $what += "start type Disabled -> $($r.To)"
            }
            Start-AudioService $r.Name
            if ($r.Start) { $what += 'started' }
        } catch {
            Write-Host "    $($r.Name): $($_.Exception.Message)" -ForegroundColor Yellow
        }
        $now = Find-Service @(Get-AudioServiceInfo) $r.Name
        if ($now -and $now.State -eq 'Running' -and $what.Count -gt 0) {
            Write-Host ('    {0}: {1}' -f $r.Name, ($what -join ', ')) -ForegroundColor Green
            'service {0} ({1}): {2}' -f $r.Name, $r.Display, ($what -join ', ')
        } else {
            Write-Host "    $($r.Name): still not running" -ForegroundColor Yellow
        }
    })
}

# === Status collection (calls the I/O functions, never throws) ==============

# Every source on its own: one that can not be read becomes a finding, the others still run.
function Get-AudioStatus {
    $found   = [System.Collections.Generic.List[string]]::new()
    $summary = [ordered]@{}

    $services = @()
    try {
        $services = @(Get-AudioServiceInfo)
        foreach ($s in $services) { $summary["service $($s.Name)"] = '{0}, {1}' -f $s.State, $s.StartMode }
        foreach ($f in Get-ServiceFindings $services) { $found.Add($f) }
    } catch { $found.Add("could not read the audio services: $($_.Exception.Message)") }

    try {
        $devices = @(Get-SoundDeviceInfo)
        foreach ($d in $devices) {
            $summary["sound device: $($d.Name)"] = $(if ([int]$d.ProblemCode -eq 0) { 'ok' } else { "code $($d.ProblemCode)" })
        }
        foreach ($f in Get-SoundDeviceFindings $devices) { $found.Add($f) }
    } catch { $found.Add("could not read the sound devices: $($_.Exception.Message)") }

    $endpoints     = @()
    $endpointsRead = $false
    try {
        $endpoints     = @(Get-PlaybackDeviceInfo)
        $endpointsRead = $true
        foreach ($e in @(Select-KnownEndpoints $endpoints)) { $summary["playback: $($e.Name)"] = $e.State }
        foreach ($f in Get-PlaybackFindings $endpoints) { $found.Add($f) }
    } catch { $found.Add("could not read the playback devices: $($_.Exception.Message)") }

    # Volume only when sound could play at all; otherwise the findings above say everything.
    $active = @(Select-KnownEndpoints $endpoints | Where-Object State -eq 'Active')
    if ((Test-AudioRunning $services) -and (-not $endpointsRead -or $active.Count -gt 0)) {
        try {
            $vol = Get-DefaultPlaybackVolume
            if ($null -ne $vol) {
                $summary['default playback']  = Get-DefaultEndpointName $vol $endpoints
                $summary['volume']            = '{0} %{1}' -f $vol.Percent, $(if ($vol.Muted) { ', muted' } else { '' })
            }
            foreach ($f in Get-VolumeFindings $vol $endpoints) { $found.Add($f) }
        } catch { $found.Add("could not read the volume: $($_.Exception.Message)") }
    }

    [pscustomobject]@{ Summary = $summary; Findings = $found.ToArray() }
}

function Write-AudioSummary ($Summary) {
    foreach ($e in $Summary.GetEnumerator()) {
        Write-Host ('    {0,-36} {1}' -f $e.Key, $e.Value) -ForegroundColor DarkGray
    }
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext ([bool]$Repair = (-not $NoRepair.IsPresent)) {
    $script:Cfg = @{ NoRepair = -not $Repair }
    $script:ChangedServices = [System.Collections.Generic.List[object]]::new()

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::AudioServiceFound; Phase = 'Preflight'
            Test = { [bool](@(Get-AudioServiceInfo | Where-Object { $_.Name -eq 'Audiosrv' -and $_.Exists }).Count) }
            Hint = 'Service "Audiosrv" (Windows Audio) not found' }
    )

    $tasks = @(
        # the only change: audio services back to their default start type, and started
        [pscustomobject]@{ State = [State]::ServicesRepaired; Phase = 'Execute'
            Requires = [State]::AudioServiceFound
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                # a repair that can not run is no failure of the run: the findings show the problem
                try   { foreach ($r in Invoke-ServiceRepair $script:ChangedServices) { $script:Repairs.Add($r) } }
                catch { Write-Host "    service repair skipped: $($_.Exception.Message)" -ForegroundColor Yellow } }
            # back to Disabled, only the services this run changed, newest first
            Undo   = {
                for ($i = $script:ChangedServices.Count - 1; $i -ge 0; $i--) {
                    Set-AudioServiceStartMode $script:ChangedServices[$i].Name 'disabled'
                    $script:ChangedServices.RemoveAt($i)
                } } }

        # read-only: services, sound devices, playback devices, volume -> findings
        [pscustomobject]@{ State = [State]::StatusCollected; Phase = 'Execute'
            Requires = [State]::ServicesRepaired
            Run    = {
                $status = Get-AudioStatus
                Write-AudioSummary $status.Summary
                foreach ($f in Limit-Findings $status.Findings) {
                    Write-Host "    finding: $f" -ForegroundColor Yellow
                    $script:Findings.Add($f)
                } } }
    )

    $ctx = New-PCWatchContext -StateType ([State]) -Checks $checks -Tasks $tasks
    $ctx.Cfg = $script:Cfg
    $script:Repairs  = $ctx.Repairs      # the task blocks add to them; the run record reads them
    $script:Findings = $ctx.Findings
    $ctx
}

# Dot-sourcing (tests) only loads the functions; running the file executes.
if ($MyInvocation.InvocationName -ne '.') {
    $mode = if ($Install) { 'Install' } elseif ($Uninstall) { 'Uninstall' } else { 'Monitor' }
    $ctx = switch ($mode) {
        'Install' {
            New-PCWatchInstallContext -StateType ([State]) -Name $script:Name -Version $script:Version `
                -ScriptPath $PSCommandPath -DataDir $DataDir -IntervalMinutes $IntervalMinutes `
                -ScriptArguments (Get-TaskArguments $KeepDays $NotifyUrl $NoRepair.IsPresent) `
                -Description "Watches the sound every $IntervalMinutes min (AudioWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'audio watch' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Sound OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
