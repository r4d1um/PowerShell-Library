#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches the clock of this PC: whether it is right (compared with a time server), whether
    Windows sets it automatically, the time zone, and big jumps that point to an empty mainboard
    battery.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    TimeWatch repairs only what Windows itself would do if it were allowed to. Everything else is
    reported as a finding:

      Preflight  Windows, admin, service "W32Time" (Windows Time) exists
      Execute    ServiceRepaired - a disabled Windows Time service gets its default start type
                                   (Manual) back (Undo: Disabled again; skipped with -NoRepair)
                 ClockResynced   - when the clock is off by more than -MaxOffsetSeconds, Windows
                                   Time is started and asked to set it (w32tm /resync); counted
                                   only when the clock is right afterwards (skipped with -NoRepair)
                 StatusCollected - read-only: Windows Time service and settings, the clock compared
                                   with -TimeServer (SNTP), the time sync scheduled task, the time
                                   zone, big clock corrections of the last 7 days -> findings

    Findings go to the Application event log (source TimeWatch, ID 1003) on every run and, with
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
    Change nothing at all: no start type change, no clock correction.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "TimeWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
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
.PARAMETER TimeServer
    Time server the clock is compared with (SNTP, UDP port 123). Default time.windows.com, the
    Windows default.
.PARAMETER MaxOffsetSeconds
    The clock counts as wrong when it is off by more than this. Default 60.
.PARAMETER ExpectedTimeZone
    Optional Windows time zone id (as Get-TimeZone or tzutil /g show it, e.g.
    "W. Europe Standard Time"); another time zone is a finding.
.PARAMETER DataDir
    Folder for the installed script, logs and status files.
    Default: %ProgramData%\PCWatch\TimeWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM and the
    PCWatch.Core module.
.EXAMPLE
    ./Invoke-TimeWatch.ps1 -PreflightOnly                     # only the Preflight checks
    ./Invoke-TimeWatch.ps1 -NoRepair                          # full report, change nothing
    ./Invoke-TimeWatch.ps1 -Install -ExpectedTimeZone 'W. Europe Standard Time' -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-TimeWatch.ps1 -Uninstall
    ./Invoke-TimeWatch.ps1 -Json                              # machine-readable result on stdout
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
    [ValidateRange(15, 1440)][int]$IntervalMinutes   = 60,
    [ValidateRange(1, 365)][int]$KeepDays            = 30,
    [string]$NotifyUrl = '',
    [ValidateNotNullOrEmpty()][string]$TimeServer    = 'time.windows.com',
    [ValidateRange(5, 86400)][int]$MaxOffsetSeconds  = 60,
    [string]$ExpectedTimeZone = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'TimeWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'TimeWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'TimeWatch'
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
    TimeServiceFound        = 4          # 0x0004
    # Execute (monitor)
    ServiceRepaired         = 8          # 0x0008  task (repair)
    ClockResynced           = 16         # 0x0010  task (repair)
    StatusCollected         = 32         # 0x0020  task (read-only)
    # Install
    ScheduledTasksAvailable = 64         # 0x0040  preflight check
    DataDirLocked           = 128        # 0x0080  prepare task
    ScriptInstalled         = 256        # 0x0100  prepare task
    EventSourceReady        = 512        # 0x0200  prepare task
    TaskRegistered          = 1024       # 0x0400  execute task
    TaskExists              = 2048       # 0x0800  post check
    TaskRunsCleanly         = 4096       # 0x1000  post check (optional)
    # Uninstall
    TaskRemoved             = 8192       # 0x2000  execute task
    TaskGone                = 16384      # 0x4000  post check
}

# Windows Time, with the start type Windows 10/11 ships it with outside a domain
# (Manual, trigger start: it starts on its own when the network comes up and once a week).
$script:TimeService = [pscustomobject]@{ Name = 'W32Time'; Display = 'Windows Time'; Default = 'Manual' }

# The scheduled task that makes Windows set the clock once a week outside a domain.
$script:SyncTaskPath = '\Microsoft\Windows\Time Synchronization\'
$script:SyncTaskName = 'SynchronizeTime'

# Phase correction limits of 0xFFFFFFFF mean "no limit".
$script:NoLimit = [long]4294967295

# Clock corrections of at least this many seconds in the last $JumpDays days are reported.
$script:JumpSeconds = 3600
$script:JumpDays    = 7

# NTP timestamps count seconds since 1900-01-01 UTC.
$script:NtpEpoch = [DateTime]::new(1900, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log writing, notification and scheduled task are in PCWatch.Core)

function Get-UtcNow { [DateTime]::UtcNow }

# Exists, State (Running, Stopped, ...), StartMode (Auto, Manual, Disabled) of Windows Time.
function Get-TimeServiceInfo {
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($script:TimeService.Name)'" -ErrorAction SilentlyContinue
    if ($svc) { [pscustomobject]@{ Exists = $true; State = [string]$svc.State; StartMode = [string]$svc.StartMode } }
    else      { [pscustomobject]@{ Exists = $false; State = 'Missing'; StartMode = 'Missing' } }
}

# sc.exe instead of Set-Service: the same call works on Windows PowerShell 5.1 and PowerShell 7.
function Set-TimeServiceStartMode ([ValidateSet('demand', 'auto', 'disabled')][string]$Mode) {
    $out = & sc.exe config $script:TimeService.Name start= $Mode 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config $($script:TimeService.Name) start= $Mode failed ($LASTEXITCODE): $out" }
}

# Starts Windows Time and waits at most $TimeoutSec for it to run.
function Start-TimeService ([int]$TimeoutSec = 30) {
    $sc = [System.ServiceProcess.ServiceController]::new($script:TimeService.Name)
    try {
        if ($sc.Status -ne 'Running') {
            if ($sc.Status -ne 'StartPending') { $sc.Start() }
            $sc.WaitForStatus('Running', [TimeSpan]::FromSeconds($TimeoutSec))
        }
    } finally { $sc.Dispose() }
}

# Asks Windows Time to set the clock now from its configured time source.
function Invoke-TimeResync {
    $out = & w32tm.exe /resync /rediscover 2>&1
    if ($LASTEXITCODE -ne 0) { throw "w32tm /resync failed ($LASTEXITCODE): $(($out | Select-Object -Last 1))" }
}

# Windows Time settings: Type (NTP, NT5DS, AllSync, NoSync), NtpServer, MaxPos/MaxNeg phase
# correction in seconds (how far Windows Time sets the clock forward / back by itself).
function Get-TimeConfig {
    $base   = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
    $params = Get-ItemProperty -LiteralPath "$base\Parameters" -ErrorAction Stop
    $config = Get-ItemProperty -LiteralPath "$base\Config" -ErrorAction SilentlyContinue
    $value  = {
        param($Obj, [string]$Name, $Default)
        if ($Obj -and $Obj.PSObject.Properties[$Name]) { $Obj.$Name } else { $Default }
    }
    [pscustomobject]@{
        Type      = [string](& $value $params 'Type' '')
        NtpServer = [string](& $value $params 'NtpServer' '')
        MaxPos    = ConvertTo-UInt32 (& $value $config 'MaxPosPhaseCorrection' $script:NoLimit)
        MaxNeg    = ConvertTo-UInt32 (& $value $config 'MaxNegPhaseCorrection' $script:NoLimit)
    }
}

# State of the weekly time sync scheduled task: Ready, Disabled, Running, ... or Missing.
function Get-SyncTaskState {
    $t = Get-ScheduledTask -TaskPath $script:SyncTaskPath -TaskName $script:SyncTaskName -ErrorAction SilentlyContinue
    if ($t) { [string]$t.State } else { 'Missing' }
}

# Id and display name of the time zone set on this PC.
function Get-LocalTimeZoneInfo {
    $tz = [TimeZoneInfo]::Local
    [pscustomobject]@{ Id = [string]$tz.Id; DisplayName = [string]$tz.DisplayName }
}

# One SNTP query (RFC 4330): the 48-byte answer, the request bytes and when it was sent and
# received (UTC, this PC's clock).
function Invoke-SntpQuery ([string]$Server, [int]$TimeoutMs = 3000) {
    $udp = [System.Net.Sockets.UdpClient]::new()
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $request = New-SntpRequest (Get-UtcNow)
        $udp.Connect($Server, 123)
        $sent = Get-UtcNow
        $null = $udp.Send($request, $request.Length)
        $from = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        $answer = $udp.Receive([ref]$from)
        $received = Get-UtcNow
        [pscustomobject]@{ Request = $request; Answer = $answer; SentUtc = $sent; ReceivedUtc = $received }
    } catch [System.Net.Sockets.SocketException] {
        throw "no answer ($($_.Exception.SocketErrorCode))"
    } finally { $udp.Dispose() }
}

# Kernel-General event 1 (the system time was changed) since the given time: TimeUtc of the event,
# OldTime and NewTime as the event stores them (UTC text with up to 9 fraction digits).
function Get-ClockChangeEvents ([DateTime]$SinceUtc) {
    $filter = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1; StartTime = $SinceUtc.ToLocalTime() }
    try { $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }
    @(foreach ($e in $events) {
        $data = @{}
        foreach ($n in ([xml]$e.ToXml()).SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
            $data[$n.GetAttribute('Name')] = [string]$n.InnerText
        }
        $old = if ($data.ContainsKey('OldTime')) { $data['OldTime'] } else { '' }
        $new = if ($data.ContainsKey('NewTime')) { $data['NewTime'] } else { '' }
        [pscustomobject]@{ TimeUtc = $e.TimeCreated.ToUniversalTime(); OldTime = $old; NewTime = $new }
    })
}

# === Pure logic (no I/O) ====================================================

# A DWORD from the registry (PowerShell reads 0xFFFFFFFF as -1) as an unsigned number.
function ConvertTo-UInt32 ($Value) {
    if ($null -eq $Value) { return $script:NoLimit }
    [long]$Value -band $script:NoLimit
}

# UTC date from text like 2026-12-04T09:00:00.500000000Z (event data has 9 fraction digits,
# .NET reads at most 7); $null when it is not a date.
function ConvertTo-UtcDate ($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    $text = ([string]$Value).Trim() -replace '(\.\d{7})\d+', '$1'
    $parsed = [DateTime]::MinValue
    $styles = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    if ([DateTime]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    $null
}

# 8 bytes NTP timestamp (big endian: seconds since 1900, then the fraction in 1/2^32 s).
function ConvertTo-NtpTimestamp ([DateTime]$Utc) {
    $ticks = ($Utc.ToUniversalTime() - $script:NtpEpoch).Ticks
    $sec   = [long][Math]::Floor($ticks / 10000000)
    $frac  = [long][Math]::Floor(($ticks - $sec * 10000000) * 4294967296 / 10000000)
    $sec   = $sec % 4294967296                         # era 1 starts in 2036
    $bytes = [byte[]]::new(8)
    for ($i = 0; $i -lt 4; $i++) {
        $bytes[$i]     = [byte](($sec  -shr (24 - 8 * $i)) -band 255)
        $bytes[$i + 4] = [byte](($frac -shr (24 - 8 * $i)) -band 255)
    }
    , $bytes
}

# UTC date from the NTP timestamp at $At in $Bytes; $null for an empty (all-zero) timestamp.
function ConvertFrom-NtpTimestamp ([byte[]]$Bytes, [int]$At) {
    [long]$sec  = 0
    [long]$frac = 0
    for ($i = 0; $i -lt 4; $i++) {
        $sec  = $sec  * 256 + $Bytes[$At + $i]
        $frac = $frac * 256 + $Bytes[$At + 4 + $i]
    }
    if ($sec -eq 0 -and $frac -eq 0) { return $null }
    if ($sec -lt 2147483648) { $sec += 4294967296 }   # high bit clear: era 1 (after 2036-02-07)
    $script:NtpEpoch.AddTicks($sec * 10000000 + [long][Math]::Round($frac * 10000000 / 4294967296))
}

# 48-byte SNTP client request: version 4, mode 3 (client), our send time as transmit timestamp.
function New-SntpRequest ([DateTime]$NowUtc) {
    $req = [byte[]]::new(48)
    $req[0] = 0x23                                    # LI 0, VN 4, mode 3
    [Array]::Copy([byte[]](ConvertTo-NtpTimestamp $NowUtc), 0, $req, 40, 8)
    , $req
}

# Offset of this PC's clock in seconds from an SNTP answer (RFC 4330): positive = the time server
# is ahead, so this clock is behind. Throws for an answer that can not be trusted.
function Get-NtpOffsetSeconds ([byte[]]$Answer, [byte[]]$Request, [DateTime]$SentUtc, [DateTime]$ReceivedUtc) {
    if ($null -eq $Answer -or $Answer.Length -lt 48) { throw 'the time server sent a short answer' }
    $leap    = $Answer[0] -shr 6
    $mode    = $Answer[0] -band 7
    $stratum = $Answer[1]
    if ($mode -ne 4 -and $mode -ne 5) { throw 'the answer is not from a time server' }
    if ($stratum -eq 0 -or $stratum -gt 15) { throw 'the time server refused to answer' }
    if ($leap -eq 3) { throw 'the time server is not synchronized itself' }
    if ($Request) {
        for ($i = 0; $i -lt 8; $i++) {
            if ($Answer[24 + $i] -ne $Request[40 + $i]) { throw 'the answer does not belong to the request' }
        }
    }
    $t2 = ConvertFrom-NtpTimestamp $Answer 32         # server received
    $t3 = ConvertFrom-NtpTimestamp $Answer 40         # server sent
    if ($null -eq $t2 -or $null -eq $t3) { throw 'the time server sent no time' }
    ((($t2 - $SentUtc).Ticks + ($t3 - $ReceivedUtc).Ticks) / 2) / 10000000
}

# "1 minute", "90 seconds", "15 hours" - only whole units, so a text stays the same.
function Format-Seconds ([long]$Seconds) {
    $unit = 'second'; $n = $Seconds
    if ($Seconds -ge 3600 -and $Seconds % 3600 -eq 0) { $unit = 'hour'; $n = $Seconds / 3600 }
    elseif ($Seconds -ge 60 -and $Seconds % 60 -eq 0) { $unit = 'minute'; $n = $Seconds / 60 }
    if ($n -eq 1) { "1 $unit" } else { "$n ${unit}s" }
}

# "+0.12 s" for the summary.
function Format-Offset ([double]$Seconds) {
    $s = [Math]::Round($Seconds, 2).ToString('0.00', [Globalization.CultureInfo]::InvariantCulture)
    if ($Seconds -ge 0) { "+$s s" } else { "$s s" }
}

function Test-ClockOk ($Clock, [int]$MaxOffset) {
    $null -ne $Clock -and $Clock.Ok -and [Math]::Abs([double]$Clock.Offset) -le $MaxOffset
}

# The service: disabled means the clock is never set. Stopped is normal (trigger start).
function Get-ServiceFindings ($Service) {
    $s = $script:TimeService
    if (-not $Service -or -not $Service.Exists) { return @("service $($s.Name) ($($s.Display)) not found - Windows never sets the clock") }
    if ($Service.StartMode -eq 'Disabled') { return @("service $($s.Name) ($($s.Display)) is disabled - Windows never sets the clock") }
    @()
}

# Settings that keep Windows from setting the clock.
function Get-ConfigFindings ($Config) {
    if ($null -eq $Config) { return @() }
    if ($Config.Type -eq 'NoSync') { return @('Windows Time is set not to synchronize (Type NoSync) - "Set time automatically" is off') }
    if ($Config.Type -in @('NTP', 'AllSync') -and -not ([string]$Config.NtpServer).Trim()) {
        return @('Windows Time has no time server set (NtpServer is empty)')
    }
    @()
}

# Only outside a domain (Type NTP or AllSync) the weekly task is what sets the clock.
function Get-SyncTaskFindings ([string]$TaskState, $Config) {
    if ($null -eq $Config -or $Config.Type -notin @('NTP', 'AllSync')) { return @() }
    if ($TaskState -eq 'Disabled') {
        return @("scheduled task $($script:SyncTaskName) is disabled - Windows does not set the clock once a week")
    }
    @()
}

# The clock compared with the time server. The texts hold no measured value, so a finding stays
# the same while the problem stays (and is notified once).
function Get-ClockFindings ($Clock, [string]$Server, [int]$MaxOffset, $Config) {
    if ($null -eq $Clock) { return @() }
    if (-not $Clock.Ok) { return @("could not compare the clock with the time server ${Server}: $($Clock.Error)") }
    $offset = [double]$Clock.Offset
    if ([Math]::Abs($offset) -le $MaxOffset) { return @() }
    $dir  = if ($offset -gt 0) { 'behind' } else { 'ahead' }
    $text = "the clock is more than $(Format-Seconds $MaxOffset) $dir (compared with $Server)"
    if ($Config) {
        # behind = the clock must go forward = positive phase correction
        $limit = if ($offset -gt 0) { [long]$Config.MaxPos } else { [long]$Config.MaxNeg }
        if ($limit -ne $script:NoLimit -and [Math]::Abs($offset) -gt $limit) {
            $text += " - more than Windows Time corrects by itself ($(Format-Seconds $limit)), set the date and time by hand"
        }
    }
    @($text)
}

function Get-TimeZoneFindings ($Zone, [string]$Expected) {
    if (-not $Expected -or $null -eq $Zone) { return @() }
    if ([string]$Zone.Id -ne $Expected.Trim()) { return @("the time zone is $($Zone.Id), expected $($Expected.Trim())") }
    @()
}

# Clock changes of at least $MinSeconds: TimeUtc, Seconds (positive = set forward).
function Select-ClockJumps ([object[]]$Changes, [long]$MinSeconds = $script:JumpSeconds) {
    @(foreach ($c in @($Changes | Where-Object { $null -ne $_ })) {
        $old = ConvertTo-UtcDate $c.OldTime
        $new = ConvertTo-UtcDate $c.NewTime
        if ($null -eq $old -or $null -eq $new) { continue }
        $sec = ($new - $old).TotalSeconds
        if ([Math]::Abs($sec) -ge $MinSeconds) { [pscustomobject]@{ TimeUtc = $c.TimeUtc; Seconds = $sec } }
    })
}

# Big corrections mostly come from a clock that lost its time while the PC was off.
function Get-JumpFindings ([object[]]$Jumps) {
    if (@($Jumps | Where-Object { $null -ne $_ }).Count -eq 0) { return @() }
    @("the clock was corrected by more than $(Format-Seconds $script:JumpSeconds) in the last $($script:JumpDays) days - " +
      'if it is wrong after every start, the mainboard battery (CMOS) may be empty')
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$Keep, [string]$Url, [bool]$NoRep = $false, [string]$Server = 'time.windows.com',
                            [int]$MaxOffset = 60, [string]$Zone = '') {
    $a = @('-KeepDays', $Keep, '-TimeServer', $Server, '-MaxOffsetSeconds', $MaxOffset)
    if ($NoRep) { $a += '-NoRepair' }
    if ($Zone) { $a += @('-ExpectedTimeZone', $Zone) }
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === Measuring and repairing (call the I/O functions) =======================

# The clock compared with the time server: Ok, Offset (seconds, positive = behind), Error.
function Measure-Clock ([string]$Server) {
    try {
        $q = Invoke-SntpQuery $Server
        $offset = Get-NtpOffsetSeconds $q.Answer $q.Request $q.SentUtc $q.ReceivedUtc
        [pscustomobject]@{ Ok = $true; Offset = [double]$offset; Error = '' }
    } catch {
        [pscustomobject]@{ Ok = $false; Offset = 0.0; Error = $_.Exception.Message }
    }
}

# Disabled Windows Time back to its default start type. Returns the repair text, or nothing.
function Invoke-ServiceRepair {
    $svc = Get-TimeServiceInfo
    if (-not $svc.Exists -or $svc.StartMode -ne 'Disabled') { return }
    $s = $script:TimeService
    Set-TimeServiceStartMode 'demand'
    $script:ServiceChanged = $true
    if ((Get-TimeServiceInfo).StartMode -ne 'Disabled') {
        Write-Host "    $($s.Name): start type Disabled -> $($s.Default)" -ForegroundColor Green
        "service $($s.Name) ($($s.Display)): start type Disabled -> $($s.Default)"
    }
}

# Measures the clock; when it is off, starts Windows Time and lets it set the clock, then measures
# again. Counted only when the clock is right afterwards. Leaves the last measurement in
# $script:Clock. Returns the repair text, or nothing.
function Invoke-ClockRepair ([string]$Server, [int]$MaxOffset) {
    $script:Clock = Measure-Clock $Server
    if (-not $script:Clock.Ok -or (Test-ClockOk $script:Clock $MaxOffset)) { return }
    if ((Get-TimeServiceInfo).StartMode -eq 'Disabled') { return }
    $dir = if ($script:Clock.Offset -gt 0) { 'behind' } else { 'ahead' }
    try {
        Start-TimeService
        Invoke-TimeResync
    } catch {
        Write-Host "    clock not set: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    $script:Clock = Measure-Clock $Server
    if (Test-ClockOk $script:Clock $MaxOffset) {
        Write-Host "    clock set by Windows Time (was $dir)" -ForegroundColor Green
        "clock set by Windows Time (was more than $(Format-Seconds $MaxOffset) $dir)"
    } else {
        Write-Host '    clock still off after w32tm /resync' -ForegroundColor Yellow
    }
}

# === Status collection (calls the I/O functions, never throws) ==============

# Every source on its own: one that can not be read becomes a finding, the others still run.
function Get-TimeStatus ([hashtable]$Cfg, $Clock) {
    $found   = [System.Collections.Generic.List[string]]::new()
    $summary = [ordered]@{}

    try {
        $svc = Get-TimeServiceInfo
        $summary["service $($script:TimeService.Name)"] = '{0}, {1}' -f $svc.State, $svc.StartMode
        foreach ($f in Get-ServiceFindings $svc) { $found.Add($f) }
    } catch { $found.Add("could not read the Windows Time service: $($_.Exception.Message)") }

    $config = $null
    try {
        $config = Get-TimeConfig
        $summary['sync type'] = $config.Type
        if ($config.NtpServer) { $summary['time source'] = $config.NtpServer }
        foreach ($f in Get-ConfigFindings $config) { $found.Add($f) }
    } catch { $found.Add("could not read the Windows Time settings: $($_.Exception.Message)") }

    if ($config) {
        try {
            $taskState = Get-SyncTaskState
            $summary["task $($script:SyncTaskName)"] = $taskState
            foreach ($f in Get-SyncTaskFindings $taskState $config) { $found.Add($f) }
        } catch { $found.Add("could not read the scheduled task $($script:SyncTaskName): $($_.Exception.Message)") }
    }

    if ($null -eq $Clock) { $Clock = Measure-Clock $Cfg.Server }
    $summary["clock vs $($Cfg.Server)"] = $(if ($Clock.Ok) { Format-Offset $Clock.Offset } else { 'not reachable' })
    foreach ($f in Get-ClockFindings $Clock $Cfg.Server $Cfg.MaxOffset $config) { $found.Add($f) }

    try {
        $zone = Get-LocalTimeZoneInfo
        $summary['time zone'] = $zone.Id
        foreach ($f in Get-TimeZoneFindings $zone $Cfg.ExpectedZone) { $found.Add($f) }
    } catch { $found.Add("could not read the time zone: $($_.Exception.Message)") }

    try {
        $jumps = @(Select-ClockJumps @(Get-ClockChangeEvents ((Get-UtcNow).AddDays(-$script:JumpDays))))
        $summary["big corrections ($($script:JumpDays) days)"] = $jumps.Count
        foreach ($f in Get-JumpFindings $jumps) { $found.Add($f) }
    } catch { $found.Add("could not read the clock changes from the System log: $($_.Exception.Message)") }

    [pscustomobject]@{ Summary = $summary; Findings = $found.ToArray() }
}

function Write-TimeSummary ($Summary) {
    foreach ($e in $Summary.GetEnumerator()) {
        Write-Host ('    {0,-36} {1}' -f $e.Key, $e.Value) -ForegroundColor DarkGray
    }
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext ([bool]$Repair = (-not $NoRepair.IsPresent), [string]$Server = $TimeServer,
                            [int]$MaxOffset = $MaxOffsetSeconds, [string]$Zone = $ExpectedTimeZone) {
    $script:Cfg = @{ NoRepair = -not $Repair; Server = $Server; MaxOffset = $MaxOffset; ExpectedZone = $Zone }
    $script:ServiceChanged = $false
    $script:Clock = $null

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::TimeServiceFound; Phase = 'Preflight'
            Test = { [bool](Get-TimeServiceInfo).Exists }
            Hint = 'Service "W32Time" (Windows Time) not found' }
    )

    $tasks = @(
        # Windows Time back to its default start type
        [pscustomobject]@{ State = [State]::ServiceRepaired; Phase = 'Execute'
            Requires = [State]::TimeServiceFound
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                # a repair that can not run is no failure of the run: the findings show the problem
                try   { foreach ($r in @(Invoke-ServiceRepair)) { $script:Repairs.Add($r) } }
                catch { Write-Host "    service repair skipped: $($_.Exception.Message)" -ForegroundColor Yellow } }
            Undo   = {
                if ($script:ServiceChanged) {
                    Set-TimeServiceStartMode 'disabled'
                    $script:ServiceChanged = $false
                } } }

        # let Windows Time set a wrong clock; setting the clock can not be undone (and should not be)
        [pscustomobject]@{ State = [State]::ClockResynced; Phase = 'Execute'
            Requires = [State]::ServiceRepaired
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                try   { foreach ($r in @(Invoke-ClockRepair $script:Cfg.Server $script:Cfg.MaxOffset)) { $script:Repairs.Add($r) } }
                catch { Write-Host "    clock repair skipped: $($_.Exception.Message)" -ForegroundColor Yellow } } }

        # read-only: service, settings, clock, scheduled task, time zone, clock changes -> findings
        [pscustomobject]@{ State = [State]::StatusCollected; Phase = 'Execute'
            Requires = [State]::ClockResynced
            Run    = {
                $status = Get-TimeStatus $script:Cfg $script:Clock
                Write-TimeSummary $status.Summary
                foreach ($f in $status.Findings) {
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
                -ScriptArguments (Get-TaskArguments $KeepDays $NotifyUrl $NoRepair.IsPresent $TimeServer $MaxOffsetSeconds $ExpectedTimeZone) `
                -Description "Watches the clock every $IntervalMinutes min (TimeWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'clock watch' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Clock OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
