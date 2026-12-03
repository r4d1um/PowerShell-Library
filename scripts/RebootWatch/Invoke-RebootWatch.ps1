#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches how this PC restarts: bluescreens and unexpected shutdowns, a PC that has not
    restarted for weeks (Fast Startup), and restarts that programs are waiting for.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    RebootWatch changes nothing. It reads the System event log, the last boot time and a few
    registry values and reports what it finds:

      Preflight  Windows, admin, System event log readable
      Execute    StatusCollected - read-only: unexpected shutdowns and bluescreens (Kernel-Power 41,
                                   EventLog 6008, BugCheck 1001), uptime and Fast Startup,
                                   restarts other programs are waiting for -> findings

    A restart needed for Windows updates is not reported here - UpdateWatch does that.

    Findings go to the Application event log (source RebootWatch, ID 1003) on every run and,
    with -NotifyUrl, as a POST (e.g. https://ntfy.sh/<topic>) only when the set of findings
    changes.

    -Install copies the script and the PCWatch.Core module to <DataDir>, registers the event
    source and the scheduled task. -Uninstall removes the scheduled task (logs stay).

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks.
.PARAMETER Json
    Print no coloured report; write one compact JSON object to stdout instead.
.PARAMETER NoRollback
    Kept for the common interface; RebootWatch's monitor run has nothing to roll back.
.PARAMETER MaxUptimeDays
    Report when Windows has not restarted for longer than this. Default 14.
.PARAMETER CrashDays
    Report unexpected shutdowns and bluescreens from the last this many days. Default 7.
.PARAMETER RebootGraceDays
    Report a restart other programs are waiting for only when the PC has not restarted for
    longer than this. Default 3.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "RebootWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
.PARAMETER Uninstall
    Remove the scheduled task. Logs and the event log source stay.
.PARAMETER IntervalMinutes
    Install only: how often the scheduled task runs. Default 360 (every 6 hours).
.PARAMETER KeepDays
    Logs older than this are deleted after each monitor run. Default 30.
.PARAMETER NotifyUrl
    Optional URL that gets an HTTP POST with a one-line text when the findings change (e.g. an
    ntfy topic URL). Stored in the scheduled task - treat it like a password, never commit it.
.PARAMETER DataDir
    Folder for the installed script, logs and status files.
    Default: %ProgramData%\PCWatch\RebootWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM and the
    PCWatch.Core module.
.EXAMPLE
    ./Invoke-RebootWatch.ps1 -PreflightOnly     # only the Preflight checks
    ./Invoke-RebootWatch.ps1                    # full report
    ./Invoke-RebootWatch.ps1 -CrashDays 30      # look further back for bluescreens
    ./Invoke-RebootWatch.ps1 -Install -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-RebootWatch.ps1 -Uninstall
    ./Invoke-RebootWatch.ps1 -Json              # machine-readable result on stdout
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions and task script blocks, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateRange(1, 365)][int]$MaxUptimeDays     = 14,
    [ValidateRange(1, 90)][int]$CrashDays          = 7,
    [ValidateRange(1, 60)][int]$RebootGraceDays    = 3,
    [ValidateRange(60, 1440)][int]$IntervalMinutes = 360,
    [ValidateRange(1, 365)][int]$KeepDays          = 30,
    [string]$NotifyUrl = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'RebootWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'RebootWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'RebootWatch'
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
    SystemLogReadable       = 4          # 0x0004
    # Execute (monitor)
    StatusCollected         = 8          # 0x0008  task (read-only)
    # Install
    ScheduledTasksAvailable = 16         # 0x0010  preflight check
    DataDirLocked           = 32         # 0x0020  prepare task
    ScriptInstalled         = 64         # 0x0040  prepare task
    EventSourceReady        = 128        # 0x0080  prepare task
    TaskRegistered          = 256        # 0x0100  execute task
    TaskExists              = 512        # 0x0200  post check
    TaskRunsCleanly         = 1024       # 0x0400  post check (optional)
    # Uninstall
    TaskRemoved             = 2048       # 0x0800  execute task
    TaskGone                = 4096       # 0x1000  post check
}

# Events in the System log that mark a restart nobody asked for.
$script:KernelPowerProvider = 'Microsoft-Windows-Kernel-Power'                    # 41: rebooted without a clean shutdown
$script:EventLogProvider    = 'EventLog'                                          # 6008: the previous shutdown was unexpected
$script:BugCheckProviders   = @('Microsoft-Windows-WER-SystemErrorReporting', 'BugCheck')   # 1001: rebooted from a bug check

# Events of one restart are logged within minutes of each other (41 and 6008 at boot, 1001 once
# the crash dump is processed); events further apart are separate restarts.
$script:IncidentGapMinutes = 10

# Names of common bug check codes (the "stop code" on the blue screen).
$script:BugCheckNames = @{
    0x0A  = 'IRQL_NOT_LESS_OR_EQUAL';            0x19  = 'BAD_POOL_HEADER'
    0x1A  = 'MEMORY_MANAGEMENT';                 0x1E  = 'KMODE_EXCEPTION_NOT_HANDLED'
    0x24  = 'NTFS_FILE_SYSTEM';                  0x3B  = 'SYSTEM_SERVICE_EXCEPTION'
    0x50  = 'PAGE_FAULT_IN_NONPAGED_AREA';       0x7A  = 'KERNEL_DATA_INPAGE_ERROR'
    0x7E  = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED'; 0x7F = 'UNEXPECTED_KERNEL_MODE_TRAP'
    0x9F  = 'DRIVER_POWER_STATE_FAILURE';        0xA0  = 'INTERNAL_POWER_ERROR'
    0xC2  = 'BAD_POOL_CALLER';                   0xD1  = 'DRIVER_IRQL_NOT_LESS_OR_EQUAL'
    0xEF  = 'CRITICAL_PROCESS_DIED';             0xF4  = 'CRITICAL_OBJECT_TERMINATION'
    0x101 = 'CLOCK_WATCHDOG_TIMEOUT';            0x116 = 'VIDEO_TDR_FAILURE'
    0x117 = 'VIDEO_TDR_TIMEOUT_DETECTED';        0x124 = 'WHEA_UNCORRECTABLE_ERROR'
    0x133 = 'DPC_WATCHDOG_VIOLATION';            0x139 = 'KERNEL_SECURITY_CHECK_FAILURE'
    0x154 = 'UNEXPECTED_STORE_EXCEPTION'
}
$script:MaxFindings = 25

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log writing, notification and scheduled task are in PCWatch.Core)

function Get-UtcNow { [DateTime]::UtcNow }

function Get-LastBootUtc { (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() }

function Test-SystemLog {
    try { $null = Get-WinEvent -ListLog System -ErrorAction Stop; $true } catch { $false }
}

# Events 41, 6008 and 1001 of the System log since the given time: Id, Provider, TimeUtc and the
# event data as a hashtable (named values by name, unnamed ones as param1, param2, ...).
function Get-SystemEvents ([DateTime]$SinceUtc) {
    $filter = @{ LogName = 'System'; Id = @(41, 6008, 1001); StartTime = $SinceUtc.ToLocalTime() }
    try { $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }
    @(foreach ($e in $events) {
        $data  = @{}
        $i     = 0
        $nodes = ([xml]$e.ToXml()).SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")
        foreach ($n in $nodes) {
            $i++
            $key = $n.GetAttribute('Name')
            if (-not $key) { $key = "param$i" }
            $data[$key] = [string]$n.InnerText
        }
        [pscustomobject]@{ Id = [int]$e.Id; Provider = [string]$e.ProviderName; TimeUtc = $e.TimeCreated.ToUniversalTime(); Data = $data }
    })
}

# Values of one registry key as a hashtable (empty when the key does not exist).
function Get-RegistryValues ([string]$Path) {
    $h = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $h }
    $key = Get-Item -LiteralPath $Path
    foreach ($n in $key.GetValueNames()) { $h[$n] = $key.GetValue($n) }
    $h
}

# HiberbootEnabled (Fast Startup switch) and HibernateEnabled (Fast Startup needs hibernation).
function Get-FastStartupValues {
    $h = Get-RegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    $p = Get-RegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
    foreach ($n in 'HibernateEnabled', 'HibernateEnabledDefault') { if ($p.ContainsKey($n)) { $h[$n] = $p[$n] } }
    $h
}

# Registry values that say a program is waiting for a restart (not the Windows Update ones).
function Get-PendingRestartValues {
    $h  = @{}
    $sm = Get-RegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach ($n in 'PendingFileRenameOperations', 'PendingFileRenameOperations2') {
        if ($sm.ContainsKey($n)) { $h[$n] = [string[]]@($sm[$n]) }
    }
    $upd = Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\Updates'
    if ($upd.ContainsKey('UpdateExeVolatile')) { $h['UpdateExeVolatile'] = $upd['UpdateExeVolatile'] }
    $active  = Get-RegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName'
    $pending = Get-RegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName'
    if ($active.ContainsKey('ComputerName'))  { $h['ActiveComputerName']  = [string]$active['ComputerName'] }
    if ($pending.ContainsKey('ComputerName')) { $h['PendingComputerName'] = [string]$pending['ComputerName'] }
    $h
}

# === Pure logic (no I/O) ====================================================

# A date from the event log, CIM, the registry or JSON as UTC; $null when it is not a date.
function ConvertTo-UtcDate ($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    $parsed = [DateTime]::MinValue
    $styles = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    if ([DateTime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    $null
}

function Format-Day    ($DateUtc) { '{0:yyyy-MM-dd}' -f $DateUtc }
function Format-Minute ($DateUtc) { '{0:yyyy-MM-dd HH:mm} UTC' -f $DateUtc }

# One value of an event's data, or '' when it is missing.
function Get-EventValue ($EventRecord, [string]$Name) {
    $d = $EventRecord.Data
    if ($null -ne $d -and $d.Contains($Name) -and $null -ne $d[$Name]) { [string]$d[$Name] } else { '' }
}

# A number from event data: decimal ("159") or hex ("0x0000009f ..."); 0 when it is none.
function ConvertTo-EventNumber ([string]$Text) {
    $t = $Text.Trim()
    if ($t -match '^0x([0-9a-fA-F]{1,16})') { return [Convert]::ToInt64($Matches[1], 16) }
    $n = [long]0
    if ([long]::TryParse($t, [ref]$n)) { return $n }
    [long]0
}

# "0x0000009F DRIVER_POWER_STATE_FAILURE"; codes with the 0x10000000 flag use the base name.
function Format-BugCheck ([long]$Code) {
    $text = '0x{0:X8}' -f $Code
    $base = $Code -band 0x0FFFFFFF
    if ($script:BugCheckNames.ContainsKey([int]$base)) { $text += ' ' + $script:BugCheckNames[[int]$base] }
    $text
}

# Only the events that mark an unplanned restart (1001 is used by other providers too).
function Select-CrashEvents ([object[]]$Events) {
    @($Events | Where-Object {
        $null -ne $_ -and (
            ($_.Id -eq 41   -and $_.Provider -eq $script:KernelPowerProvider) -or
            ($_.Id -eq 6008 -and $_.Provider -eq $script:EventLogProvider) -or
            ($_.Id -eq 1001 -and $_.Provider -in $script:BugCheckProviders))
    })
}

# Groups the crash events into restarts: Kind (Bluescreen, PowerButton, Unexpected), TimeUtc
# (first event = when Windows started again), BugCheck code (0 when none), oldest first.
function Get-CrashIncidents ([object[]]$Events) {
    $sorted = @(Select-CrashEvents $Events | Sort-Object { ConvertTo-UtcDate $_.TimeUtc })
    $groups = [System.Collections.Generic.List[object]]::new()
    $current = $null
    $lastTime = $null
    foreach ($e in $sorted) {
        $t = ConvertTo-UtcDate $e.TimeUtc
        if ($null -eq $current -or ($t - $lastTime).TotalMinutes -gt $script:IncidentGapMinutes) {
            $current = [System.Collections.Generic.List[object]]::new()
            $groups.Add($current)
        }
        $current.Add($e)
        $lastTime = $t
    }
    @(foreach ($g in $groups) {
        $bugCheck = [long]0
        $button   = $false
        foreach ($e in @($g | Where-Object Id -eq 1001)) {
            $c = ConvertTo-EventNumber (Get-EventValue $e 'param1')
            if ($c -ne 0) { $bugCheck = $c }
        }
        foreach ($e in @($g | Where-Object Id -eq 41)) {
            $c = ConvertTo-EventNumber (Get-EventValue $e 'BugcheckCode')
            if ($bugCheck -eq 0 -and $c -ne 0) { $bugCheck = $c }
            if ((ConvertTo-EventNumber (Get-EventValue $e 'PowerButtonTimestamp')) -ne 0) { $button = $true }
        }
        $kind = if ($bugCheck -ne 0) { 'Bluescreen' } elseif ($button) { 'PowerButton' } else { 'Unexpected' }
        [pscustomobject]@{ Kind = $kind; TimeUtc = (ConvertTo-UtcDate $g[0].TimeUtc); BugCheck = $bugCheck }
    })
}

function Format-Incident ($Incident) {
    $when = "Windows started again $(Format-Minute $Incident.TimeUtc)"
    switch ($Incident.Kind) {
        'Bluescreen'  { 'bluescreen {0} ({1})' -f (Format-BugCheck $Incident.BugCheck), $when }
        'PowerButton' { "switched off by holding the power button ($when)" }
        default       { "unexpected shutdown - power loss, hard reset or freeze ($when)" }
    }
}

# Unplanned restarts in the last $Days days. The text of a restart never changes, so it is
# notified once and the finding goes away when the restart is older than $Days.
function Get-CrashFindings ([object[]]$Events, [DateTime]$NowUtc, [int]$Days = 7) {
    $since = $NowUtc.AddDays(-$Days)
    @(Get-CrashIncidents $Events | Where-Object { $_.TimeUtc -ge $since } | ForEach-Object { Format-Incident $_ })
}

# Fast Startup is on when its switch is 1 and hibernation is not turned off.
function Test-FastStartupOn ([hashtable]$Values) {
    if ($null -eq $Values -or -not $Values.ContainsKey('HiberbootEnabled')) { return $false }
    if ([int]$Values['HiberbootEnabled'] -ne 1) { return $false }
    -not ($Values.ContainsKey('HibernateEnabled') -and [int]$Values['HibernateEnabled'] -eq 0)
}

# Windows running longer than $MaxDays. With Fast Startup, "Shut down" hibernates the kernel
# instead of stopping it, so a PC that is shut down every evening can run for weeks.
function Get-UptimeFindings ($LastBootUtc, [DateTime]$NowUtc, [int]$MaxDays = 14, [bool]$FastStartup = $false) {
    $boot = ConvertTo-UtcDate $LastBootUtc
    if ($null -eq $boot -or $boot -ge $NowUtc.AddDays(-$MaxDays)) { return @() }
    $hint = if ($FastStartup) { 'Fast Startup is on, so Shut down does not restart Windows - use Restart' } else { 'use Restart' }
    @(('not restarted for more than {0} days (running since {1}) - {2}' -f $MaxDays, (Format-Day $boot), $hint))
}

# What programs are waiting for, from Get-PendingRestartValues.
function Get-PendingRestartReasons ([hashtable]$Values) {
    if ($null -eq $Values) { return @() }
    $out   = [System.Collections.Generic.List[string]]::new()
    $files = @(foreach ($n in 'PendingFileRenameOperations', 'PendingFileRenameOperations2') {
        if ($Values.ContainsKey($n)) { @($Values[$n] | Where-Object { $_ }) }
    })
    if ($files.Count -gt 0) { $out.Add('files to replace or delete') }
    if ($Values.ContainsKey('UpdateExeVolatile') -and [int]$Values['UpdateExeVolatile'] -ne 0) { $out.Add('a program installation') }
    if ($Values.ContainsKey('ActiveComputerName') -and $Values.ContainsKey('PendingComputerName') -and
        $Values['ActiveComputerName'] -and $Values['PendingComputerName'] -and
        $Values['ActiveComputerName'] -ne $Values['PendingComputerName']) { $out.Add('a new computer name') }
    $out.ToArray()
}

# File names from PendingFileRenameOperations for the log ("\??\C:\x" -> "C:\x"), at most $Max.
function Get-PendingFileNames ([hashtable]$Values, [int]$Max = 3) {
    if ($null -eq $Values) { return @() }
    $names = @(foreach ($n in 'PendingFileRenameOperations', 'PendingFileRenameOperations2') {
        if ($Values.ContainsKey($n)) {
            foreach ($f in @($Values[$n] | Where-Object { $_ })) { ([string]$f).TrimStart('!') -replace '^\\\?\?\\', '' }
        }
    })
    @($names | Select-Object -Unique | Select-Object -First $Max)
}

# A restart other programs wait for, when the PC has been running longer than the grace time.
function Get-PendingRestartFindings ([string[]]$Reasons, $LastBootUtc, [DateTime]$NowUtc, [int]$GraceDays = 3) {
    $why = @($Reasons | Where-Object { $_ })
    if ($why.Count -eq 0) { return @() }
    $boot = ConvertTo-UtcDate $LastBootUtc
    if ($null -ne $boot -and $boot -ge $NowUtc.AddDays(-$GraceDays)) { return @() }
    @(('restart needed to finish {0}, not restarted for more than {1} days - use Restart' -f ($why -join ', '), $GraceDays))
}

function Format-Uptime ($LastBootUtc, [DateTime]$NowUtc) {
    $span = $NowUtc - (ConvertTo-UtcDate $LastBootUtc)
    '{0} d {1} h' -f [int][Math]::Floor($span.TotalDays), $span.Hours
}

# Keeps the notification short: at most $Max findings plus a count of the rest.
function Limit-Findings ([string[]]$Findings, [int]$Max = $script:MaxFindings) {
    $all = @($Findings | Where-Object { $_ })
    if ($all.Count -le $Max) { return $all }
    @($all[0..($Max - 1)]) + "... and $($all.Count - $Max) more (see the log)"
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$MaxUptime, [int]$Crash, [int]$RebootGrace, [int]$Keep, [string]$Url) {
    $a = @('-MaxUptimeDays', $MaxUptime, '-CrashDays', $Crash, '-RebootGraceDays', $RebootGrace, '-KeepDays', $Keep)
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === Status collection (calls the I/O functions, never throws) ==============

# Every source on its own: one that can not be read becomes a finding, the others still run.
function Get-RebootStatus ([hashtable]$Cfg) {
    $now     = Get-UtcNow
    $found   = [System.Collections.Generic.List[string]]::new()
    $summary = [ordered]@{}

    try {
        $events    = @(Get-SystemEvents $now.AddDays(-($Cfg.CrashDays + 1)))
        $since     = $now.AddDays(-$Cfg.CrashDays)
        $incidents = @(Get-CrashIncidents $events | Where-Object { $_.TimeUtc -ge $since })
        $summary["unplanned restarts ($($Cfg.CrashDays) d)"] = [string]$incidents.Count
        $n = 0
        foreach ($i in $incidents) {
            $n++
            $summary[('  {0,2}. {1}' -f $n, (Format-Minute $i.TimeUtc))] = $i.Kind
        }
        foreach ($f in Get-CrashFindings $events $now $Cfg.CrashDays) { $found.Add($f) }
    } catch { $found.Add("could not read the System event log: $($_.Exception.Message)") }

    $boot = $null
    try {
        $boot = Get-LastBootUtc
        $summary['last restart'] = '{0}  (up {1})' -f (Format-Minute (ConvertTo-UtcDate $boot)), (Format-Uptime $boot $now)
    } catch { $found.Add("could not read the last boot time: $($_.Exception.Message)") }

    $fast = $false
    try {
        $fast = Test-FastStartupOn (Get-FastStartupValues)
        $summary['Fast Startup'] = if ($fast) { 'on' } else { 'off' }
    } catch {
        $summary['Fast Startup'] = 'unknown'
        $found.Add("could not read the Fast Startup setting: $($_.Exception.Message)")
    }
    if ($null -ne $boot) {
        foreach ($f in Get-UptimeFindings $boot $now $Cfg.MaxUptimeDays $fast) { $found.Add($f) }
    }

    try {
        $values  = Get-PendingRestartValues
        $reasons = @(Get-PendingRestartReasons $values)
        $summary['restart pending'] = if ($reasons.Count -gt 0) { 'yes (' + ($reasons -join ', ') + ')' } else { 'no' }
        foreach ($file in Get-PendingFileNames $values) { $summary["  waiting: $file"] = '' }
        if ($null -ne $boot) {
            foreach ($f in Get-PendingRestartFindings $reasons $boot $now $Cfg.RebootGraceDays) { $found.Add($f) }
        }
    } catch { $found.Add("could not check for a pending restart: $($_.Exception.Message)") }

    [pscustomobject]@{ Summary = $summary; Findings = $found.ToArray() }
}

function Write-RebootSummary ($Summary) {
    foreach ($e in $Summary.GetEnumerator()) {
        Write-Host ('    {0,-28} {1}' -f $e.Key, $e.Value) -ForegroundColor DarkGray
    }
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext (
    [int]$MaxUptime   = $MaxUptimeDays,
    [int]$Crash       = $CrashDays,
    [int]$RebootGrace = $RebootGraceDays
) {
    $script:Cfg = @{
        MaxUptimeDays   = $MaxUptime
        CrashDays       = $Crash
        RebootGraceDays = $RebootGrace
    }

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::SystemLogReadable; Phase = 'Preflight'
            Test = { Test-SystemLog }
            Hint = 'The System event log can not be read' }
    )

    $tasks = @(
        # read-only: crashes, uptime, Fast Startup, pending restarts -> findings
        [pscustomobject]@{ State = [State]::StatusCollected; Phase = 'Execute'
            Requires = [State]::SystemLogReadable
            Run    = {
                $status = Get-RebootStatus $script:Cfg
                Write-RebootSummary $status.Summary
                foreach ($f in Limit-Findings $status.Findings) {
                    Write-Host "    finding: $f" -ForegroundColor Yellow
                    $script:Findings.Add($f)
                } } }
    )

    $ctx = New-PCWatchContext -StateType ([State]) -Checks $checks -Tasks $tasks
    $ctx.Cfg = $script:Cfg
    $script:Findings = $ctx.Findings     # the task block adds to it; the run record reads it
    $ctx
}

# Dot-sourcing (tests) only loads the functions; running the file executes.
if ($MyInvocation.InvocationName -ne '.') {
    $mode = if ($Install) { 'Install' } elseif ($Uninstall) { 'Uninstall' } else { 'Monitor' }
    $ctx = switch ($mode) {
        'Install' {
            New-PCWatchInstallContext -StateType ([State]) -Name $script:Name -Version $script:Version `
                -ScriptPath $PSCommandPath -DataDir $DataDir -IntervalMinutes $IntervalMinutes `
                -ScriptArguments (Get-TaskArguments $MaxUptimeDays $CrashDays $RebootGraceDays $KeepDays $NotifyUrl) `
                -Description "Reports bluescreens, unexpected shutdowns and overdue restarts every $IntervalMinutes min (RebootWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'restart and crash report' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Restarts OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
