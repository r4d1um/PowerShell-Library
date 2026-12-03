#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches Windows Update on this PC: when the last update was installed, which updates are
    waiting, whether a restart is overdue, and whether the update services are usable.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    UpdateWatch repairs only one thing, because it is safe and can be undone: an update service
    whose start type was set to Disabled (by a "tuning" tool or by hand) gets the Windows default
    start type back. Everything else is reported as a finding:

      Preflight  Windows, admin, Windows Update service exists, Windows Update agent usable;
                 optional (warn only): no update service is disabled
      Execute    ServicesEnabled  - set disabled update services back to their default start type
                                    (Undo: set them to Disabled again; skipped with -NoRepair)
                 StatusCollected  - read-only: update history, pending updates, restart needed,
                                    pause and update policies -> findings
      Post       no update service is disabled (warning only with -NoRepair)

    Findings go to the Application event log (source UpdateWatch, ID 1003) on every run and,
    with -NotifyUrl, as a POST (e.g. https://ntfy.sh/<topic>) only when the set of findings
    changes. Repairs are logged with ID 1001 and always notified.

    -Install copies the script and the PCWatch.Core module to <DataDir>, registers the event
    source and the scheduled task. -Uninstall removes the scheduled task (logs stay).

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks and change nothing.
.PARAMETER Json
    Print no coloured report; write one compact JSON object to stdout instead.
.PARAMETER NoRollback
    On a failure keep every change made so far instead of undoing it.
.PARAMETER NoRepair
    Change nothing at all: a disabled update service is only reported.
.PARAMETER NoSearch
    Do not ask Windows Update for pending updates (the search contacts the update server and
    can take a minute). History, restart, pause and policies are still checked.
.PARAMETER MaxDaysWithoutUpdate
    Report when the last successfully installed update (definition updates not counted) is
    older than this. Default 40 (one monthly patch day plus some slack).
.PARAMETER PendingGraceDays
    Report a pending update only when it has been offered for longer than this. Default 14.
.PARAMETER RebootGraceDays
    Report a restart needed for updates only when the PC has not restarted for longer than
    this. Default 3.
.PARAMETER FailureDays
    Report failed installs from the last this many days, unless the same update was installed
    successfully afterwards. Default 14.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "UpdateWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
.PARAMETER Uninstall
    Remove the scheduled task. Logs and the event log source stay.
.PARAMETER IntervalMinutes
    Install only: how often the scheduled task runs. Default 360 (every 6 hours).
.PARAMETER KeepDays
    Logs older than this are deleted after each monitor run. Default 30.
.PARAMETER NotifyUrl
    Optional URL that gets an HTTP POST with a one-line text on repairs and when the findings
    change (e.g. an ntfy topic URL). Stored in the scheduled task - treat it like a password,
    never commit it.
.PARAMETER DataDir
    Folder for the installed script, logs and status files.
    Default: %ProgramData%\PCWatch\UpdateWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM, the Windows
    Update agent (Microsoft.Update.Session) and the PCWatch.Core module.
.EXAMPLE
    ./Invoke-UpdateWatch.ps1 -PreflightOnly     # diagnose only, change nothing
    ./Invoke-UpdateWatch.ps1 -NoRepair          # full report, change nothing
    ./Invoke-UpdateWatch.ps1                    # report + repair disabled update services
    ./Invoke-UpdateWatch.ps1 -Install -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-UpdateWatch.ps1 -Uninstall
    ./Invoke-UpdateWatch.ps1 -Json              # machine-readable result on stdout
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions and task script blocks, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$NoRepair,
    [switch]$NoSearch,
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateRange(7, 365)][int]$MaxDaysWithoutUpdate = 40,
    [ValidateRange(1, 180)][int]$PendingGraceDays     = 14,
    [ValidateRange(1, 60)][int]$RebootGraceDays       = 3,
    [ValidateRange(1, 90)][int]$FailureDays           = 14,
    [ValidateRange(60, 1440)][int]$IntervalMinutes    = 360,
    [ValidateRange(1, 365)][int]$KeepDays             = 30,
    [string]$NotifyUrl = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'UpdateWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'UpdateWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'UpdateWatch'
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
    RunningOnWindows        = 1          # 0x00001
    RunningAsAdmin          = 2          # 0x00002
    # Preflight checks (monitor)
    UpdateServiceFound      = 4          # 0x00004
    UpdateAgentAvailable    = 8          # 0x00008
    ServicesWereEnabled     = 16         # 0x00010  (optional, diagnosis)
    # Execute (monitor)
    ServicesEnabled         = 32         # 0x00020  task (repair)
    StatusCollected         = 64         # 0x00040  task (read-only)
    # Post (monitor)
    ServicesAreEnabled      = 128        # 0x00080  (optional with -NoRepair)
    # Install
    ScheduledTasksAvailable = 256        # 0x00100  preflight check
    DataDirLocked           = 512        # 0x00200  prepare task
    ScriptInstalled         = 1024       # 0x00400  prepare task
    EventSourceReady        = 2048       # 0x00800  prepare task
    TaskRegistered          = 4096       # 0x01000  execute task
    TaskExists              = 8192       # 0x02000  post check
    TaskRunsCleanly         = 16384      # 0x04000  post check (optional)
    # Uninstall
    TaskRemoved             = 32768      # 0x08000  execute task
    TaskGone                = 65536      # 0x10000  post check
}

# Services Windows Update needs, with the start type Windows 10/11 ships them with.
# Default = $null: only reported when disabled, never changed (the default differs between
# Windows versions, so there is no value that is safe to set back).
$script:UpdateServices = @(
    [pscustomobject]@{ Name = 'wuauserv'; Display = 'Windows Update';                          Default = 'Manual';    Required = $true }
    [pscustomobject]@{ Name = 'BITS';     Display = 'Background Intelligent Transfer Service'; Default = 'Manual';    Required = $false }
    [pscustomobject]@{ Name = 'CryptSvc'; Display = 'Cryptographic Services';                  Default = 'Automatic'; Required = $false }
    [pscustomobject]@{ Name = 'UsoSvc';   Display = 'Update Orchestrator Service';             Default = $null;       Required = $false }
)

# Updates that install daily or come from Defender itself; they say nothing about whether
# Windows Update works and would hide a PC that has not had a Windows update for months.
$script:DefinitionUpdatePattern = 'KB2267602|KB2310138|KB4052623|Security Intelligence Update|Definition Update'

# IUpdateHistoryEntry.ResultCode
$script:ResultNames = @{ 0 = 'not started'; 1 = 'in progress'; 2 = 'succeeded'; 3 = 'succeeded with errors'; 4 = 'failed'; 5 = 'aborted' }
$script:MaxFindings = 25

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log, notification and scheduled task are in PCWatch.Core)

function Get-UtcNow { [DateTime]::UtcNow }

# Name, Exists, State, StartMode ('Auto', 'Manual', 'Disabled') of every watched service.
function Get-UpdateServiceInfo {
    @(foreach ($s in $script:UpdateServices) {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
        if ($svc) { [pscustomobject]@{ Name = $s.Name; Exists = $true; State = [string]$svc.State; StartMode = [string]$svc.StartMode } }
        else      { [pscustomobject]@{ Name = $s.Name; Exists = $false; State = 'Missing'; StartMode = 'Missing' } }
    })
}

# sc.exe instead of Set-Service: Windows PowerShell 5.1 can not set "Automatic (Delayed Start)".
function Set-UpdateServiceStartMode ([string]$Name, [ValidateSet('demand', 'auto', 'delayed-auto', 'disabled')][string]$Mode) {
    $out = & sc.exe config $Name start= $Mode 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config $Name start= $Mode failed ($LASTEXITCODE): $out" }
}

function Test-UpdateAgent {
    try { $null = New-Object -ComObject Microsoft.Update.Session; $true } catch { $false }
}

# Install entries of the update history, newest first (the agent keeps the dates in UTC).
function Get-UpdateHistory ([int]$Max = 300) {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $count    = $searcher.GetTotalHistoryCount()
    if ($count -le 0) { return @() }
    @($searcher.QueryHistory(0, [Math]::Min($count, $Max)) | Where-Object { $_.Operation -eq 1 } | ForEach-Object {
        [pscustomobject]@{
            Title   = [string]$_.Title
            DateUtc = [DateTime]::SpecifyKind([DateTime]$_.Date, [DateTimeKind]::Utc)
            Result  = [int]$_.ResultCode
            HResult = [int]$_.HResult
        }
    })
}

# A hung update agent can block the search for a long time, so it runs in a job with a timeout.
function Invoke-WithTimeout ([scriptblock]$ScriptBlock, [int]$Seconds = 150, [object[]]$ArgumentList = @()) {
    $job = Start-Job -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
    try {
        if (-not (Wait-Job -Job $job -Timeout $Seconds)) { throw "timed out after $Seconds s" }
        Receive-Job -Job $job -ErrorAction Stop
    } finally {
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}

# Updates Windows Update offers and that are not installed yet (no drivers, no optional ones).
function Get-PendingUpdates ([int]$TimeoutSeconds = 150) {
    @(Invoke-WithTimeout -Seconds $TimeoutSeconds -ScriptBlock {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'UpdateWatch'
        $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0")
        foreach ($u in $result.Updates) {
            [pscustomobject]@{
                Title       = [string]$u.Title
                ReleasedUtc = [DateTime]::SpecifyKind([DateTime]$u.LastDeploymentChangeTime, [DateTimeKind]::Utc)
                Downloaded  = [bool]$u.IsDownloaded
            }
        }
    })
}

# Why Windows wants a restart for updates (empty when it does not).
function Get-RebootReasons {
    $keys = [ordered]@{
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' = 'Windows Update'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'  = 'component servicing'
    }
    @(foreach ($k in $keys.GetEnumerator()) { if (Test-Path -LiteralPath $k.Key) { $k.Value } })
}

function Get-LastBootUtc { (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() }

# Values of one registry key as a hashtable (empty when the key does not exist).
function Get-RegistryValues ([string]$Path) {
    $h = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $h }
    $key = Get-Item -LiteralPath $Path
    foreach ($n in $key.GetValueNames()) { $h[$n] = $key.GetValue($n) }
    $h
}

# "Pause updates" from the Settings app.
function Get-UpdatePauseValues { Get-RegistryValues 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' }

# Group policies for Windows Update (both keys in one hashtable; the value names do not overlap).
function Get-UpdatePolicyValues {
    $h = Get-RegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $au = Get-RegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    foreach ($k in $au.Keys) { $h[$k] = $au[$k] }
    $h
}

# === Pure logic (no I/O) ====================================================

# A date from the update agent, the registry or JSON as UTC; $null when it is not a date.
# Dates without a time zone are taken as UTC (that is how the update agent stores them).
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

function Format-Day ($DateUtc) { '{0:yyyy-MM-dd}' -f $DateUtc }

function Test-DefinitionUpdate ([string]$Title) { $Title -match $script:DefinitionUpdatePattern }

# sc.exe start type for a default start type from $script:UpdateServices.
function ConvertTo-ScStartMode ([string]$StartType) {
    switch ($StartType) {
        'Manual'           { 'demand' }
        'Automatic'        { 'auto' }
        'AutomaticDelayed' { 'delayed-auto' }
        'Disabled'         { 'disabled' }
        default            { throw "unknown start type: $StartType" }
    }
}

# Disabled services that may be set back to their default: Name, Display, To.
function Select-ServiceRepairs ([object[]]$Services, [object[]]$Watch = $script:UpdateServices) {
    @(foreach ($w in @($Watch | Where-Object { $null -ne $_ -and $_.Default })) {
        $s = @($Services | Where-Object { $null -ne $_ -and $_.Name -eq $w.Name }) | Select-Object -First 1
        if ($s -and $s.Exists -and $s.StartMode -eq 'Disabled') {
            [pscustomobject]@{ Name = $w.Name; Display = $w.Display; To = $w.Default }
        }
    })
}

# Missing services, and disabled ones that are not repaired (report-only services, or -NoRepair).
function Get-ServiceFindings ([object[]]$Services, [object[]]$Watch = $script:UpdateServices, [switch]$NoRepair) {
    @(foreach ($w in @($Watch | Where-Object { $null -ne $_ })) {
        $s = @($Services | Where-Object { $null -ne $_ -and $_.Name -eq $w.Name }) | Select-Object -First 1
        if (-not $s -or -not $s.Exists) { "service $($w.Name) ($($w.Display)) not found"; continue }
        if ($s.StartMode -ne 'Disabled') { continue }
        if (-not $w.Default) { "service $($w.Name) ($($w.Display)) is disabled - not changed automatically" }
        elseif ($NoRepair)   { "service $($w.Name) ($($w.Display)) is disabled" }
    })
}

# The newest successful install that is not a definition update, or $null.
function Get-LastInstall ([object[]]$History) {
    @($History | Where-Object { $null -ne $_ -and $_.Result -in @(2, 3) -and -not (Test-DefinitionUpdate $_.Title) } |
        Sort-Object { ConvertTo-UtcDate $_.DateUtc } -Descending) | Select-Object -First 1
}

# Findings from the update history: no install for too long, and recent failures that were
# not followed by a successful install of the same update. Texts hold no counts or ages, so the
# same problem gives the same text on every run (and is notified once).
function Get-HistoryFindings ([object[]]$History, [DateTime]$NowUtc, [int]$MaxDays = 40, [int]$FailureDays = 14) {
    $out  = [System.Collections.Generic.List[string]]::new()
    $real = @($History | Where-Object { $null -ne $_ -and -not (Test-DefinitionUpdate $_.Title) })

    $last = Get-LastInstall $real
    if (-not $last) {
        $out.Add('no successfully installed Windows update in the update history')
    } elseif ((ConvertTo-UtcDate $last.DateUtc) -lt $NowUtc.AddDays(-$MaxDays)) {
        $out.Add(('no Windows update installed for more than {0} days (last: {1} {2})' -f $MaxDays, (Format-Day (ConvertTo-UtcDate $last.DateUtc)), $last.Title))
    }

    $since  = $NowUtc.AddDays(-$FailureDays)
    $failed = @($real | Where-Object { $_.Result -in @(4, 5) -and (ConvertTo-UtcDate $_.DateUtc) -ge $since })
    foreach ($group in @($failed | Group-Object Title | Sort-Object Name)) {
        $newestFail = @($group.Group | Sort-Object { ConvertTo-UtcDate $_.DateUtc } -Descending)[0]
        $failDate   = ConvertTo-UtcDate $newestFail.DateUtc
        $laterOk    = @($real | Where-Object { $_.Title -eq $group.Name -and $_.Result -in @(2, 3) -and (ConvertTo-UtcDate $_.DateUtc) -gt $failDate })
        if ($laterOk.Count -gt 0) { continue }
        $out.Add(('update failed: {0} ({1}, 0x{2:X8})' -f $group.Name, $script:ResultNames[[int]$newestFail.Result], [int]$newestFail.HResult))
    }
    $out.ToArray()
}

# Updates offered for longer than the grace time and still not installed.
function Get-PendingFindings ([object[]]$Pending, [DateTime]$NowUtc, [int]$GraceDays = 14) {
    $cutoff = $NowUtc.AddDays(-$GraceDays)
    @($Pending | Where-Object { $null -ne $_ -and (ConvertTo-UtcDate $_.ReleasedUtc) -lt $cutoff } | Sort-Object Title | ForEach-Object {
        'update waiting for more than {0} days: {1}' -f $GraceDays, $_.Title
    })
}

# A restart Windows needs for updates, when the PC has been running longer than the grace time.
# Fast Startup: "Shut down" does not restart Windows, so updates wait until "Restart".
function Get-RebootFindings ([string[]]$Reasons, $LastBootUtc, [DateTime]$NowUtc, [int]$GraceDays = 3) {
    $why = @($Reasons | Where-Object { $_ })
    if ($why.Count -eq 0) { return @() }
    $boot = ConvertTo-UtcDate $LastBootUtc
    if ($null -ne $boot -and $boot -ge $NowUtc.AddDays(-$GraceDays)) { return @() }
    @(('restart needed to finish updates ({0}), not restarted for more than {1} days - use Restart, Shut down does not finish updates' -f ($why -join ', '), $GraceDays))
}

# "Pause updates" that is still active.
function Get-PauseFindings ([hashtable]$Values, [DateTime]$NowUtc) {
    if ($null -eq $Values) { return @() }
    $until = $null
    foreach ($n in 'PauseUpdatesExpiryTime', 'PauseQualityUpdatesEndTime') {
        if (-not $Values.ContainsKey($n)) { continue }
        $d = ConvertTo-UtcDate $Values[$n]
        if ($null -ne $d -and ($null -eq $until -or $d -gt $until)) { $until = $d }
    }
    if ($null -ne $until -and $until -gt $NowUtc) { return @("updates are paused until $(Format-Day $until)") }
    @()
}

# An integer registry value, or $null when it is missing.
function Get-IntValue ([hashtable]$Values, [string]$Name) {
    if ($null -ne $Values -and $Values.ContainsKey($Name) -and $null -ne $Values[$Name]) { [int]$Values[$Name] } else { $null }
}

# Group policies that stop or slow down updates. Reported only: they may be set on purpose.
function Get-PolicyFindings ([hashtable]$Values) {
    if ($null -eq $Values) { return @() }
    $out = [System.Collections.Generic.List[string]]::new()
    if ((Get-IntValue $Values 'NoAutoUpdate') -eq 1) { $out.Add('policy: automatic updates are turned off (NoAutoUpdate)') }
    $au = Get-IntValue $Values 'AUOptions'
    if ($au -eq 2 -or $au -eq 3) { $out.Add("policy: updates are not installed automatically (AUOptions $au)") }
    if ((Get-IntValue $Values 'DisableWindowsUpdateAccess') -eq 1) {
        $out.Add('policy: access to Windows Update is blocked (DisableWindowsUpdateAccess)')
    }
    if ((Get-IntValue $Values 'UseWUServer') -eq 1) {
        $text = 'policy: updates come from an update server (WSUS) instead of Windows Update'
        if ($Values.ContainsKey('WUServer') -and $Values['WUServer']) { $text += ": $($Values['WUServer'])" }
        $out.Add($text)
    }
    $out.ToArray()
}

# Keeps the notification short: at most $Max findings plus a count of the rest.
function Limit-Findings ([string[]]$Findings, [int]$Max = $script:MaxFindings) {
    $all = @($Findings | Where-Object { $_ })
    if ($all.Count -le $Max) { return $all }
    @($all[0..($Max - 1)]) + "... and $($all.Count - $Max) more (see the log)"
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$MaxDays, [int]$PendingGrace, [int]$RebootGrace, [int]$FailDays, [int]$Keep,
                            [string]$Url, [bool]$NoRep = $false, [bool]$NoSrch = $false) {
    $a = @('-MaxDaysWithoutUpdate', $MaxDays, '-PendingGraceDays', $PendingGrace, '-RebootGraceDays', $RebootGrace,
           '-FailureDays', $FailDays, '-KeepDays', $Keep)
    if ($NoRep)  { $a += '-NoRepair' }
    if ($NoSrch) { $a += '-NoSearch' }
    if ($Url)    { $a += @('-NotifyUrl', $Url) }
    $a
}

# === Status collection (calls the I/O functions, never throws) ==============

# Every source on its own: one that can not be read becomes a finding, the others still run.
function Get-UpdateStatus ([hashtable]$Cfg) {
    $now      = Get-UtcNow
    $found    = [System.Collections.Generic.List[string]]::new()
    $services = @(Get-UpdateServiceInfo)
    $summary  = [ordered]@{}

    foreach ($f in Get-ServiceFindings $services -NoRepair:$Cfg.NoRepair) { $found.Add($f) }

    try {
        $history = @(Get-UpdateHistory)
        $last    = Get-LastInstall $history
        $summary['last update installed'] = if ($last) { '{0}  {1}' -f (Format-Day (ConvertTo-UtcDate $last.DateUtc)), $last.Title } else { 'none in the history' }
        foreach ($f in Get-HistoryFindings $history $now $Cfg.MaxDays $Cfg.FailureDays) { $found.Add($f) }
    } catch { $found.Add("could not read the update history: $($_.Exception.Message)") }

    $wu = @($services | Where-Object Name -eq 'wuauserv') | Select-Object -First 1
    if ($Cfg.NoSearch) {
        $summary['pending updates'] = 'not searched (-NoSearch)'
    } elseif ($wu -and $wu.StartMode -eq 'Disabled') {
        $summary['pending updates'] = 'not searched'
        $found.Add('could not search for pending updates: the Windows Update service is disabled')
    } else {
        try {
            $pending = @(Get-PendingUpdates)
            $summary['pending updates'] = '{0} ({1} downloaded)' -f $pending.Count, @($pending | Where-Object Downloaded).Count
            $n = 0
            foreach ($p in @($pending | Sort-Object { ConvertTo-UtcDate $_.ReleasedUtc })) {
                $n++
                $summary[('  {0,2}. offered {1}' -f $n, (Format-Day (ConvertTo-UtcDate $p.ReleasedUtc)))] = $p.Title
            }
            foreach ($f in Get-PendingFindings $pending $now $Cfg.PendingGrace) { $found.Add($f) }
        } catch {
            $summary['pending updates'] = 'search failed'
            $found.Add("could not search for pending updates: $($_.Exception.Message)")
        }
    }

    try {
        $reasons = @(Get-RebootReasons)
        $boot    = Get-LastBootUtc
        $summary['restart needed'] = if ($reasons.Count -gt 0) { 'yes (' + ($reasons -join ', ') + ')' } else { 'no' }
        $summary['last restart']   = Format-Day (ConvertTo-UtcDate $boot)
        foreach ($f in Get-RebootFindings $reasons $boot $now $Cfg.RebootGrace) { $found.Add($f) }
    } catch { $found.Add("could not check for a pending restart: $($_.Exception.Message)") }

    try   { foreach ($f in Get-PauseFindings (Get-UpdatePauseValues) $now) { $found.Add($f) } }
    catch { $found.Add("could not read the pause setting: $($_.Exception.Message)") }

    try   { foreach ($f in Get-PolicyFindings (Get-UpdatePolicyValues)) { $found.Add($f) } }
    catch { $found.Add("could not read the update policies: $($_.Exception.Message)") }

    [pscustomobject]@{ Summary = $summary; Findings = $found.ToArray() }
}

function Write-UpdateSummary ($Summary) {
    foreach ($e in $Summary.GetEnumerator()) {
        Write-Host ('    {0,-28} {1}' -f $e.Key, $e.Value) -ForegroundColor DarkGray
    }
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext (
    [bool]$Repair      = (-not $NoRepair.IsPresent),
    [bool]$Search      = (-not $NoSearch.IsPresent),
    [int]$MaxDays      = $MaxDaysWithoutUpdate,
    [int]$PendingGrace = $PendingGraceDays,
    [int]$RebootGrace  = $RebootGraceDays,
    [int]$FailDays     = $FailureDays
) {
    $script:Cfg = @{
        NoRepair     = -not $Repair
        NoSearch     = -not $Search
        MaxDays      = $MaxDays
        PendingGrace = $PendingGrace
        RebootGrace  = $RebootGrace
        FailureDays  = $FailDays
    }
    $script:ChangedServices = [System.Collections.Generic.List[object]]::new()
    $repairHint = if ($script:Cfg.NoRepair) { 'only reported (-NoRepair)' } else { 'its start type will be set back to the Windows default' }

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::UpdateServiceFound; Phase = 'Preflight'
            Test = { [bool](@(Get-UpdateServiceInfo | Where-Object { $_.Name -eq 'wuauserv' -and $_.Exists }).Count) }
            Hint = 'Service "wuauserv" (Windows Update) not found' }
        [pscustomobject]@{ State = [State]::UpdateAgentAvailable; Phase = 'Preflight'
            Test = { Test-UpdateAgent }
            Hint = 'Windows Update agent (COM Microsoft.Update.Session) not usable' }
        [pscustomobject]@{ State = [State]::ServicesWereEnabled; Phase = 'Preflight'; Optional = $true
            Test = { @(Select-ServiceRepairs (Get-UpdateServiceInfo)).Count -eq 0 }
            Hint = "an update service is disabled - $repairHint" }

        [pscustomobject]@{ State = [State]::ServicesAreEnabled; Phase = 'Post'; Optional = $script:Cfg.NoRepair
            Test = { @(Select-ServiceRepairs (Get-UpdateServiceInfo)).Count -eq 0 }
            Hint = 'an update service is still disabled' }
    )

    $tasks = @(
        # the only change: disabled update services back to their default start type
        [pscustomobject]@{ State = [State]::ServicesEnabled; Phase = 'Execute'
            Requires = [State]::UpdateServiceFound
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                foreach ($r in Select-ServiceRepairs (Get-UpdateServiceInfo)) {
                    Set-UpdateServiceStartMode $r.Name (ConvertTo-ScStartMode $r.To)
                    $script:ChangedServices.Add($r)
                    $script:Repairs.Add("start type of $($r.Name) ($($r.Display)) Disabled -> $($r.To)")
                    Write-Host ("    {0}: Disabled -> {1}" -f $r.Name, $r.To) -ForegroundColor Green
                } }
            Verify = { $script:Cfg.NoRepair -or @(Select-ServiceRepairs (Get-UpdateServiceInfo)).Count -eq 0 }
            # back to Disabled, only the services this run changed, newest first
            Undo   = {
                for ($i = $script:ChangedServices.Count - 1; $i -ge 0; $i--) {
                    Set-UpdateServiceStartMode $script:ChangedServices[$i].Name 'disabled'
                    $script:ChangedServices.RemoveAt($i)
                } } }

        # read-only: history, pending updates, restart, pause, policies -> findings
        [pscustomobject]@{ State = [State]::StatusCollected; Phase = 'Execute'
            Requires = [State]'UpdateAgentAvailable, ServicesEnabled'
            Run    = {
                $status = Get-UpdateStatus $script:Cfg
                Write-UpdateSummary $status.Summary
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
                -ScriptArguments (Get-TaskArguments $MaxDaysWithoutUpdate $PendingGraceDays $RebootGraceDays $FailureDays `
                                     $KeepDays $NotifyUrl $NoRepair.IsPresent $NoSearch.IsPresent) `
                -Description "Watches Windows Update every $IntervalMinutes min (UpdateWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'Windows Update watch' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Windows Update OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
