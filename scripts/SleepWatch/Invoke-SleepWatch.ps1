#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Finds out whether PC sleep makes scheduled Acronis backups fail, and can fix the settings.
.DESCRIPTION
    Reads the Windows power events (sleep, wake, connected standby) and the Acronis backup
    logs of the last days, and compares them locally: how many failed and how many successful
    backups started while the PC slept, within 5 minutes after it woke up, were cut off by
    sleep, started in connected standby or while the PC was awake. It also reads the settings
    that put the PC to sleep (sleep timeout on mains power, "allow the computer to turn off
    this device" of the network adapters) and explains the result in plain words.
    Without -Repair nothing is changed. The report holds fixed labels and counts only: no
    timestamps, adapter names or paths.
.PARAMETER Days
    How many days of history to read (1-30). Default 10.
.PARAMETER ReportDir
    Folder for the report. Default: %LOCALAPPDATA%\SleepWatch. A new file per run.
.PARAMETER Repair
    Also change what the diagnosis blames: set "sleep after" on mains power to Never and stop
    Windows from switching off the network adapters to save power. Needs an administrator
    window (use Start-SleepWatch-Repair.cmd). Shows the plan and asks first; if a step fails,
    everything this run changed is set back.
.PARAMETER NoOpen
    Do not open the folder of the new report in the Explorer.
.PARAMETER Yes
    Do not ask before repairing.
.PARAMETER Json
    Print one JSON object instead of the screen. Implies -Yes.
.PARAMETER PreflightOnly
    Only check that this is Windows.
.PARAMETER NoRollback
    On a failed repair keep the changes made so far (for debugging).
.OUTPUTS
    Exit code 0 nothing found, 10 preflight, 30 repair failed, 40 problems or hints to review.
.EXAMPLE
    .\Invoke-SleepWatch.ps1
.EXAMPLE
    .\Invoke-SleepWatch.ps1 -Repair     # from an administrator window
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1,30)][int]$Days = 10,
    [string]$ReportDir, [switch]$Repair, [switch]$Yes, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen
)
$script:Version = '1.2.1'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum SleepState {
    None = 0
    Windows = 1
    Diagnosed = 2
    StandbyNever = 4
    AdapterAwake = 8
}

# Situations a backup can start in, in the order they are tested. Labels are fixed text.
$script:Situations = [ordered]@{
    DuringSleep    = 'PC asleep'
    AfterWake      = 'Within 5 min after wake'
    SleepDuringRun = 'Sleep began during the run'
    DuringStandby  = 'In connected standby'
    AfterStandby   = 'Within 5 min after standby'
    Awake          = 'PC awake'
}

function Get-SleepRunResult ($Text) {
    # An incomplete log is unknown, not a success.
    if ($Text -match '(?m)^.{0,60}\bW013C0001:') { return 'Interrupted' }
    if ($Text -match '(?m)^.{0,60}\bI013C0006:') { return 'Completed' }
    if ($Text -match '(?m)^.{0,60}\bE013C0005:') { return 'Failed' }
    return 'Unconfirmed'
}

function Read-SleepRuns ($LogRoot, $Since) {
    # One entry per Acronis run log: result, first and last time stamp. Times stay in memory.
    $dir = Join-Path $LogRoot 'ti_demon'
    if (!(Test-Path -LiteralPath $dir -PathType Container)) { $dir = $LogRoot }
    $runs = [Collections.Generic.List[object]]::new()
    $files = @(Get-ChildItem -LiteralPath $dir -File -Filter 'ti_demon_*.log' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since } | Sort-Object LastWriteTime)
    foreach ($file in $files) {
        if ($file.Length -gt 64MB) { continue }
        try {
            $text = [IO.File]::ReadAllText($file.FullName)
            $times = [regex]::Matches($text, '(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')
            if (!$times.Count) { continue }
            $first = [datetime]::MinValue
            $last = [datetime]::MinValue
            if (![datetime]::TryParse($times[0].Value, [ref]$first)) { continue }
            if (![datetime]::TryParse($times[$times.Count - 1].Value, [ref]$last)) { continue }
            if ($first -lt $Since) { continue }
            $runs.Add([pscustomobject]@{ Result = (Get-SleepRunResult $text); Start = $first; End = $last })
        } catch { continue }
    }
    return $runs.ToArray()
}

function Read-SleepPowerEvents ($Since) {
    # Kernel-Power: 42 enter sleep, 107 resume, 506 / 507 enter / leave connected standby.
    # Returns $null when the log cannot be read, an empty list when it holds no such event.
    try {
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 42, 107, 506, 507; StartTime = $Since } -ErrorAction Stop)
        return @($found | ForEach-Object { [pscustomobject]@{ Id = [int]$_.Id; At = [datetime]$_.TimeCreated } } | Sort-Object At)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        return $null
    }
}

function Get-SleepIntervals ($PowerEvents) {
    # Pair "enter" with the next "leave" per kind. An open "enter" at the end stays open.
    $out = [Collections.Generic.List[object]]::new()
    foreach ($kind in @(@{ Kind = 'Sleep'; In = 42; Out = 107 }, @{ Kind = 'Standby'; In = 506; Out = 507 })) {
        $from = $null
        foreach ($e in @($PowerEvents | Where-Object { $_.Id -in $kind.In, $kind.Out } | Sort-Object At)) {
            if ($e.Id -eq $kind.In) { if ($null -eq $from) { $from = $e.At } }
            elseif ($null -ne $from) { $out.Add([pscustomobject]@{ Kind = $kind.Kind; From = $from; To = $e.At }); $from = $null }
        }
        if ($null -ne $from) { $out.Add([pscustomobject]@{ Kind = $kind.Kind; From = $from; To = [datetime]::MaxValue }) }
    }
    return $out.ToArray()
}

function Get-SleepSituation ($Run, $Intervals, [int]$GraceMinutes = 5) {
    $grace = [TimeSpan]::FromMinutes($GraceMinutes)
    $sleep = @($Intervals | Where-Object Kind -eq 'Sleep')
    $standby = @($Intervals | Where-Object Kind -eq 'Standby')
    foreach ($i in $sleep) { if ($Run.Start -ge $i.From -and $Run.Start -le $i.To) { return 'DuringSleep' } }
    foreach ($i in $sleep) { if ($i.To -ne [datetime]::MaxValue -and $Run.Start -gt $i.To -and $Run.Start -le $i.To + $grace) { return 'AfterWake' } }
    foreach ($i in $sleep) { if ($i.From -gt $Run.Start -and $i.From -lt $Run.End) { return 'SleepDuringRun' } }
    foreach ($i in $standby) { if ($Run.Start -ge $i.From -and $Run.Start -le $i.To) { return 'DuringStandby' } }
    foreach ($i in $standby) { if ($i.To -ne [datetime]::MaxValue -and $Run.Start -gt $i.To -and $Run.Start -le $i.To + $grace) { return 'AfterStandby' } }
    return 'Awake'
}

function Measure-SleepRuns ($Runs, $Intervals) {
    # Counts per situation: Completed and Failed (failed or interrupted). Unconfirmed runs
    # are left out, because nobody knows how they ended.
    $cat = [ordered]@{}
    foreach ($name in $script:Situations.Keys) { $cat[$name] = [pscustomobject]@{ Name = $name; Label = $script:Situations[$name]; Completed = 0; Failed = 0 } }
    $completed = 0
    $failed = 0
    foreach ($run in @($Runs)) {
        if ($run.Result -eq 'Unconfirmed') { continue }
        $s = Get-SleepSituation $run $Intervals
        if ($run.Result -eq 'Completed') { $cat[$s].Completed++; $completed++ }
        else { $cat[$s].Failed++; $failed++ }
    }
    return [pscustomobject]@{ Completed = $completed; Failed = $failed; Situations = @($cat.Values) }
}

function Measure-SleepShare ($Intervals, $Since, $Until) {
    # Percent of the analysed time the PC spent in sleep and in connected standby.
    $span = ($Until - $Since).TotalSeconds
    $r = @{ Sleep = 0; Standby = 0 }
    if ($span -le 0) { return [pscustomobject]$r }
    foreach ($kind in 'Sleep', 'Standby') {
        $sec = 0.0
        foreach ($i in @($Intervals | Where-Object Kind -eq $kind)) {
            $from = if ($i.From -lt $Since) { $Since } else { $i.From }
            $to = if ($i.To -gt $Until) { $Until } else { $i.To }
            if ($to -gt $from) { $sec += ($to - $from).TotalSeconds }
        }
        $r[$kind] = [int][math]::Min(100, [math]::Round(100 * $sec / $span))
    }
    return [pscustomobject]$r
}

function ConvertFrom-PowercfgIndex ($Text) {
    # "powercfg /query" ends with the current AC and DC index as 0x........ (seconds). The
    # labels depend on the Windows language, the two hex numbers at the end do not.
    $hex = @([regex]::Matches([string]$Text, '0x[0-9a-fA-F]{8}') | ForEach-Object { $_.Value })
    if ($hex.Count -lt 2) { return $null }
    return [pscustomobject]@{
        Ac = [int][Convert]::ToInt64($hex[$hex.Count - 2].Substring(2), 16)
        Dc = [int][Convert]::ToInt64($hex[$hex.Count - 1].Substring(2), 16)
    }
}

function Get-SleepStandbyAcSeconds {
    try {
        $idx = ConvertFrom-PowercfgIndex ((& powercfg.exe /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>$null) | Out-String)
        if ($idx) { return $idx.Ac }
    } catch { return $null }
    return $null
}

function Set-SleepStandbyAcSeconds ([int]$Seconds) {
    & powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_SLEEP STANDBYIDLE $Seconds | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not change the sleep timeout' }
    & powercfg.exe /setactive SCHEME_CURRENT | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the power plan' }
}

function Get-SleepAdapters {
    # Physical adapters that are up, with the "allow the computer to turn off this device" flag.
    $list = @()
    try {
        foreach ($nic in @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object Status -eq 'Up')) {
            $pm = Get-NetAdapterPowerManagement -Name $nic.Name -ErrorAction Stop
            $kind = if ([string]$nic.PhysicalMediaType -like '*802.11*') { 'wireless' } elseif ([string]$nic.PhysicalMediaType -like '*802.3*') { 'wired' } else { 'other' }
            $list += [pscustomobject]@{ Name = [string]$nic.Name; Kind = $kind; Supported = ([string]$pm.AllowComputerToTurnOffDevice -ne 'Unsupported'); Allowed = ([string]$pm.AllowComputerToTurnOffDevice -eq 'Enabled') }
        }
    } catch { return @() }
    return $list
}

function Set-SleepAdapterPower ($Name, [bool]$Allow) {
    $value = if ($Allow) { 'Enabled' } else { 'Disabled' }
    Set-NetAdapterPowerManagement -Name $Name -AllowComputerToTurnOffDevice $value -ErrorAction Stop
}

function Get-SleepDiagnosis ($Summary, $Config, [int]$Days = 10) {
    # Plain-words findings. Level PROBLEM / HINT / OK. Counts only.
    $out = [Collections.Generic.List[object]]::new()
    $sit = @{}
    foreach ($s in @($Summary.Situations)) { $sit[$s.Name] = $s }
    $failed = [int]$Summary.Failed
    $completed = [int]$Summary.Completed
    $fix = 'Double-click Start-SleepWatch-Repair.cmd; it asks first and can undo everything.'
    $sleepNames = 'DuringSleep', 'AfterWake', 'SleepDuringRun'
    $fs = 0
    $cs = 0
    foreach ($n in $sleepNames) { if ($sit.ContainsKey($n)) { $fs += $sit[$n].Failed; $cs += $sit[$n].Completed } }
    $fb = 0
    $cb = 0
    foreach ($n in 'DuringStandby', 'AfterStandby') { if ($sit.ContainsKey($n)) { $fb += $sit[$n].Failed; $cb += $sit[$n].Completed } }

    if ($null -eq $Summary.PowerKnown -or !$Summary.PowerKnown) {
        $out.Add([pscustomobject]@{ Level = 'HINT'; Title = 'Windows power events could not be read, so sleep cannot be compared with the backups.'; Actions = @('Run again from an administrator window (Start-SleepWatch-Repair.cmd reads them too).') })
    }
    elseif (($failed + $completed) -eq 0) {
        $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('No finished backup run found in the last {0} days.' -f $Days); Actions = @('Check that Acronis True Image is installed here and its logs exist, or raise -Days.') })
    }
    else {
        if ($failed -ge 2 -and ($fs * 2) -ge $failed -and $cs -eq 0) {
            $out.Add([pscustomobject]@{ Level = 'PROBLEM'; Title = ('Confirmed: {0} of {1} failed backups started while the PC slept, within 5 minutes after it woke up, or were cut off by sleep; no successful backup did.' -f $fs, $failed)
                Actions = @($fix, 'Or set "Sleep after" on mains power to Never in Windows settings (System > Power).') })
        }
        elseif ($fs -gt 0) {
            $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('{0} of {1} failed backups are linked to sleep, but {2} successful ones are too, or other failures have another cause.' -f $fs, $failed, $cs)
                Actions = @('Sleep may play a part. ' + $fix, 'Run again after a few days to see whether the failures stop.') })
        }
        elseif ($failed -ge 3) {
            $out.Add([pscustomobject]@{ Level = 'OK'; Title = ('Sleep is ruled out: none of {0} failed backups started during sleep, right after waking, or was cut off by sleep.' -f $failed); Actions = @() })
        }
        elseif ($failed -gt 0) {
            $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('Only {0} failed backup(s) in the period; too few to say anything about sleep.' -f $failed); Actions = @('Run again after more backups ran.') })
        }
        if ($Summary.StandbyKnown) {
            $share = [int]$Summary.StandbyShare
            # Confirmed only when failures sit in standby clearly more often than chance: at
            # least half of them, 30 points above the share of time spent in standby, no success.
            if ($failed -ge 2 -and ($fb * 2) -ge $failed -and $cb -eq 0 -and ($fb / $failed) -ge ($share / 100 + 0.3)) {
                $out.Add([pscustomobject]@{ Level = 'PROBLEM'; Title = ('Confirmed: {0} of {1} failed backups started in connected standby (or just after), no successful one did, although the PC spent only {2}% of the time in standby.' -f $fb, $failed, $share)
                    Actions = @('Connected standby limits the network. ' + $fix) })
            }
            elseif ($fb -gt 0 -and $share -ge 50) {
                $out.Add([pscustomobject]@{ Level = 'OK'; Title = ('{0} of {1} failed backups started in connected standby, but the PC is in standby {2}% of the time, so this alone says nothing.' -f $fb, $failed, $share); Actions = @() })
            }
        }
    }
    if ($failed -gt 0) {
        $ac = $Config.StandbyAcSeconds
        if ($null -ne $ac -and $ac -gt 0) {
            $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('Windows puts the PC to sleep after {0} minutes on mains power.' -f [int][math]::Round($ac / 60)); Actions = @('Never sleeping on mains power keeps the PC reachable for the backup. ' + $fix) })
        }
        $nics = @($Config.Adapters | Where-Object { $_.Supported -and $_.Allowed })
        if ($nics.Count) {
            $kinds = (@($nics | ForEach-Object { $_.Kind } | Sort-Object -Unique)) -join ' and '
            $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('Windows may switch off the {0} network adapter to save power.' -f $kinds); Actions = @('A switched-off adapter is not ready when the backup starts. ' + $fix) })
        }
    }
    if (!$out.Count) {
        $out.Add([pscustomobject]@{ Level = 'OK'; Title = 'Sleep does not explain any failed backup, and no sleep setting needs a change.'; Actions = @() })
    }
    return $out.ToArray()
}

function Get-SleepVerdict ($Diagnosis) {
    if (@($Diagnosis | Where-Object Level -eq 'PROBLEM').Count) { return 'PROBLEM' }
    if (@($Diagnosis | Where-Object Level -eq 'HINT').Count) { return 'ATTENTION' }
    return 'HEALTHY'
}

function Get-SleepRepairTasks ($Config) {
    # Plan from the settings: only what is needed. The blocks read $script: variables instead
    # of closing over locals, because a closure could not see this script's functions when the
    # engine runs it.
    $tasks = @()
    $ac = $Config.StandbyAcSeconds
    if ($null -ne $ac -and $ac -gt 0) {
        $tasks += @{ State = [SleepState]::StandbyNever; Phase = 'Execute'
            Run = {
                $script:PrevStandbyAc = Get-SleepStandbyAcSeconds
                # without the old value the change could not be undone: do not start
                if ($null -eq $script:PrevStandbyAc) { throw 'The current sleep timeout cannot be read, nothing was changed' }
                Set-SleepStandbyAcSeconds 0 }
            Verify = { (Get-SleepStandbyAcSeconds) -eq 0 }
            Undo = { Set-SleepStandbyAcSeconds $script:PrevStandbyAc } }
    }
    $nics = @($Config.Adapters | Where-Object { $_.Supported -and $_.Allowed })
    if ($nics.Count) {
        $script:RepairAdapters = @($nics | ForEach-Object { $_.Name })
        $script:ChangedAdapters = @()
        $tasks += @{ State = [SleepState]::AdapterAwake; Phase = 'Execute'
            Run = { foreach ($n in $script:RepairAdapters) { $script:ChangedAdapters += $n; Set-SleepAdapterPower $n $false } }
            Verify = { @(Get-SleepAdapters | Where-Object { $_.Name -in $script:RepairAdapters -and $_.Allowed }).Count -eq 0 }
            # every adapter is tried; the failures are thrown together so the rollback shows as incomplete
            Undo = {
                $bad = @()
                foreach ($n in $script:ChangedAdapters) {
                    try { Set-SleepAdapterPower $n $true } catch { $bad += $_.Exception.Message }
                }
                if ($bad.Count) { throw ('could not set {0} adapter(s) back: {1}' -f $bad.Count, ($bad -join '; ')) } } }
    }
    return $tasks
}

function Get-SleepRepairNote ([bool]$Failed, $Rollback) {
    if (!$Failed) { return 'Repair done: the PC no longer sleeps on mains power and the network adapters stay on.' }
    switch ($Rollback.Status) {
        'Complete'   { 'Repair failed; the changes were set back.' }
        'Skipped'    { 'Repair failed; -NoRollback was given, so the changes were kept.' }
        'Incomplete' { 'Repair failed and could not be fully set back ({0}); check the power plan and the network adapter power settings.' -f ((@($Rollback.Failed) + @($Rollback.Kept)) -join ', ') }
        default      { 'Repair failed before anything was changed.' }
    }
}

function Test-SleepYes ($Answer) { return [bool]($Answer -match '^\s*(y|yes|j|ja)\s*$') }
function Write-SleepLine ($Text, $Color = 'Gray') { if (!$script:SleepQuiet) { Write-Host $Text -ForegroundColor $Color } }

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    # Show the new report in Explorer (selected), so it is easy to find and send.
    # Never in -Json runs, with -NoOpen, off Windows or without a desktop session.
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

function Write-SleepScreen ($Diagnosis, $Verdict, $Summary, $Config) {
    $vcol = @{ HEALTHY = 'Green'; ATTENTION = 'Yellow'; PROBLEM = 'Red' }[$Verdict]
    $line = '+' + ('-' * 56) + '+'
    Write-Host ''
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ('  |  {0,-34}{1,18}  |' -f ('SLEEP WATCH ' + $script:Version), 'Sleep + backups') -ForegroundColor Cyan
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host '  VERDICT  ' -NoNewline
    Write-Host (' {0} ' -f $Verdict) -ForegroundColor Black -BackgroundColor $vcol
    if ($Summary -and ($Summary.Failed + $Summary.Completed) -gt 0) {
        Write-Host ''
        Write-Host ('  {0,-30}{1,8}{2,8}' -f 'Backup started ...', 'ok', 'failed') -ForegroundColor DarkCyan
        foreach ($s in @($Summary.Situations)) {
            $c = if ($s.Failed -gt 0 -and $s.Name -ne 'Awake') { 'Yellow' } else { 'Gray' }
            Write-Host ('  {0,-30}{1,8}{2,8}' -f $s.Label, $s.Completed, $s.Failed) -ForegroundColor $c
        }
        if ($Summary.PowerKnown) { Write-Host ('  PC time asleep {0}%, in connected standby {1}%' -f $Summary.SleepShare, $Summary.StandbyShare) -ForegroundColor Gray }
    }
    if ($Config) {
        if ($null -ne $Config.StandbyAcSeconds) {
            $t = if ($Config.StandbyAcSeconds -eq 0) { 'Never' } else { '{0} min' -f [int][math]::Round($Config.StandbyAcSeconds / 60) }
            Write-Host ('  Sleep after (mains power): {0}' -f $t) -ForegroundColor Gray
        }
        foreach ($a in @($Config.Adapters)) {
            $t = if (!$a.Supported) { 'cannot be switched off' } elseif ($a.Allowed) { 'may be switched off to save power' } else { 'stays on' }
            Write-Host ('  Network adapter ({0}): {1}' -f $a.Kind, $t) -ForegroundColor $(if ($a.Supported -and $a.Allowed) { 'Yellow' } else { 'Gray' })
        }
    }
    $n = 0
    foreach ($d in $Diagnosis) {
        $n++
        $c = @{ PROBLEM = 'Red'; HINT = 'Yellow'; OK = 'Green' }[$d.Level]
        Write-Host ''
        Write-Host ('  {0}. [{1}] {2}' -f $n, $d.Level, $d.Title) -ForegroundColor $c
        foreach ($a in $d.Actions) { Write-Host ('       - {0}' -f $a) -ForegroundColor Gray }
    }
    Write-Host ''
}

function Invoke-SleepWatch {
    param($Days, $ReportDir, $Yes, $Json, $PreflightOnly, $NoRollback, $LogRoot, $Repair = $false, $NoOpen = $false)
    $script:SleepQuiet = [bool]$Json
    $windows = Test-PCWatchWindows
    $state = @{ Done = $false }
    $checks = @(
        @{ State = [SleepState]::Windows; Phase = 'Preflight'; Test = { $windows }.GetNewClosure() }
        @{ State = [SleepState]::Diagnosed; Phase = 'Post'; Test = { $state.Done }.GetNewClosure() }
    )
    $only = $PreflightOnly -or $WhatIfPreference
    $summary = $null
    $config = $null
    $diagnosis = @()
    $repairTasks = @()
    $repairNote = $null
    $reportPath = $null
    if ($windows -and !$only) {
        $interactive = !($Yes -or $Json) -and [Environment]::UserInteractive
        try {
            if (!$LogRoot) { $LogRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Acronis\TrueImageHome\Logs' }
            $until = Get-Date
            $since = $until.AddDays(-$Days)
            Write-SleepLine '  [1/3] Reading the Windows power events ...' Cyan
            $power = Read-SleepPowerEvents $since
            Write-SleepLine '  [2/3] Reading the Acronis backup logs ...' Cyan
            $runs = @(Read-SleepRuns $LogRoot $since)
            Write-SleepLine '  [3/3] Reading the sleep settings ...' Cyan
            $config = [pscustomobject]@{ StandbyAcSeconds = (Get-SleepStandbyAcSeconds); Adapters = @(Get-SleepAdapters) }
            $intervals = @(Get-SleepIntervals @($power))
            $m = Measure-SleepRuns $runs $intervals
            $share = Measure-SleepShare $intervals $since $until
            $summary = [pscustomobject]@{
                Completed = $m.Completed; Failed = $m.Failed; Situations = $m.Situations
                PowerKnown = ($null -ne $power)
                StandbyKnown = (@($intervals | Where-Object Kind -eq 'Standby').Count -gt 0)
                SleepShare = $share.Sleep; StandbyShare = $share.Standby
            }
            $diagnosis = @(Get-SleepDiagnosis $summary $config $Days)
            if ($Repair) {
                $plan = @(Get-SleepRepairTasks $config)
                if (!$plan.Count) { $repairNote = 'Nothing to repair: sleep after is Never and the network adapters stay on.' }
                elseif (!(Test-PCWatchAdmin)) { $repairNote = 'Repair needs an administrator window. Use Start-SleepWatch-Repair.cmd.' }
                else {
                    $go = [bool]$Yes
                    if (!$go -and $interactive) {
                        Write-Host ''
                        Write-Host '  Repair plan:' -ForegroundColor Cyan
                        if ($plan | Where-Object { $_.State -eq [SleepState]::StandbyNever }) { Write-Host '    - Set "Sleep after" on mains power to Never (battery settings stay)' }
                        if ($plan | Where-Object { $_.State -eq [SleepState]::AdapterAwake }) { Write-Host '    - Stop Windows from switching off the network adapter to save power (the network may drop for a moment)' }
                        Write-Host '    If a step fails, everything is set back.'
                        $go = Test-SleepYes (Read-Host '  Do this now? (y/n)')
                    }
                    if ($go) { $repairTasks = $plan } else { $repairNote = 'Repair skipped.' }
                }
            }
            $state.Done = $true
        } catch {
            $diagnosis = @([pscustomobject]@{ Level = 'HINT'; Title = 'The run could not be completed.'; Actions = @('Run again; if it repeats, send the exit code and mask shown below.') })
        }
    }
    $ctx = New-PCWatchContext -StateType ([SleepState]) -Checks $checks -Tasks $repairTasks
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback:$NoRollback -WhatIf:$WhatIfPreference
    $repairResult = $null
    if ($repairTasks.Count -and !$only) {
        $afterAc = Get-SleepStandbyAcSeconds
        $afterNics = @(Get-SleepAdapters | Where-Object { $_.Supported -and $_.Allowed })
        $failed = $ctx.ExitCode -ge 30
        $rb = Get-PCWatchRollbackStatus $ctx $failed ([bool]$NoRollback)
        $repairResult = [ordered]@{
            Attempted = $true; Succeeded = !$failed; RolledBack = [bool]$rb.RolledBack; RollbackStatus = [string]$rb.Status
            StandbyNever = ($afterAc -eq 0); AdaptersStayOn = ($afterNics.Count -eq 0)
        }
        $repairNote = Get-SleepRepairNote $failed $rb
    } elseif ($repairNote) { $repairResult = [ordered]@{ Attempted = $false; Note = $repairNote } }
    $verdict = Get-SleepVerdict $diagnosis
    $exit = $ctx.ExitCode
    if (!$exit -and !$only -and $verdict -ne 'HEALTHY') { $exit = 40 }
    $result = [ordered]@{
        Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx.State
        Verdict = $verdict
        Diagnosis = @($diagnosis | ForEach-Object { [ordered]@{ Level = $_.Level; Title = $_.Title; Actions = $_.Actions } })
        Runs = $(if ($summary) { [ordered]@{ Completed = $summary.Completed; Failed = $summary.Failed
            Situations = @($summary.Situations | ForEach-Object { [ordered]@{ Situation = $_.Label; Completed = $_.Completed; Failed = $_.Failed } })
            SleepSharePercent = $summary.SleepShare; StandbySharePercent = $summary.StandbyShare } } else { $null })
        Settings = $(if ($config) { [ordered]@{ SleepAfterMinutesOnMains = $(if ($null -ne $config.StandbyAcSeconds) { [int][math]::Round($config.StandbyAcSeconds / 60) } else { $null })
            Adapters = @($config.Adapters | ForEach-Object { [ordered]@{ Kind = $_.Kind; CanBeSwitchedOff = $_.Supported; MaySwitchOffToSavePower = $_.Allowed } }) } } else { $null })
        Repair = $repairResult
    }
    if ($state.Done -and !$only) {
        try {
            if (!$ReportDir) { $ReportDir = Join-Path $env:LOCALAPPDATA 'SleepWatch' }
            if (!(Test-Path -LiteralPath $ReportDir)) { $null = New-Item -ItemType Directory -Path $ReportDir -ErrorAction Stop }
            $name = 'SleepWatch-{0}-{1}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 6))
            $reportPath = Join-Path $ReportDir $name
            $stream = [IO.File]::Open($reportPath, 'CreateNew', 'Write', 'None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes(($result | ConvertTo-Json -Depth 8))
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        } catch { $reportPath = $null }
    }
    if ($Json) { $result | ConvertTo-Json -Depth 8 }
    elseif ($state.Done) {
        Write-SleepScreen $diagnosis $verdict $summary $config
        if ($repairNote) { Write-Host ('  ' + $repairNote) -ForegroundColor $(if ($repairNote -like '*failed*') { 'Red' } else { 'Cyan' }) }
        if ($reportPath) { Write-Host "  Report: $reportPath" -ForegroundColor DarkGray; Open-ReportFolder $reportPath $NoOpen }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, $result.Mask) -ForegroundColor DarkGray
    } else {
        $what = if (!$windows) { 'This script needs Windows.' } else { 'Preflight passed.' }
        Write-Host "  $what" -ForegroundColor Yellow
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, $result.Mask)
    }
    $script:SleepExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-SleepWatch $Days $ReportDir $Yes $Json $PreflightOnly $NoRollback $null $Repair $NoOpen
    exit $script:SleepExit
}
