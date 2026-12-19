#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Read the local Acronis True Image logs and show how your backups have been doing.
.DESCRIPTION
    Read-only and on demand. Reads the Acronis log folder, classifies every backup run
    (completed, failed, interrupted, unconfirmed), draws a day-by-day timeline, a success
    bar and the most frequent error codes with their meaning, and gives one verdict.
    Nothing is changed, repaired or uploaded. Only fixed labels, relative days and counts
    reach the console and the optional new JSON file: no paths, names or raw log text.
.PARAMETER LogRoot
    Acronis log folder. Default: %ProgramData%\Acronis\TrueImageHome\Logs.
.PARAMETER Days
    How many days back to look (1-90). Default 14.
.PARAMETER StaleDays
    The last completed run may be at most this many days old (1-90). Default 3.
.PARAMETER Report
    Optional new absolute path ending in .json. An existing file is never replaced.
.PARAMETER Json
    Print one JSON object instead of the coloured screen.
.PARAMETER PreflightOnly
    Only check that the log folder exists.
.PARAMETER NoRollback
    Kept for the common interface; there is nothing to roll back.
.PARAMETER NoOpen
    Do not open the folder of a new report in the Explorer.
.OUTPUTS
    Exit code 0 healthy, 10 log folder missing, 40 review the findings.
.EXAMPLE
    .\Invoke-AcronisLogWatch.ps1
.EXAMPLE
    .\Invoke-AcronisLogWatch.ps1 -Days 30 -StaleDays 2 -Report C:\Temp\acronis-1.json
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$LogRoot = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Acronis\TrueImageHome\Logs'),
    [ValidateRange(1,90)][int]$Days = 14,
    [ValidateRange(1,90)][int]$StaleDays = 3,
    [string]$Report, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen
)
$script:Version = '1.1.1'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum AcronisLogState {
    None = 0
    LogRootFound = 1
    RunsFound = 2
    RecentSuccess = 4
    NoFailures = 8
}

$script:KnownCodes = @{
    '0x80070035' = 'network path not found'
    '0x80070043' = 'network name cannot be found'
    '0x8007003B' = 'unexpected network error'
    '0x80070005' = 'access denied'
    '0x8007052E' = 'logon failure, wrong user or password'
    '0x80070070' = 'destination disk is full'
    '0x80070020' = 'file is used by another process'
    '0x80070057' = 'invalid parameter'
    'win32 5'    = 'access denied'
    'win32 53'   = 'network path not found'
    'win32 67'   = 'network name cannot be found'
    'win32 1326' = 'logon failure, wrong user or password'
}

function Get-AcronisRunResult ($Text) {
    # Never return a captured string. An incomplete log is unknown, not a success.
    if ($Text -match '(?m)^.{0,60}\bW013C0001:') { return 'Interrupted' }
    if ($Text -match '(?m)^.{0,60}\bI013C0006:') { return 'Completed' }
    if ($Text -match '(?m)^.{0,60}\bE013C0005:') { return 'Failed' }
    return 'Unconfirmed'
}

function Get-AcronisErrorCodes ($Text) {
    $codes = @{}
    foreach ($m in [regex]::Matches($Text, '\b0x8[0-9A-Fa-f]{7}\b')) {
        $key = '0x' + $m.Value.Substring(2).ToUpperInvariant()
        $codes[$key] = 1 + [int]$codes[$key]
    }
    foreach ($m in [regex]::Matches($Text, "returned error = '(\d{1,5})'")) {
        $key = 'win32 ' + $m.Groups[1].Value
        $codes[$key] = 1 + [int]$codes[$key]
    }
    return $codes
}

function Get-AcronisCodeMeaning ($Code) {
    if ($script:KnownCodes.ContainsKey($Code)) { return $script:KnownCodes[$Code] }
    return 'not in the known list'
}

function Get-AcronisRunMinutes ($Text) {
    $times = [regex]::Matches($Text, '(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')
    if ($times.Count -lt 2) { return 0 }
    $first = [datetime]::MinValue
    $last = [datetime]::MinValue
    if (![datetime]::TryParse($times[0].Value, [ref]$first)) { return 0 }
    if (![datetime]::TryParse($times[$times.Count - 1].Value, [ref]$last)) { return 0 }
    return [int][math]::Max(0, [math]::Round(($last - $first).TotalMinutes))
}

function Read-AcronisRuns ($Root, $Since, $Until) {
    $dir = Join-Path $Root 'ti_demon'
    if (!(Test-Path -LiteralPath $dir -PathType Container)) { $dir = $Root }
    $runs = [Collections.Generic.List[object]]::new()
    $files = @(Get-ChildItem -LiteralPath $dir -File -Filter 'ti_demon_*.log' -ErrorAction Stop |
        Where-Object { $_.LastWriteTime -ge $Since -and $_.LastWriteTime -le $Until } |
        Sort-Object LastWriteTime)
    $skipped = 0
    foreach ($file in $files) {
        if ($file.Length -gt 64MB) { $skipped++; continue }
        try {
            $text = [IO.File]::ReadAllText($file.FullName)
            $runs.Add([pscustomobject]@{
                Age     = [int]($Until.Date - $file.LastWriteTime.Date).Days
                Order   = $file.LastWriteTime.Ticks
                Result  = Get-AcronisRunResult $text
                Minutes = Get-AcronisRunMinutes $text
                Codes   = Get-AcronisErrorCodes $text
            })
        } catch { $skipped++ }
    }
    return [pscustomobject]@{ Runs = $runs.ToArray(); Skipped = $skipped }
}

function Read-AcronisOtherLogs ($Root, $Since, $Until) {
    # Count error and warning lines of the other Acronis log folders. Labels are folder names.
    $out = @()
    foreach ($folder in @(Get-ChildItem -LiteralPath $Root -Directory -ErrorAction Stop)) {
        if ($folder.Name -eq 'ti_demon') { continue }
        $e = 0
        $w = 0
        foreach ($file in @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter '*.log' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Since -and $_.LastWriteTime -le $Until -and $_.Length -le 64MB })) {
            try {
                $text = [IO.File]::ReadAllText($file.FullName)
                $e += [regex]::Matches($text, '(?m)^.{0,60}\bE[0-9A-F]{7,8}:').Count
                $w += [regex]::Matches($text, '(?m)^.{0,60}\bW[0-9A-F]{7,8}:').Count
            } catch { continue }
        }
        if ($e -or $w) { $out += [pscustomobject]@{ Folder = $folder.Name; Errors = $e; Warnings = $w } }
    }
    return $out
}

function Measure-AcronisRuns ($Runs, [int]$Days, [int]$StaleDays) {
    $Runs = @($Runs)
    $timeline = @()
    for ($d = $Days - 1; $d -ge 0; $d--) {
        $day = @($Runs | Where-Object Age -eq $d | Sort-Object Order)
        $timeline += [pscustomobject]@{
            Day = $d
            Symbols = -join @($day | ForEach-Object {
                switch ($_.Result) { 'Completed' { '+' } 'Failed' { 'x' } 'Interrupted' { '!' } default { '?' } } })
            Completed = @($day | Where-Object Result -eq 'Completed').Count
            Failed = @($day | Where-Object Result -eq 'Failed').Count
            Interrupted = @($day | Where-Object Result -eq 'Interrupted').Count
            Unconfirmed = @($day | Where-Object Result -eq 'Unconfirmed').Count
        }
    }
    $completed = @($Runs | Where-Object Result -eq 'Completed')
    $failed = @($Runs | Where-Object Result -eq 'Failed').Count
    $interrupted = @($Runs | Where-Object Result -eq 'Interrupted').Count
    $unconfirmed = @($Runs | Where-Object Result -eq 'Unconfirmed').Count
    $finished = $completed.Count + $failed + $interrupted
    $rate = $null
    if ($finished) { $rate = [int][math]::Floor(100 * $completed.Count / $finished) }
    $lastOk = $null
    if ($completed.Count) { $lastOk = [int](($completed | Measure-Object Age -Minimum).Minimum) }
    $streak = 0
    foreach ($run in @($Runs | Where-Object Result -ne 'Unconfirmed' | Sort-Object Order -Descending)) {
        if ($run.Result -eq 'Completed') { break }
        $streak++
    }
    $codes = @{}
    foreach ($run in $Runs) { foreach ($k in $run.Codes.Keys) { $codes[$k] = [int]$codes[$k] + [int]$run.Codes[$k] } }
    $minutes = @($completed | ForEach-Object { $_.Minutes } | Sort-Object)
    $median = 0
    $longest = 0
    if ($minutes.Count) { $median = $minutes[[int][math]::Floor(($minutes.Count - 1) / 2)]; $longest = $minutes[-1] }
    return [pscustomobject]@{
        Runs = $Runs.Count; Completed = $completed.Count; Failed = $failed; Interrupted = $interrupted
        Unconfirmed = $unconfirmed; Rate = $rate; LastSuccessAge = $lastOk; Streak = $streak
        Timeline = $timeline; Codes = $codes; MedianMinutes = $median; LongestMinutes = $longest
        StaleDays = $StaleDays
    }
}

function Get-AcronisFindings ($S) {
    $f = [Collections.Generic.List[object]]::new()
    $add = { param($Label, $Status, $Count) $f.Add([pscustomobject]@{ Check = $Label; Status = $Status; Count = [int]$Count }) }
    if (!$S.Runs) { & $add 'No backup runs in the window' 'WARN' 0; return $f.ToArray() }
    & $add 'Backup runs found' 'INFO' $S.Runs
    if ($null -eq $S.LastSuccessAge) { & $add 'No completed run in the window' 'FAIL' 0 }
    elseif ($S.LastSuccessAge -gt $S.StaleDays) { & $add "Last completed run too old (limit D-$($S.StaleDays))" 'FAIL' $S.LastSuccessAge }
    else { & $add 'Last completed run recent' 'PASS' $S.LastSuccessAge }
    if ($S.Streak -ge 2) { & $add 'Failed or interrupted runs in a row' 'FAIL' $S.Streak }
    elseif ($S.Streak -eq 1) { & $add 'Latest run failed or was interrupted' 'WARN' 1 }
    if ($null -ne $S.Rate) {
        $status = if ($S.Rate -ge 100) { 'PASS' } elseif ($S.Rate -ge 70) { 'WARN' } else { 'FAIL' }
        & $add 'Success rate of finished runs (percent)' $status $S.Rate
    }
    if ($S.Unconfirmed) { & $add 'Runs without a final result (still running or log cut off)' 'INFO' $S.Unconfirmed }
    foreach ($k in @($S.Codes.Keys | Sort-Object { -[int]$S.Codes[$_] }, { $_ } | Select-Object -First 5)) {
        & $add ("Error {0}: {1}" -f $k, (Get-AcronisCodeMeaning $k)) 'WARN' $S.Codes[$k]
    }
    if ($S.Completed -ge 3 -and $S.LongestMinutes -ge 60 -and $S.LongestMinutes -gt 3 * [math]::Max(1, $S.MedianMinutes)) {
        & $add 'A run took more than three times the median (minutes)' 'WARN' $S.LongestMinutes
    }
    return $f.ToArray()
}

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    # Show the new report in Explorer (selected), so it is easy to find and send.
    # Never in -Json runs, with -NoOpen, off Windows or without a desktop session.
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

function New-AcronisBar ([int]$Percent, [int]$Width = 30) {
    $filled = [int][math]::Round($Width * [math]::Min(100, [math]::Max(0, $Percent)) / 100)
    return '[' + ('#' * $filled) + ('-' * ($Width - $filled)) + ']'
}

function Get-AcronisVerdict ($Rows) {
    if (@($Rows | Where-Object Status -eq 'FAIL').Count) { return 'PROBLEM' }
    if (@($Rows | Where-Object Status -eq 'WARN').Count) { return 'ATTENTION' }
    return 'HEALTHY'
}

function Write-AcronisScreen ($S, $Rows, $Verdict) {
    $color = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; SKIP = 'DarkGray'; INFO = 'Cyan' }
    $vcol = @{ HEALTHY = 'Green'; ATTENTION = 'Yellow'; PROBLEM = 'Red' }[$Verdict]
    $line = '+' + ('-' * 50) + '+'
    Write-Host ''
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ('  |  {0,-28}{1,18}  |' -f ('ACRONIS LOG WATCH ' + $script:Version), ("last $($S.Days) days")) -ForegroundColor Cyan
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ('  VERDICT  ') -NoNewline
    Write-Host (' {0} ' -f $Verdict) -ForegroundColor Black -BackgroundColor $vcol
    if ($null -ne $S.Rate) {
        Write-Host ''
        Write-Host ('  Success  {0} {1,3}%   {2} ok  {3} failed  {4} interrupted  {5} unconfirmed' -f
            (New-AcronisBar $S.Rate), $S.Rate, $S.Completed, $S.Failed, $S.Interrupted, $S.Unconfirmed)
    }
    Write-Host ''
    Write-Host '  Timeline (D-0 is today)      ' -NoNewline
    Write-Host '+ ok  ' -ForegroundColor Green -NoNewline
    Write-Host 'x failed  ' -ForegroundColor Red -NoNewline
    Write-Host '! interrupted  ' -ForegroundColor Yellow -NoNewline
    Write-Host '? unconfirmed' -ForegroundColor DarkGray
    foreach ($day in $S.Timeline) {
        Write-Host ('  D-{0,-3} ' -f $day.Day) -NoNewline
        if (!$day.Symbols) { Write-Host '.' -ForegroundColor DarkGray; continue }
        foreach ($ch in $day.Symbols.ToCharArray()) {
            $c = switch ($ch) { '+' { 'Green' } 'x' { 'Red' } '!' { 'Yellow' } default { 'DarkGray' } }
            Write-Host "$ch " -ForegroundColor $c -NoNewline
        }
        Write-Host ''
    }
    if ($S.Codes.Count) {
        Write-Host ''
        Write-Host '  Most frequent error codes' -ForegroundColor Cyan
        $max = [int](($S.Codes.Values | Measure-Object -Maximum).Maximum)
        foreach ($k in @($S.Codes.Keys | Sort-Object { -[int]$S.Codes[$_] }, { $_ } | Select-Object -First 5)) {
            $bar = '#' * [int][math]::Max(1, [math]::Round(20 * $S.Codes[$k] / $max))
            Write-Host ('  {0,5}  {1,-20} {2,-12} {3}' -f $S.Codes[$k], $bar, $k, (Get-AcronisCodeMeaning $k)) -ForegroundColor Yellow
        }
    }
    Write-Host ''
    foreach ($r in $Rows) {
        Write-Host ('  [{0,-4}]  {1,-58} {2,5}' -f $r.Status, $r.Check, $r.Count) -ForegroundColor $color[$r.Status]
    }
}

function Invoke-AcronisDiagnostic {
    param($LogRoot, $Days, $StaleDays, $Report, $Json, $PreflightOnly, $NoRollback, $NoOpen = $false)
    $until = Get-Date
    $rootOk = Test-Path -LiteralPath $LogRoot -PathType Container
    $state = @{ Runs = $false; Fresh = $false; Clean = $false }
    $rows = [Collections.Generic.List[object]]::new()
    $summary = $null
    $checks = @(
        @{ State = [AcronisLogState]::LogRootFound; Phase = 'Preflight'; Test = { $rootOk }.GetNewClosure() }
        @{ State = [AcronisLogState]::RunsFound; Phase = 'Post'; Test = { $state.Runs }.GetNewClosure() }
        @{ State = [AcronisLogState]::RecentSuccess; Phase = 'Post'; Test = { $state.Fresh }.GetNewClosure() }
        @{ State = [AcronisLogState]::NoFailures; Phase = 'Post'; Test = { $state.Clean }.GetNewClosure() }
    )
    $rows.Add([pscustomobject]@{ Check = 'Acronis log folder found'; Status = $(if ($rootOk) { 'PASS' } else { 'FAIL' }); Count = [int]$rootOk })
    $only = $PreflightOnly -or $WhatIfPreference
    if ($rootOk -and !$only) {
        try {
            $read = Read-AcronisRuns $LogRoot $until.AddDays(-$Days) $until
            $summary = Measure-AcronisRuns $read.Runs $Days $StaleDays
            foreach ($row in (Get-AcronisFindings $summary)) { $rows.Add($row) }
            if ($read.Skipped) { $rows.Add([pscustomobject]@{ Check = 'Logs skipped (too large or unreadable)'; Status = 'SKIP'; Count = $read.Skipped }) }
            $state.Runs = $summary.Runs -gt 0
            $state.Fresh = ($null -ne $summary.LastSuccessAge) -and ($summary.LastSuccessAge -le $StaleDays)
            $state.Clean = $state.Runs -and (($summary.Failed + $summary.Interrupted) -eq 0)
            try {
                foreach ($o in (Read-AcronisOtherLogs $LogRoot $until.AddDays(-$Days) $until)) {
                    $status = if ($o.Errors) { 'WARN' } else { 'INFO' }
                    $rows.Add([pscustomobject]@{ Check = ('Log folder {0}: {1} errors, {2} warnings' -f $o.Folder, $o.Errors, $o.Warnings); Status = $status; Count = $o.Errors + $o.Warnings })
                }
            } catch { $rows.Add([pscustomobject]@{ Check = 'Other log folders unavailable'; Status = 'SKIP'; Count = 0 }) }
        } catch {
            $rows.Add([pscustomobject]@{ Check = 'Collection incomplete'; Status = 'FAIL'; Count = 0 })
        }
    }
    $ctx = New-PCWatchContext -StateType ([AcronisLogState]) -Checks $checks
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback:$NoRollback -WhatIf:$WhatIfPreference
    $verdict = Get-AcronisVerdict $rows
    $result = [ordered]@{
        Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $ctx.ExitCode
        Mask = [long]$ctx.State; Days = $Days; Verdict = $verdict
        Summary = $null; Timeline = @(); Checks = $rows.ToArray()
    }
    if ($summary) {
        $result.Summary = [ordered]@{
            Runs = $summary.Runs; Completed = $summary.Completed; Failed = $summary.Failed
            Interrupted = $summary.Interrupted; Unconfirmed = $summary.Unconfirmed
            RatePercent = $summary.Rate; LastCompletedDaysAgo = $summary.LastSuccessAge; FailStreak = $summary.Streak
        }
        $result.Timeline = @($summary.Timeline | ForEach-Object {
            [ordered]@{ Day = $_.Day; Completed = $_.Completed; Failed = $_.Failed; Interrupted = $_.Interrupted; Unconfirmed = $_.Unconfirmed }
        })
    }
    $written = $false
    if ($Report -and !$only) {
        try {
            if (![IO.Path]::IsPathRooted($Report) -or $Report -notmatch '\.json$') { throw 'Invalid report path' }
            $stream = [IO.File]::Open($Report, 'CreateNew', 'Write', 'None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes(($result | ConvertTo-Json -Depth 6))
                $stream.Write($bytes, 0, $bytes.Length)
                $written = $true
            } finally { $stream.Dispose() }
        } catch {
            $rows.Add([pscustomobject]@{ Check = 'Cannot create report; use a new absolute .json path'; Status = 'FAIL'; Count = 0 })
            $result.Checks = $rows.ToArray()
            $result.Verdict = Get-AcronisVerdict $rows
            if (!$result.ExitCode) { $result.ExitCode = 40 }
        }
    }
    if ($Json) { $result | ConvertTo-Json -Depth 6 }
    elseif ($summary) {
        $screen = $summary | Select-Object *
        $screen | Add-Member -NotePropertyName Days -NotePropertyValue $Days
        Write-AcronisScreen $screen $rows $result.Verdict
        Write-Host ('  ----  Exit {0}  |  Mask {1}  |  {2} checks' -f $result.ExitCode, $result.Mask, $rows.Count)
        if ($written) { Write-Host "  Report: $Report"; Open-ReportFolder $Report $NoOpen }
    } else {
        foreach ($r in $rows) { Write-Host ('  [{0,-4}]  {1,-58} {2,5}' -f $r.Status, $r.Check, $r.Count) }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $result.ExitCode, $result.Mask)
    }
    $script:AcronisExit = $result.ExitCode
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-AcronisDiagnostic $LogRoot $Days $StaleDays $Report $Json $PreflightOnly $NoRollback $NoOpen
    exit $script:AcronisExit
}
