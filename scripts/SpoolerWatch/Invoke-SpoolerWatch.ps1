#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches the Windows print spooler, repairs it when needed and reports what it did.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    Monitor mode (default), meant to run every few minutes as a scheduled task (SYSTEM):
      Preflight  diagnose: Windows, admin, PrintManagement, spooler service, spool folder;
                 optional (warn only): start type, running, responding, stuck jobs
      Prepare    create this run's quarantine folder for spool files
      Execute    start type -> Automatic, move stuck spool files to quarantine, restart a
                 stopped or hung spooler (each task does nothing when all is fine)
      Post       spooler running + responding, no stuck jobs, no stale spool files, Automatic
    Every run appends one JSON line to <DataDir>\logs\status-<date>.jsonl and writes a
    transcript. Repairs and failures go to the Application event log (source SpoolerWatch)
    and, with -NotifyUrl, as a POST (e.g. https://ntfy.sh/<topic>) - failures only when the
    result changed since the last run, so a broken printer doesn't send a message every 10 min.

    -Install copies the script and the PCWatch.Core module to <DataDir>, registers the event
    source and the scheduled task. -Uninstall removes the scheduled task (logs and quarantine stay).

    The engine, reports, status files, event log, notifications and the installer live in the
    shared module PCWatch.Core (modules\PCWatch.Core in the repository, <DataDir>\modules\PCWatch.Core
    when installed); this script only holds its states, checks and tasks.

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks (diagnosis) and change nothing.
.PARAMETER Json
    Print no coloured report; write one compact JSON object (step, exitCode, mask, states,
    errors, rollback) to stdout instead. No transcript is written in this mode.
.PARAMETER NoRollback
    On a failure keep every change made so far (for debugging) instead of undoing it.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the scheduled task
    "SpoolerWatch" (runs as SYSTEM at startup and every -IntervalMinutes). Needs admin rights.
    The monitor settings given together with -Install are stored in the task's arguments.
.PARAMETER Uninstall
    Remove the scheduled task. Logs, quarantine and the event log source stay.
.PARAMETER IntervalMinutes
    Install only: how often the scheduled task runs. Default 10.
.PARAMETER MaxJobAgeMinutes
    A print job (or a spool file) older than this counts as stuck. Default 60. Keep it high
    enough that a job for a printer that is simply switched off isn't thrown away too early.
.PARAMETER ErrorGraceMinutes
    A job whose status contains Error, Deleting or Blocked counts as stuck after this many
    minutes, even if it is younger than -MaxJobAgeMinutes. Default 5.
.PARAMETER KeepDays
    Logs and quarantine folders older than this are deleted after each monitor run. Default 30.
.PARAMETER NotifyUrl
    Optional URL that gets an HTTP POST with a one-line text on repairs and on changes between
    OK and failed (e.g. an ntfy topic URL). The URL is stored in the scheduled task and in the
    logs' command line - treat it like a password and never commit it.
.PARAMETER DataDir
    Folder for the installed script, logs, status files and quarantine.
    Default: %ProgramData%\PCWatch\SpoolerWatch.
.OUTPUTS
    Exit code: 0 all good, 10 Preflight, 20 Prepare, 30 Execute, 40 Post failed;
    +5 (25/35/45) when the rollback could not undo everything. With -Json also a JSON object.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs the PrintManagement module
    (Windows 8 / Server 2012 or later), admin rights or SYSTEM, and the PCWatch.Core module.
.EXAMPLE
    ./Invoke-SpoolerWatch.ps1 -PreflightOnly        # diagnose only, change nothing
    ./Invoke-SpoolerWatch.ps1 -WhatIf               # show which repair tasks would run
    ./Invoke-SpoolerWatch.ps1                       # diagnose + repair once
    ./Invoke-SpoolerWatch.ps1 -Install -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-SpoolerWatch.ps1 -Uninstall
    ./Invoke-SpoolerWatch.ps1 -Json                 # machine-readable result on stdout
    ./Invoke-SpoolerWatch.ps1 -NoRollback           # on failure keep all changes for debugging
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
    [ValidateRange(1, 1440)][int]$IntervalMinutes   = 10,   # scheduled task repetition
    [ValidateRange(5, 10080)][int]$MaxJobAgeMinutes = 60,   # older jobs/spool files count as stuck
    [ValidateRange(1, 1440)][int]$ErrorGraceMinutes = 5,    # jobs in Error/Deleting/Blocked longer than this are stuck
    [ValidateRange(1, 365)][int]$KeepDays           = 30,   # logs and quarantine are pruned after this
    [string]$NotifyUrl = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'SpoolerWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'SpoolerWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'SpoolerWatch'
$script:Version = '1.1.1'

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
    RunningOnWindows        = 1          # 0x0000001
    RunningAsAdmin          = 2          # 0x0000002
    # Preflight checks (monitor)
    PrintModuleAvailable    = 4          # 0x0000004
    SpoolerServiceFound     = 8          # 0x0000008
    SpoolDirFound           = 16         # 0x0000010
    StartTypeWasAuto        = 32         # 0x0000020  (optional, diagnosis)
    SpoolerWasRunning       = 64         # 0x0000040  (optional, diagnosis)
    SpoolerResponded        = 128        # 0x0000080  (optional, diagnosis)
    NoStuckJobsFound        = 256        # 0x0000100  (optional, diagnosis)
    # Prepare (monitor)
    QuarantineReady         = 512        # 0x0000200  task
    QuarantineWritable      = 1024       # 0x0000400  check
    # Execute (monitor)
    StartTypeAuto           = 2048       # 0x0000800  task
    StuckJobsCleared        = 4096       # 0x0001000  task
    SpoolerHealthy          = 8192       # 0x0002000  task
    # Post (monitor)
    SpoolerIsRunning        = 16384      # 0x0004000
    SpoolerResponds         = 32768      # 0x0008000
    NoStuckJobs             = 65536      # 0x0010000
    NoStaleSpoolFiles       = 131072     # 0x0020000
    StartTypeIsAuto         = 262144     # 0x0040000
    # Install
    ScheduledTasksAvailable = 524288     # 0x0080000  preflight check
    ScriptInstalled         = 1048576    # 0x0100000  prepare task
    EventSourceReady        = 2097152    # 0x0200000  prepare task
    TaskRegistered          = 4194304    # 0x0400000  execute task
    TaskExists              = 8388608    # 0x0800000  post check
    TaskRunsCleanly         = 16777216   # 0x1000000  post check (optional)
    # Uninstall
    TaskRemoved             = 33554432   # 0x2000000  execute task
    TaskGone                = 67108864   # 0x4000000  post check
    # Install (appended)
    DataDirLocked           = 134217728  # 0x8000000  prepare task
}

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log, notification and scheduled task are in PCWatch.Core)
function Test-PrintModule { [bool](Get-Command Get-PrintJob -ErrorAction SilentlyContinue) }

function Get-SpoolDir {
    if (-not (Test-PCWatchWindows)) { return '' }
    $dir = $null
    try {
        $dir = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' `
                -Name DefaultSpoolDirectory -ErrorAction Stop).DefaultSpoolDirectory
    } catch { $dir = $null }
    if (-not $dir) { $dir = Join-Path $env:SystemRoot 'System32\spool\PRINTERS' }
    $dir
}

function Get-SpoolerInfo {
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler'" -ErrorAction SilentlyContinue
    if (-not $svc) { return [pscustomobject]@{ Exists = $false; State = 'Missing'; StartMode = 'Missing' } }
    [pscustomobject]@{ Exists = $true; State = [string]$svc.State; StartMode = [string]$svc.StartMode }
}

# A hung spooler blocks Get-Printer/Get-PrintJob forever, so they run in a job with a timeout.
function Invoke-WithTimeout ([scriptblock]$ScriptBlock, [int]$Seconds = 20, [object[]]$ArgumentList = @()) {
    $job = Start-Job -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
    try {
        if (-not (Wait-Job -Job $job -Timeout $Seconds)) { throw "timed out after $Seconds s (spooler hung?)" }
        Receive-Job -Job $job -ErrorAction Stop
    } finally {
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}

function Test-SpoolerResponds {
    try { $null = Invoke-WithTimeout { Get-Printer -ErrorAction Stop | Measure-Object } 20; $true }
    catch { $false }
}

# Raw job list: Printer, Id, Status (string), AgeMinutes, Document. Throws on timeout.
function Get-RawPrintJobs {
    @(Invoke-WithTimeout -Seconds 30 -ScriptBlock {
        $now = Get-Date
        foreach ($p in @(Get-Printer -ErrorAction Stop)) {
            foreach ($j in @(Get-PrintJob -PrinterName $p.Name -ErrorAction SilentlyContinue)) {
                [pscustomobject]@{
                    Printer    = [string]$p.Name
                    Id         = [int]$j.Id
                    Status     = [string]$j.JobStatus
                    AgeMinutes = [int]($now - $j.SubmittedTime).TotalMinutes
                    Document   = [string]$j.DocumentName
                }
            }
        }
    })
}

function Get-SpoolFiles ([string]$Dir) {
    @(Get-ChildItem -LiteralPath $Dir -File -Force -ErrorAction Stop |
        Where-Object { $_.Extension -in '.SPL', '.SHD' })
}

function Stop-Spooler {
    try {
        Stop-Service -Name Spooler -Force -ErrorAction Stop
        (Get-Service -Name Spooler).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    } catch {
        # hung spooler: kill it and the filter pipeline host that often holds the files
        Get-Process -Name spoolsv, printfilterpipelinesvc -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Seconds 2
    }
}

function Start-Spooler {
    Start-Service -Name Spooler -ErrorAction Stop
    (Get-Service -Name Spooler).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
}

function Restart-Spooler { Stop-Spooler; Start-Spooler }

function Set-SpoolerStartMode ([ValidateSet('Automatic', 'Manual', 'Disabled')][string]$Mode) {
    Set-Service -Name Spooler -StartupType $Mode -ErrorAction Stop
}

# === Pure logic (no I/O) ====================================================
# === Pure logic (no I/O) ====================================================
function ConvertTo-StartupType ([string]$CimStartMode) {
    switch ($CimStartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Disabled' } }
}

# Jobs that count as stuck: too old, or in an error-like state for longer than the grace time.
function Select-StuckJobs ([object[]]$Jobs, [int]$MaxAgeMinutes, [int]$GraceMinutes) {
    @($Jobs | Where-Object { $null -ne $_ } | Where-Object {
        $_.AgeMinutes -ge $MaxAgeMinutes -or
        ($_.Status -match 'Error|Deleting|Blocked' -and $_.AgeMinutes -ge $GraceMinutes)
    })
}

# Spool files of stuck jobs (00012.SPL, 00012.SHD, FP00012.SPL ...) plus orphans older than the cutoff.
function Select-SpoolFiles ([object[]]$Files, [int[]]$StuckIds, [datetime]$CutoffUtc) {
    @($Files | Where-Object { $null -ne $_ } | Where-Object {
        $base = [IO.Path]::GetFileNameWithoutExtension($_.Name)
        $hit  = $false
        foreach ($id in $StuckIds) { if ($base -match "^(FP)?0*$id$") { $hit = $true; break } }
        $hit -or $_.LastWriteTimeUtc -lt $CutoffUtc
    })
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$MaxAge, [int]$Grace, [int]$Keep, [string]$Url) {
    $a = @('-MaxJobAgeMinutes', $MaxAge, '-ErrorGraceMinutes', $Grace, '-KeepDays', $Keep)
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext (
    [string]$Data     = $DataDir,
    [int]$MaxAge      = $MaxJobAgeMinutes,
    [int]$Grace       = $ErrorGraceMinutes
) {
    $script:Cfg = @{
        DataDir  = $Data
        SpoolDir = Get-SpoolDir
        MaxAge   = $MaxAge
        Grace    = $Grace
    }
    $script:MovedFiles        = [System.Collections.Generic.List[object]]::new()
    $script:SpoolerTouched    = $false     # Run stopped the service (or may have)
    $script:SpoolerWasRunning = $false     # service state before the repair
    $script:Quarantine        = $null
    $script:CreatedQuarantine = $false
    $script:OldStartMode      = $null

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        # -- Preflight: must be true, else nothing can be done --
        [pscustomobject]@{ State = [State]::PrintModuleAvailable; Phase = 'Preflight'
            Test = { Test-PrintModule }
            Hint = 'PrintManagement module (Get-PrintJob) missing - needs Windows 8 / Server 2012 or later' }
        [pscustomobject]@{ State = [State]::SpoolerServiceFound; Phase = 'Preflight'
            Test = { (Get-SpoolerInfo).Exists }
            Hint = 'Service "Spooler" not found' }
        [pscustomobject]@{ State = [State]::SpoolDirFound; Phase = 'Preflight'
            Test = { [bool]$script:Cfg.SpoolDir -and (Test-Path -LiteralPath $script:Cfg.SpoolDir -PathType Container) }
            Hint = 'Spool folder (DefaultSpoolDirectory) not found' }

        # -- Preflight diagnosis: only warns, the Execute tasks repair it --
        [pscustomobject]@{ State = [State]::StartTypeWasAuto; Phase = 'Preflight'; Optional = $true
            Test = { (Get-SpoolerInfo).StartMode -eq 'Auto' }
            Hint = 'start type is not Automatic - will be fixed' }
        [pscustomobject]@{ State = [State]::SpoolerWasRunning; Phase = 'Preflight'; Optional = $true
            Test = { (Get-SpoolerInfo).State -eq 'Running' }
            Hint = 'spooler not running - will be started' }
        [pscustomobject]@{ State = [State]::SpoolerResponded; Phase = 'Preflight'; Optional = $true
            Test = { Test-SpoolerResponds }
            Hint = 'spooler does not answer within 20 s - will be restarted' }
        [pscustomobject]@{ State = [State]::NoStuckJobsFound; Phase = 'Preflight'; Optional = $true
            Test = { @(Select-StuckJobs (Get-RawPrintJobs) $script:Cfg.MaxAge $script:Cfg.Grace).Count -eq 0 }
            Hint = 'stuck print jobs - will be moved to quarantine' }

        # -- Prepare check --
        [pscustomobject]@{ State = [State]::QuarantineWritable; Phase = 'Prepare'
            Test = {
                $probe = Join-Path $script:Quarantine ".probe-$PID"
                try   { [IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force; $true }
                catch { $false } }
            Hint = 'No write access to the quarantine folder' }

        # -- Post: is the spooler really fine now? --
        [pscustomobject]@{ State = [State]::SpoolerIsRunning; Phase = 'Post'
            Test = { (Get-SpoolerInfo).State -eq 'Running' }
            Hint = 'Spooler is still not running' }
        [pscustomobject]@{ State = [State]::SpoolerResponds; Phase = 'Post'
            Test = { Test-SpoolerResponds }
            Hint = 'Spooler is still not answering' }
        [pscustomobject]@{ State = [State]::NoStuckJobs; Phase = 'Post'
            Test = { @(Select-StuckJobs (Get-RawPrintJobs) $script:Cfg.MaxAge $script:Cfg.Grace).Count -eq 0 }
            Hint = 'Stuck jobs are still in the queue' }
        [pscustomobject]@{ State = [State]::NoStaleSpoolFiles; Phase = 'Post'
            Test = {
                $cutoff = [DateTime]::UtcNow.AddMinutes(-$script:Cfg.MaxAge)
                @(Select-SpoolFiles (Get-SpoolFiles $script:Cfg.SpoolDir) @() $cutoff).Count -eq 0 }
            Hint = 'Old spool files are still in the spool folder' }
        [pscustomobject]@{ State = [State]::StartTypeIsAuto; Phase = 'Post'
            Test = { (Get-SpoolerInfo).StartMode -eq 'Auto' }
            Hint = 'Start type is still not Automatic' }
    )

    $tasks = @(
        # -- Prepare: a quarantine folder for this run --
        [pscustomobject]@{ State = [State]::QuarantineReady; Phase = 'Prepare'
            Run    = {
                $root = Join-Path $script:Cfg.DataDir 'quarantine'
                $script:Quarantine        = Join-Path $root ('{0:yyyyMMdd-HHmmss}' -f [DateTime]::UtcNow)
                $script:CreatedQuarantine = -not (Test-Path -LiteralPath $script:Quarantine)
                New-Item -ItemType Directory -Path $script:Quarantine -Force | Out-Null }
            Verify = { Test-Path -LiteralPath $script:Quarantine -PathType Container }
            Undo   = {
                if ($script:CreatedQuarantine -and (Test-Path -LiteralPath $script:Quarantine) -and
                    -not (Get-ChildItem -LiteralPath $script:Quarantine -Force)) {
                    Remove-Item -LiteralPath $script:Quarantine -Force } }
            # an empty folder is noise; a filled one stays until housekeeping prunes it after -KeepDays
            Commit = {
                if ((Test-Path -LiteralPath $script:Quarantine) -and -not (Get-ChildItem -LiteralPath $script:Quarantine -Force)) {
                    Remove-Item -LiteralPath $script:Quarantine -Force } } }

        # -- Execute: repairs, each a no-op when nothing is wrong --
        [pscustomobject]@{ State = [State]::StartTypeAuto; Phase = 'Execute'
            Requires = [State]::SpoolerServiceFound
            Run    = {
                $script:OldStartMode = (Get-SpoolerInfo).StartMode
                if ($script:OldStartMode -ne 'Auto') {
                    Set-SpoolerStartMode 'Automatic'
                    $script:Repairs.Add("start type $($script:OldStartMode) -> Automatic")
                } }
            Verify = { (Get-SpoolerInfo).StartMode -eq 'Auto' }
            Undo   = {
                if ($script:OldStartMode -and $script:OldStartMode -ne 'Auto') {
                    Set-SpoolerStartMode (ConvertTo-StartupType $script:OldStartMode) } } }

        # delete = move to quarantine; Undo moves the files back
        [pscustomobject]@{ State = [State]::StuckJobsCleared; Phase = 'Execute'
            Requires = [State]'SpoolDirFound, QuarantineWritable, StartTypeAuto'
            Run    = {
                $stuck = @()
                try   { $stuck = @(Select-StuckJobs (Get-RawPrintJobs) $script:Cfg.MaxAge $script:Cfg.Grace) }
                catch { Write-Host "    job list not readable ($($_.Exception.Message)), using file age only" -ForegroundColor Yellow }
                $ids    = [int[]]@($stuck | ForEach-Object { $_.Id })
                $cutoff = [DateTime]::UtcNow.AddMinutes(-$script:Cfg.MaxAge)
                $files  = @(Select-SpoolFiles (Get-SpoolFiles $script:Cfg.SpoolDir) $ids $cutoff)
                if ($files.Count -eq 0) { return }
                foreach ($j in $stuck) {
                    Write-Host ("    stuck: {0} #{1} '{2}' {3} min {4}" -f $j.Printer, $j.Id, $j.Document, $j.AgeMinutes, $j.Status) -ForegroundColor Yellow
                }
                # remember the service state first: Undo puts it back whatever happened to the files
                $script:SpoolerWasRunning = ((Get-SpoolerInfo).State -eq 'Running')
                $script:SpoolerTouched    = $true
                Stop-Spooler
                foreach ($f in $files) {
                    $dst = Join-Path $script:Quarantine $f.Name
                    Move-Item -LiteralPath $f.FullName -Destination $dst -Force
                    $script:MovedFiles.Add([pscustomobject]@{ From = $f.FullName; To = $dst })
                }
                Start-Spooler
                $script:Repairs.Add("cleared $($stuck.Count) stuck job(s), moved $($files.Count) spool file(s) to quarantine") }
            # Undo restores the files that were moved (also when the first move failed and the list is
            # empty) and then the service state it found. A step that fails does not stop the next
            # one; the errors are thrown at the end so the rollback is reported as incomplete.
            Undo   = {
                if (-not $script:SpoolerTouched -and $script:MovedFiles.Count -eq 0) { return }
                $failed = [System.Collections.Generic.List[string]]::new()
                if ($script:MovedFiles.Count -gt 0) {
                    try { Stop-Spooler } catch { $failed.Add("stop spooler: $($_.Exception.Message)") }
                    foreach ($m in @($script:MovedFiles)) {
                        try {
                            if ((Test-Path -LiteralPath $m.To) -and -not (Test-Path -LiteralPath $m.From)) {
                                Move-Item -LiteralPath $m.To -Destination $m.From -ErrorAction Stop }
                            [void]$script:MovedFiles.Remove($m)
                        } catch { $failed.Add("restore $([IO.Path]::GetFileName($m.From)): $($_.Exception.Message)") }
                    }
                }
                try {
                    $running = ((Get-SpoolerInfo).State -eq 'Running')
                    if ($script:SpoolerWasRunning -and -not $running) { Start-Spooler }
                    elseif (-not $script:SpoolerWasRunning -and $running) { Stop-Spooler }
                } catch { $failed.Add("restore spooler state: $($_.Exception.Message)") }
                $script:SpoolerTouched = $false
                if ($failed.Count -gt 0) { throw ($failed -join '; ') } } }

        # starting a stopped spooler can't sensibly be undone -> no Undo, runs last
        [pscustomobject]@{ State = [State]::SpoolerHealthy; Phase = 'Execute'
            Requires = [State]::StartTypeAuto
            Run    = {
                $info = Get-SpoolerInfo
                if ($info.State -eq 'Running' -and (Test-SpoolerResponds)) { return }
                $why = if ($info.State -eq 'Running') { 'not responding' } else { $info.State }
                Restart-Spooler
                $script:Repairs.Add("spooler restarted ($why)") }
            Verify = { (Get-SpoolerInfo).State -eq 'Running' -and (Test-SpoolerResponds) } }
    )

    $ctx = New-PCWatchContext -StateType ([State]) -Checks $checks -Tasks $tasks
    $ctx.Cfg = $script:Cfg
    $script:Repairs = $ctx.Repairs      # the task blocks add to it; the run record reads it
    $ctx
}

# Dot-sourcing (tests) only loads the functions; running the file executes.
if ($MyInvocation.InvocationName -ne '.') {
    $mode = if ($Install) { 'Install' } elseif ($Uninstall) { 'Uninstall' } else { 'Monitor' }
    $ctx = switch ($mode) {
        'Install' {
            New-PCWatchInstallContext -StateType ([State]) -Name $script:Name -Version $script:Version `
                -ScriptPath $PSCommandPath -DataDir $DataDir -IntervalMinutes $IntervalMinutes `
                -ScriptArguments (Get-TaskArguments $MaxJobAgeMinutes $ErrorGraceMinutes $KeepDays $NotifyUrl) `
                -Description "Watches and repairs the print spooler every $IntervalMinutes min (SpoolerWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'print spooler guard' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Spooler OK' `
        -HousekeepFolders @('logs', 'quarantine') `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
