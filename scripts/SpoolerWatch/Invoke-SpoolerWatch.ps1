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

    -Install copies the script to <DataDir>, registers the event source and the scheduled task.
    -Uninstall removes the scheduled task (logs and quarantine stay).

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks (diagnosis) and change nothing.
.PARAMETER Json
    Print no coloured report; write one compact JSON object (step, exitCode, mask, states,
    errors, rollback) to stdout instead. No transcript is written in this mode.
.PARAMETER NoRollback
    On a failure keep every change made so far (for debugging) instead of undoing it.
.PARAMETER Install
    Copy this script to -DataDir, register the event log source and the scheduled task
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
    Default: %ProgramData%\SpoolerWatch.
.OUTPUTS
    Exit code: 0 all good, 10 Preflight, 20 Prepare, 30 Execute, 40 Post failed;
    +5 (25/35/45) when the rollback could not undo everything. With -Json also a JSON object.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs the PrintManagement module
    (Windows 8 / Server 2012 or later) and admin rights or SYSTEM.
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
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path $env:ProgramData 'SpoolerWatch' }
                         else { Join-Path ([IO.Path]::GetTempPath()) 'SpoolerWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Version     = '1.0.0'
$script:TaskName    = 'SpoolerWatch'
$script:EventSource = 'SpoolerWatch'
$script:SelfPath    = $PSCommandPath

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
function Test-IsWindows { $env:OS -eq 'Windows_NT' }

function Test-IsAdmin {
    if (-not (Test-IsWindows)) { return $false }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-PrintModule { [bool](Get-Command Get-PrintJob -ErrorAction SilentlyContinue) }

function Get-SpoolDir {
    if (-not (Test-IsWindows)) { return '' }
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

# The task runs the script in DataDir as SYSTEM, so only SYSTEM and Administrators may change
# anything there. Under %ProgramData% normal users may create folders and then own them, so
# owner and permissions are reset for the folder and everything in it (well-known SIDs, so
# it works on every Windows language).
function Set-DataDirLockdown ([string]$Path) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $calls = @(
        @($Path, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q'),
        @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F',
          '*S-1-5-32-545:(OI)(CI)RX', '/Q'),
        @((Join-Path $Path '*'), '/reset', '/T', '/C', '/Q')
    )
    foreach ($a in $calls) {
        $out = & icacls.exe @a 2>&1
        if ($LASTEXITCODE -ne 0 -and $a[1] -ne '/reset') { throw "icacls $($a[1]) failed: $out" }
    }
}

function Test-DataDirLocked ([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return $false }
    $acl   = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $writeBits = [System.Security.AccessControl.FileSystemRights]('WriteData, AppendData, WriteExtendedAttributes, ' +
                 'WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    $usersCanWrite = @($rules | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544' -and
        ([long]$_.FileSystemRights -band [long]$writeBits) -ne 0
    }).Count -gt 0
    $owner -eq 'S-1-5-32-544' -and $acl.AreAccessRulesProtected -and -not $usersCanWrite
}

function Send-Notification ([string]$Url, [string]$Title, [string]$Text) {
    Invoke-RestMethod -Uri $Url -Method Post -Body $Text -Headers @{ Title = $Title } -TimeoutSec 15 | Out-Null
}

function Write-SpoolerEvent ([string]$Type, [int]$Id, [string]$Text) {
    if ([System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
        [System.Diagnostics.EventLog]::WriteEntry($script:EventSource, $Text, $Type, $Id)
    }
}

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

function Test-ShouldNotify ($Last, $Current) {
    if (@($Current.repairs).Count -gt 0) { return $true }                 # every repair is news
    if ($null -eq $Last) { return $Current.exitCode -ne 0 }
    $Current.exitCode -ne $Last.exitCode                                   # failure started or ended
}

function Format-RunMessage ($Record) {
    if ($Record.exitCode -ne 0) {
        $msg = "FAILED in $($Record.step) (exit $($Record.exitCode)): $($Record.error)"
    } elseif (@($Record.repairs).Count -gt 0) {
        $msg = 'Repaired: ' + (@($Record.repairs) -join '; ')
    } else {
        $msg = 'Spooler OK'
    }
    $msg
}

# === CONFIG 2a: monitor - checks and tasks ===================================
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
    $script:Repairs           = [System.Collections.Generic.List[string]]::new()
    $script:MovedFiles        = [System.Collections.Generic.List[object]]::new()
    $script:Quarantine        = $null
    $script:CreatedQuarantine = $false
    $script:OldStartMode      = $null

    $checks = @(
        # -- Preflight: must be true, else nothing can be done --
        [pscustomobject]@{ State = [State]::RunningOnWindows; Phase = 'Preflight'
            Test = { Test-IsWindows }
            Hint = 'Not Windows - the print spooler only exists there' }
        [pscustomobject]@{ State = [State]::RunningAsAdmin; Phase = 'Preflight'
            Test = { Test-IsAdmin }
            Hint = 'Run elevated or as SYSTEM (the scheduled task does)' }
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
                Stop-Spooler
                foreach ($f in $files) {
                    $dst = Join-Path $script:Quarantine $f.Name
                    Move-Item -LiteralPath $f.FullName -Destination $dst -Force
                    $script:MovedFiles.Add([pscustomobject]@{ From = $f.FullName; To = $dst })
                }
                Start-Spooler
                $script:Repairs.Add("cleared $($stuck.Count) stuck job(s), moved $($files.Count) spool file(s) to quarantine") }
            Undo   = {
                if ($script:MovedFiles.Count -eq 0) { return }
                Stop-Spooler
                foreach ($m in $script:MovedFiles) {
                    if ((Test-Path -LiteralPath $m.To) -and -not (Test-Path -LiteralPath $m.From)) {
                        Move-Item -LiteralPath $m.To -Destination $m.From }
                }
                $script:MovedFiles.Clear()
                Start-Spooler } }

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

    $ctx = New-CheckContext -Checks $checks -Tasks $tasks
    $ctx.Repairs = $script:Repairs
    $ctx.Cfg     = $script:Cfg
    $ctx
}

# === CONFIG 2b: install / uninstall - checks and tasks ======================
function Get-CommonPreflight {
    @(
        [pscustomobject]@{ State = [State]::RunningOnWindows; Phase = 'Preflight'
            Test = { Test-IsWindows }; Hint = 'Not Windows' }
        [pscustomobject]@{ State = [State]::RunningAsAdmin; Phase = 'Preflight'
            Test = { Test-IsAdmin }; Hint = 'Start PowerShell with "Run as administrator"' }
        [pscustomobject]@{ State = [State]::ScheduledTasksAvailable; Phase = 'Preflight'
            Test = { [bool](Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue) }
            Hint = 'ScheduledTasks module missing' }
    )
}

function New-InstallContext {
    $script:InstallPath     = Join-Path $DataDir 'Invoke-SpoolerWatch.ps1'
    $script:HadOldScript    = $false
    $script:CreatedEventSrc = $false
    $script:OldTaskXml      = $null

    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                 '-File', "`"$script:InstallPath`"", '-DataDir', "`"$DataDir`"",
                 '-MaxJobAgeMinutes', $MaxJobAgeMinutes, '-ErrorGraceMinutes', $ErrorGraceMinutes,
                 '-KeepDays', $KeepDays)
    if ($NotifyUrl) { $argList += @('-NotifyUrl', "`"$NotifyUrl`"") }
    $script:TaskArgs = $argList -join ' '

    $checks = @(Get-CommonPreflight) + @(
        [pscustomobject]@{ State = [State]::TaskExists; Phase = 'Post'
            Test = { [bool](Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue) }
            Hint = 'Scheduled task not found after registering' }
        [pscustomobject]@{ State = [State]::TaskRunsCleanly; Phase = 'Post'; Optional = $true
            Test = {
                Start-ScheduledTask -TaskName $script:TaskName
                $deadline = [DateTime]::UtcNow.AddSeconds(150)
                do { Start-Sleep -Seconds 3 }
                while ((Get-ScheduledTask -TaskName $script:TaskName).State -eq 'Running' -and [DateTime]::UtcNow -lt $deadline)
                (Get-ScheduledTaskInfo -TaskName $script:TaskName).LastTaskResult -eq 0 }
            Hint = 'first run did not end with 0 - see the log in <DataDir>\logs' }
    )

    $tasks = @(
        # must come before the copy: nobody but admins/SYSTEM may change what SYSTEM runs.
        # No Undo on purpose - tighter permissions on our own folder are harmless if the
        # install fails, and the old (possibly user-owned) state must not come back.
        [pscustomobject]@{ State = [State]::DataDirLocked; Phase = 'Prepare'
            Run    = { Set-DataDirLockdown $DataDir }
            Verify = { Test-DataDirLocked $DataDir } }

        [pscustomobject]@{ State = [State]::ScriptInstalled; Phase = 'Prepare'
            Requires = [State]::DataDirLocked
            Run    = {
                New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
                $same = [IO.Path]::GetFullPath($script:SelfPath) -eq [IO.Path]::GetFullPath($script:InstallPath)
                if ($same) { return }
                if (Test-Path -LiteralPath $script:InstallPath) {
                    Copy-Item -LiteralPath $script:InstallPath -Destination "$script:InstallPath.bak" -Force
                    $script:HadOldScript = $true
                }
                Copy-Item -LiteralPath $script:SelfPath -Destination $script:InstallPath -Force }
            Verify = { Test-Path -LiteralPath $script:InstallPath -PathType Leaf }
            Undo   = {
                if ($script:HadOldScript -and (Test-Path -LiteralPath "$script:InstallPath.bak")) {
                    Move-Item -LiteralPath "$script:InstallPath.bak" -Destination $script:InstallPath -Force
                } elseif (-not $script:HadOldScript -and $script:SelfPath -ne $script:InstallPath) {
                    Remove-Item -LiteralPath $script:InstallPath -Force -ErrorAction SilentlyContinue
                } }
            Commit = { Remove-Item -LiteralPath "$script:InstallPath.bak" -Force -ErrorAction SilentlyContinue } }

        [pscustomobject]@{ State = [State]::EventSourceReady; Phase = 'Prepare'
            Run    = {
                if (-not [System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
                    [System.Diagnostics.EventLog]::CreateEventSource($script:EventSource, 'Application')
                    $script:CreatedEventSrc = $true
                } }
            Verify = { [System.Diagnostics.EventLog]::SourceExists($script:EventSource) }
            Undo   = {
                if ($script:CreatedEventSrc -and [System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
                    [System.Diagnostics.EventLog]::DeleteEventSource($script:EventSource) } } }

        [pscustomobject]@{ State = [State]::TaskRegistered; Phase = 'Execute'
            Requires = [State]'ScriptInstalled, EventSourceReady'
            Run    = {
                if (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue) {
                    $script:OldTaskXml = Export-ScheduledTask -TaskName $script:TaskName
                }
                $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $script:TaskArgs
                $atBoot    = New-ScheduledTaskTrigger -AtStartup
                $atBoot.Delay = 'PT2M'
                $repeat    = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                                -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
                $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
                                -MultipleInstances IgnoreNew -StartWhenAvailable `
                                -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
                Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger @($atBoot, $repeat) `
                    -Principal $principal -Settings $settings -Force `
                    -Description "Watches and repairs the print spooler every $IntervalMinutes min (SpoolerWatch $script:Version)" | Out-Null }
            Undo   = {
                if ($script:OldTaskXml) {
                    Register-ScheduledTask -TaskName $script:TaskName -Xml $script:OldTaskXml -User 'NT AUTHORITY\SYSTEM' -Force | Out-Null
                } else {
                    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false -ErrorAction SilentlyContinue
                } } }
    )

    New-CheckContext -Checks $checks -Tasks $tasks
}

function New-UninstallContext {
    $script:OldTaskXml = $null
    $checks = @(Get-CommonPreflight) + @(
        [pscustomobject]@{ State = [State]::TaskGone; Phase = 'Post'
            Test = { -not (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue) }
            Hint = 'Scheduled task still exists' }
    )
    $tasks = @(
        [pscustomobject]@{ State = [State]::TaskRemoved; Phase = 'Execute'
            Run  = {
                if (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue) {
                    $script:OldTaskXml = Export-ScheduledTask -TaskName $script:TaskName
                    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false
                } }
            Undo = {
                if ($script:OldTaskXml -and -not (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue)) {
                    Register-ScheduledTask -TaskName $script:TaskName -Xml $script:OldTaskXml -User 'NT AUTHORITY\SYSTEM' -Force | Out-Null
                } } }
    )
    New-CheckContext -Checks $checks -Tasks $tasks
}

# === After a monitor run: record, event log, notification, housekeeping =====
function New-RunRecord ($Ctx) {
    [ordered]@{
        timeUtc  = [DateTime]::UtcNow.ToString('o')
        host     = [string]$env:COMPUTERNAME
        version  = $script:Version
        exitCode = $Ctx.ExitCode
        step     = $Ctx.Step
        mask     = [long]$Ctx.State
        states   = $Ctx.State.ToString()
        repairs  = @($Ctx.Repairs)
        error    = if ($Ctx.Errors.ContainsKey('_step')) { $Ctx.Errors['_step'] } else { '' }
    }
}

function Invoke-Housekeeping ([string]$Root, [int]$Days) {
    $limit = [DateTime]::UtcNow.AddDays(-$Days)
    foreach ($sub in 'logs', 'quarantine') {
        $p = Join-Path $Root $sub
        if (-not (Test-Path -LiteralPath $p)) { continue }
        Get-ChildItem -LiteralPath $p -Force | Where-Object { $_.LastWriteTimeUtc -lt $limit } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Complete-MonitorRun ($Ctx) {
    $data   = $Ctx.Cfg.DataDir
    $record = New-RunRecord $Ctx
    $text   = Format-RunMessage $record
    $line   = $record | ConvertTo-Json -Compress
    try {
        $logDir = Join-Path $data 'logs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -LiteralPath (Join-Path $logDir ('status-{0:yyyy-MM-dd}.jsonl' -f [DateTime]::UtcNow)) -Value $line

        $lastPath = Join-Path $data 'last.json'
        $last = $null
        if (Test-Path -LiteralPath $lastPath) { $last = Get-Content -LiteralPath $lastPath -Raw | ConvertFrom-Json }
        # written under a temp name, then renamed, so a reader never sees half a file
        Set-Content -LiteralPath "$lastPath.tmp" -Value $line
        Move-Item -LiteralPath "$lastPath.tmp" -Destination $lastPath -Force
    } catch {
        Write-Host "  (status not written: $($_.Exception.Message))" -ForegroundColor Yellow
    }

    try {
        if ($record.exitCode -ne 0)              { Write-SpoolerEvent 'Error'   1002 $text }
        elseif (@($record.repairs).Count -gt 0)  { Write-SpoolerEvent 'Warning' 1001 $text }
    } catch { Write-Host "  (event log: $($_.Exception.Message))" -ForegroundColor Yellow }

    if ($NotifyUrl -and (Test-ShouldNotify $last $record)) {
        try   { Send-Notification $NotifyUrl "SpoolerWatch $($record.host)" $text }
        catch { Write-Host "  (notification failed: $($_.Exception.Message))" -ForegroundColor Yellow }
    }

    try { Invoke-Housekeeping $data $KeepDays } catch { Write-Host "  (housekeeping: $($_.Exception.Message))" -ForegroundColor Yellow }

    if (-not $Ctx.Json) {
        $col = if ($record.exitCode -ne 0) { 'Red' } elseif (@($record.repairs).Count) { 'Yellow' } else { 'Green' }
        Write-Host "  >> $text" -ForegroundColor $col
    }
}

function Write-Banner ([string]$Mode) {
    $bar = '+' + ('-' * 62) + '+'
    Write-Host $bar -ForegroundColor DarkCyan
    Write-Host ('| {0,-60} |' -f "SpoolerWatch $script:Version  -  print spooler guard") -ForegroundColor Cyan
    Write-Host ('| {0,-60} |' -f ('host {0}   mode {1}   {2:yyyy-MM-dd HH:mm} UTC' -f $env:COMPUTERNAME, $Mode, [DateTime]::UtcNow)) -ForegroundColor Cyan
    Write-Host $bar -ForegroundColor DarkCyan
}

# === ENGINE - copy unchanged ================================================
function New-CheckContext ([object[]]$Checks, [object[]]$Tasks) {
    @{
        State    = [State]::None
        Errors   = @{}
        Checks   = @($Checks)
        Tasks    = @($Tasks)
        Done     = [System.Collections.Generic.List[object]]::new()   # tasks that ran, for rollback/commit
        Rollback = [ordered]@{}
        Json     = $false
        Step     = 'Preflight'
        ExitCode = 0
    }
}

function Get-Field ($Obj, [string]$Name, $Default = $null) {
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { $p.Value } else { $Default }
}

function Add-State    ($Ctx, [State]$Flag) { $Ctx.State = [State]([long]$Ctx.State -bor [long]$Flag) }
function Remove-State ($Ctx, [State]$Flag) { $Ctx.State = [State]([long]$Ctx.State -band -bnot [long]$Flag) }
function Test-State   ($Ctx, [State]$Flag) { ([long]$Ctx.State -band [long]$Flag) -eq [long]$Flag }
function Get-Missing  ($Ctx, [State]$Mask) { [State]([long]$Mask -band -bnot [long]$Ctx.State) }

# Required mask of a phase: its non-optional checks and/or all its tasks
function Get-PhaseMask ($Ctx, [string]$Phase, [switch]$Checks, [switch]$Tasks) {
    [long]$m = 0
    if ($Checks) {
        foreach ($c in $Ctx.Checks) {
            if ($c.Phase -eq $Phase -and -not (Get-Field $c 'Optional' $false)) { $m = $m -bor [long]$c.State }
        }
    }
    if ($Tasks) {
        foreach ($t in $Ctx.Tasks) { if ($t.Phase -eq $Phase) { $m = $m -bor [long]$t.State } }
    }
    [State]$m
}

function Assert-State ($Ctx, [string]$What, [State]$Mask) {
    $missing = Get-Missing $Ctx $Mask
    if ([long]$missing -ne 0) {
        throw ("{0} blocked, missing: {1} (0x{2:X})" -f $What, $missing, [long]$missing)
    }
}

function Invoke-Checks ($Ctx, [string]$Phase) {
    foreach ($c in @($Ctx.Checks | Where-Object Phase -eq $Phase)) {
        $name = $c.State.ToString()
        Remove-State $Ctx $c.State
        $Ctx.Errors.Remove($name)
        try {
            if ([bool](& $c.Test | Select-Object -Last 1)) { Add-State $Ctx $c.State }
        } catch {
            $Ctx.Errors[$name] = $_.Exception.Message
        }
    }
}

function Invoke-TaskList {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx, [string]$Phase)
    foreach ($t in @($Ctx.Tasks | Where-Object Phase -eq $Phase)) {
        $name = $t.State.ToString()
        if (-not $PSCmdlet.ShouldProcess($name, "$Phase task")) { continue }
        try {
            Assert-State $Ctx "$Phase/$name" (Get-Field $t 'Requires' ([State]::None))
            $Ctx.Done.Add($t)                 # from here on it may have changed something
            & $t.Run | Out-Host
            $verify = Get-Field $t 'Verify'
            if ($verify -and -not [bool](& $verify | Select-Object -Last 1)) {
                throw "$Phase/${name}: verify failed"
            }
            Add-State $Ctx $t.State
        } catch {
            $Ctx.Errors[$name] = $_.Exception.Message
            throw                              # fail fast
        }
    }
}

function Invoke-Preflight ($Ctx) {
    $Ctx.Step  = 'Preflight'
    $Ctx.State = [State]::None
    Invoke-Checks $Ctx 'Preflight'
    Assert-State $Ctx 'Preflight' (Get-PhaseMask $Ctx 'Preflight' -Checks)
}

function Invoke-Prepare {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx)
    $Ctx.Step = 'Prepare'
    Invoke-TaskList $Ctx 'Prepare'
    if ($WhatIfPreference) { return }
    Invoke-Checks $Ctx 'Prepare'
    Assert-State $Ctx 'Prepare' (Get-PhaseMask $Ctx 'Prepare' -Checks -Tasks)
}

function Invoke-Execute {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx)
    $Ctx.Step = 'Execute'
    $failure = $null
    try { Invoke-TaskList $Ctx 'Execute' } catch { $failure = $_ }
    if ($WhatIfPreference) { return }
    $Ctx.Step = 'Post'
    Invoke-Checks $Ctx 'Post'                     # always, also after a failed task
    if ($failure) { $Ctx.Step = 'Execute'; throw $failure }
    Assert-State $Ctx 'Post' (Get-PhaseMask $Ctx 'Post' -Checks)
}

function Write-StateReport ($Ctx, [string]$Title, [string[]]$Phases) {
    if ($Ctx.Json) { return }
    Write-Host ("`n=== {0,-9} mask=0x{1:X4} ===" -f $Title, [long]$Ctx.State) -ForegroundColor Cyan
    foreach ($phase in $Phases) {
        $items = @($Ctx.Tasks | Where-Object Phase -eq $phase) + @($Ctx.Checks | Where-Object Phase -eq $phase)
        foreach ($i in $items) {
            $name   = $i.State.ToString()
            $isTask = [bool]$i.PSObject.Properties['Run']
            $kind   = if ($isTask) { 'task ' } else { 'check' }
            if (Test-State $Ctx $i.State)              { $tag = '[ OK ]'; $col = 'Green';    $msg = '' }
            elseif ($Ctx.Errors.ContainsKey($name))    { $tag = '[ERR ]'; $col = 'Red';      $msg = $Ctx.Errors[$name] }
            elseif ($isTask)                           { $tag = '[ -- ]'; $col = 'DarkGray'; $msg = 'not run' }
            elseif (Get-Field $i 'Optional' $false)    { $tag = '[WARN]'; $col = 'Yellow';   $msg = Get-Field $i 'Hint' '' }
            else                                       { $tag = '[FAIL]'; $col = 'Red';      $msg = Get-Field $i 'Hint' '' }
            Write-Host ("  {0} {1} {2,-20} {3}" -f $tag, $kind, $name, $msg) -ForegroundColor $col
        }
    }
}

function Invoke-Rollback ($Ctx) {
    $complete = $true
    for ($i = $Ctx.Done.Count - 1; $i -ge 0; $i--) {      # newest first
        $t    = $Ctx.Done[$i]
        $name = $t.State.ToString()
        $undo = Get-Field $t 'Undo'
        if (-not $undo) { $Ctx.Rollback[$name] = 'KEEP'; continue }
        try {
            & $undo | Out-Host
            Remove-State $Ctx $t.State
            $Ctx.Rollback[$name] = 'UNDONE'
        } catch {
            $Ctx.Rollback[$name] = "FAILED: $($_.Exception.Message)"
            $complete = $false                              # keep rolling back the rest
        }
    }
    $Ctx.Done.Clear()
    $complete
}

function Invoke-Commit ($Ctx) {
    foreach ($t in $Ctx.Done) {
        $commit = Get-Field $t 'Commit'
        if (-not $commit) { continue }
        try   { & $commit | Out-Host }
        catch { $Ctx.Errors["$($t.State)/commit"] = $_.Exception.Message }   # backup stays, result is fine
    }
    $Ctx.Done.Clear()
}

function Write-RollbackReport ($Ctx) {
    if ($Ctx.Json -or $Ctx.Rollback.Count -eq 0) { return }
    Write-Host ("`n=== Rollback  mask=0x{0:X4} ===" -f [long]$Ctx.State) -ForegroundColor Magenta
    foreach ($r in $Ctx.Rollback.GetEnumerator()) {
        switch -Wildcard ($r.Value) {
            'UNDONE'  { Write-Host ("  [UNDO] task  {0,-20} reverted" -f $r.Key) -ForegroundColor Green }
            'KEEP'    { Write-Host ("  [KEEP] task  {0,-20} no Undo, change stays" -f $r.Key) -ForegroundColor Yellow }
            'FAILED*' { Write-Host ("  [ERR ] task  {0,-20} {1}" -f $r.Key, $r.Value) -ForegroundColor Red }
        }
    }
}

function Invoke-Main {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx, [switch]$PreflightOnly, [switch]$NoRollback)
    try {
        try { Invoke-Preflight $Ctx } finally { Write-StateReport $Ctx 'Preflight' @('Preflight') }
        if ($PreflightOnly) { return }
        try { Invoke-Prepare $Ctx }   finally { Write-StateReport $Ctx 'Prepare' @('Prepare') }
        try { Invoke-Execute $Ctx }   finally { Write-StateReport $Ctx 'Execute' @('Execute', 'Post') }
        if ($WhatIfPreference) { return }
        Invoke-Commit $Ctx
        if (-not $Ctx.Json) { Write-Host "`n  ALL GREEN" -ForegroundColor Green }
    } catch {
        $Ctx.ExitCode = @{ Preflight = 10; Prepare = 20; Execute = 30; Post = 40 }[$Ctx.Step]
        $Ctx.Errors['_step'] = $_.Exception.Message
        if (-not $Ctx.Json) { Write-Host ("`n  {0} FAILED: {1}" -f $Ctx.Step, $_.Exception.Message) -ForegroundColor Red }
        if ($Ctx.Done.Count -gt 0 -and -not $NoRollback -and -not $WhatIfPreference) {
            if (-not (Invoke-Rollback $Ctx)) { $Ctx.ExitCode += 5 }
            Write-RollbackReport $Ctx
        }
    } finally {
        if ($Ctx.Json) {
            [pscustomobject]@{
                step     = $Ctx.Step
                exitCode = $Ctx.ExitCode
                mask     = [long]$Ctx.State
                states   = $Ctx.State.ToString()
                errors   = $Ctx.Errors
                rollback = $Ctx.Rollback
            } | ConvertTo-Json -Compress
        }
    }
}

# Dot-sourcing (tests) only loads the functions; running the file executes.
if ($MyInvocation.InvocationName -ne '.') {
    $mode = if ($Install) { 'Install' } elseif ($Uninstall) { 'Uninstall' } else { 'Monitor' }
    $transcript = $false
    if (-not $Json) {
        try {
            $logDir = Join-Path $DataDir 'logs'
            New-Item -ItemType Directory -Path $logDir -Force | Out-Null
            Start-Transcript -Path (Join-Path $logDir ('{0:yyyy-MM-dd}.log' -f [DateTime]::UtcNow)) -Append | Out-Null
            $transcript = $true
        } catch {
            Write-Host "  (no log file: $($_.Exception.Message))" -ForegroundColor Yellow
        }
        Write-Banner $mode
    }

    $ctx = switch ($mode) {
        'Install'   { New-InstallContext }
        'Uninstall' { New-UninstallContext }
        default     { New-ScriptContext }
    }
    $ctx.Json = $Json.IsPresent
    try {
        Invoke-Main $ctx -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback
        if ($mode -eq 'Monitor' -and -not $PreflightOnly -and -not $WhatIfPreference) { Complete-MonitorRun $ctx }
    } finally {
        if ($transcript) { Stop-Transcript | Out-Null }
    }
    exit $ctx.ExitCode
}
