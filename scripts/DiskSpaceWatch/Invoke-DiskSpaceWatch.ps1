#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches the free space on the local drives of this PC: drives that are (almost) full, drives
    that fill up within days, and what takes the space on the system drive.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    By default DiskSpaceWatch only diagnoses and reports. With -EnableCleanup it also does what Disk
    Cleanup and Storage Sense do by themselves, and only when the system drive is low on space.
    Everything else is reported as a finding:

      Preflight  Windows, admin, at least one local fixed drive
      Execute    SpaceFreed      - when the system drive is low: temporary files older than 7 days
                                   (Windows, SYSTEM and every user profile) and the Delivery
                                   Optimization cache are deleted; counted only when space was
                                   freed (no Undo; only with -EnableCleanup, never with -NoRepair)
                 StatusCollected - read-only: free space of every local fixed drive, the trend of
                                   the last 7 days (kept in <DataDir>\history.json), the known
                                   space users of a low system drive -> findings

    Findings go to the Application event log (source DiskSpaceWatch, ID 1003) on every run and,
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
    On a failure keep every change (for debugging).
.PARAMETER EnableCleanup
    Allow the permanent cleanup when the system drive is low: temporary files older than 7 days and
    the Delivery Optimization cache are deleted and can not be restored. Without this switch (the
    default since 2.0.0) nothing is deleted. -Install stores the switch in the scheduled task; a
    task registered by an older version keeps deleting until it is installed again.
.PARAMETER NoRepair
    Delete nothing, even with -EnableCleanup (-NoRepair wins). The trend file in -DataDir is still
    written.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "DiskSpaceWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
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
.PARAMETER MinFreeGB
    A drive is low when it has less than this many GB free. Default 10.
.PARAMETER MinFreePercent
    A drive is also low when less than this share of it is free. Default 5.
.PARAMETER SystemMinFreeGB
    The system drive is low when it has less than this many GB free (the larger of this and
    -MinFreeGB counts). Default 20 - Windows feature updates need about that much.
.PARAMETER FullWithinDays
    A drive whose free space shrinks so fast that it is full within this many days is reported.
    Default 7.
.PARAMETER ExcludeDrives
    Drive letters that are not watched, e.g. D:,E: (a backup drive that is meant to be full).
.PARAMETER DataDir
    Folder for the installed script, logs, status files and the trend file.
    Default: %ProgramData%\PCWatch\DiskSpaceWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM and the
    PCWatch.Core module.
.EXAMPLE
    ./Invoke-DiskSpaceWatch.ps1 -PreflightOnly                 # only the Preflight checks
    ./Invoke-DiskSpaceWatch.ps1                                # full report, delete nothing (default)
    ./Invoke-DiskSpaceWatch.ps1 -EnableCleanup                 # also clean up when the system drive is low
    ./Invoke-DiskSpaceWatch.ps1 -Install -ExcludeDrives E: -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-DiskSpaceWatch.ps1 -Install -EnableCleanup -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-DiskSpaceWatch.ps1 -Uninstall
    ./Invoke-DiskSpaceWatch.ps1 -Json                          # machine-readable result on stdout
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions and task script blocks, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$EnableCleanup,
    [switch]$NoRepair,
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateRange(15, 1440)][int]$IntervalMinutes = 60,
    [ValidateRange(1, 365)][int]$KeepDays          = 30,
    [string]$NotifyUrl = '',
    [ValidateRange(1, 10000)][int]$MinFreeGB       = 10,
    [ValidateRange(1, 50)][int]$MinFreePercent     = 5,
    [ValidateRange(1, 10000)][int]$SystemMinFreeGB = 20,
    [ValidateRange(1, 90)][int]$FullWithinDays     = 7,
    [string[]]$ExcludeDrives = @(),
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'DiskSpaceWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'DiskSpaceWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'DiskSpaceWatch'
$script:Version = '2.0.0'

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
    DrivesFound             = 4          # 0x0004
    # Execute (monitor)
    SpaceFreed              = 8          # 0x0008  task (repair)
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

$script:GB = [long]1073741824

# Temporary files older than this many days are deleted by the repair (Disk Cleanup and
# Storage Sense use the same limit).
$script:TempDays = 7

# The trend uses the samples of the last $RateDays days; samples older than $HistoryDays are
# dropped from the trend file.
$script:RateDays    = 7
$script:HistoryDays = 14

# The trend counts only when the drive lost at least this much over at least a day, so small
# ups and downs of an almost full drive are no finding.
$script:MinRateLossBytes = $script:GB
$script:MinRateSpanHours = 24

# Known space users of a low system drive are named when they hold more than this.
$script:MinUserBytes = $script:GB

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log writing, notification and scheduled task are in PCWatch.Core)

function Get-UtcNow { [DateTime]::UtcNow }

# Windows paths are joined by hand: Join-Path checks that the drive exists, which fails for
# C:\... when the tests run on Linux.
function Join-WinPath ([string]$Parent, [string]$Child) { $Parent.TrimEnd('\', '/') + '\' + $Child.TrimStart('\', '/') }

function Get-SystemDriveName {
    if ($env:SystemDrive) { ([string]$env:SystemDrive).ToUpperInvariant() } else { 'C:' }
}

function Get-WindowsFolder {
    if ($env:windir) { [string]$env:windir } else { Join-WinPath (Get-SystemDriveName) 'Windows' }
}

# Local fixed drives (DriveType 3): Name (C:), Label, FileSystem, Serial, Size, Free (bytes).
function Get-LocalDrives {
    @(foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
        [pscustomobject]@{
            Name       = ([string]$d.DeviceID).ToUpperInvariant()
            Label      = [string]$d.VolumeName
            FileSystem = [string]$d.FileSystem
            Serial     = [string]$d.VolumeSerialNumber
            Size       = [long]$d.Size
            Free       = [long]$d.FreeSpace
        }
    })
}

# Size in bytes of a file or of everything below a folder (hidden and system files too);
# 0 when it does not exist. Files that can not be read are left out.
function Get-PathSize ([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return [long]0 }
    if (-not $item.PSIsContainer) { return [long]$item.Length }
    [long]$sum = 0
    foreach ($f in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue)) { $sum += $f.Length }
    $sum
}

# The Temp folder of every user profile under <system drive>\Users.
function Get-UserTempFolders {
    $users = Join-WinPath (Get-SystemDriveName) 'Users'
    @(foreach ($u in @(Get-ChildItem -LiteralPath $users -Directory -Force -ErrorAction SilentlyContinue)) {
        $t = Join-WinPath $u.FullName 'AppData\Local\Temp'
        if (Test-Path -LiteralPath $t -PathType Container) { $t }
    })
}

# Deletes the files below $Folder last written more than $Days days ago, then the folders that are
# empty afterwards (never $Folder itself). Files in use are skipped. Returns the bytes freed.
function Remove-OldFiles ([string]$Folder, [int]$Days, [DateTime]$NowUtc) {
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return [long]0 }
    $limit = $NowUtc.AddDays(-$Days)
    [long]$freed = 0
    foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Recurse -Force -File -ErrorAction SilentlyContinue)) {
        if ($f.LastWriteTimeUtc -ge $limit) { continue }
        $len = $f.Length
        try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $freed += $len } catch { continue }
    }
    $dirs = @(Get-ChildItem -LiteralPath $Folder -Recurse -Force -Directory -ErrorAction SilentlyContinue |
              Sort-Object { $_.FullName.Length } -Descending)
    foreach ($d in $dirs) {
        if ($d.LastWriteTimeUtc -ge $limit) { continue }
        if (@(Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue).Count -gt 0) { continue }
        Remove-Item -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue
    }
    $freed
}

function Get-DeliveryOptimizationFolder {
    Join-WinPath (Get-WindowsFolder) 'ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache'
}

# Empties the Delivery Optimization cache the way Windows does (Disk Cleanup, Storage Sense).
function Clear-DeliveryOptimizationCache {
    if (-not (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue)) {
        throw 'Delete-DeliveryOptimizationCache is not available on this Windows'
    }
    Delete-DeliveryOptimizationCache -Force | Out-Null
}

# The trend file: one list of samples per drive. Missing or broken file = no history.
function Read-SpaceHistory ([string]$Path) {
    $history = @{}
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $history }
    try { $parsed = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { return $history }
    if ($null -eq $parsed -or -not $parsed.PSObject.Properties['drives']) { return $history }
    foreach ($p in @($parsed.drives.PSObject.Properties)) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($s in @($p.Value)) {
            if ($null -eq $s -or -not $s.PSObject.Properties['t'] -or -not $s.PSObject.Properties['free']) { continue }
            $list.Add([pscustomobject]@{ T = [long]$s.t; Free = [long]$s.free })
        }
        $history[$p.Name] = $list
    }
    $history
}

# Writes under a temporary name and renames, so a reader never sees half a file.
function Save-SpaceHistory ([string]$Path, [hashtable]$History) {
    $drives = [ordered]@{}
    foreach ($k in @($History.Keys | Sort-Object)) {
        $drives[$k] = @(foreach ($s in $History[$k]) { [ordered]@{ t = [long]$s.T; free = [long]$s.Free } })
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $tmp = "$Path.tmp"
    $text = [pscustomobject]@{ version = 1; drives = $drives } | ConvertTo-Json -Depth 5 -Compress
    [IO.File]::WriteAllText($tmp, $text, [Text.Encoding]::ASCII)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

# === Pure logic (no I/O) ====================================================

# "D:", "d", "E:\" and "D:,E:" -> D:, E: (upper case, with colon).
function ConvertTo-DriveList ([string[]]$Values) {
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Values)) {
        if (-not $v) { continue }
        foreach ($p in (([string]$v) -split '[,;\s]+')) {
            if ($p -notmatch '^([A-Za-z]):?\\?$') { continue }
            $name = $Matches[1].ToUpperInvariant() + ':'
            if (-not $list.Contains($name)) { $list.Add($name) }
        }
    }
    $list.ToArray()             # callers wrap the result in @()
}

function ConvertTo-UnixSeconds ([DateTime]$Utc) {
    [long][Math]::Floor(($Utc.ToUniversalTime() - [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).TotalSeconds)
}

# "1.2 GB", "850 MB", "0 MB" - for summaries and repair texts, never for findings.
function Format-Size ([long]$Bytes) {
    $ci = [Globalization.CultureInfo]::InvariantCulture
    if ([Math]::Abs($Bytes) -ge $script:GB) { return ([double]$Bytes / $script:GB).ToString('0.0', $ci) + ' GB' }
    ([Math]::Round([double]$Bytes / 1048576)).ToString('0', $ci) + ' MB'
}

# "drive C: (System)" or "drive D:" without a label.
function Format-DriveName ($Drive) {
    $label = ([string]$Drive.Label).Trim()
    if ($label) { "drive $($Drive.Name) ($label)" } else { "drive $($Drive.Name)" }
}

# The trend key: letter plus volume serial, so a new disk under the same letter starts afresh.
function Get-DriveKey ($Drive) {
    if ($Drive.Serial) { "$($Drive.Name)|$($Drive.Serial)" } else { [string]$Drive.Name }
}

# The free-space limit of a drive in bytes: the GB limit (larger one for the system drive) or the
# percent limit, whichever is larger.
function Get-FreeLimit ($Drive, [hashtable]$Cfg, [string]$SystemDrive) {
    $gb = [long]$Cfg.MinFreeGB
    if ($Drive.Name -eq $SystemDrive) { $gb = [Math]::Max($gb, [long]$Cfg.SystemMinFreeGB) }
    $pct = [long][Math]::Floor([double]$Drive.Size * $Cfg.MinFreePercent / 100)
    [pscustomobject]@{ Bytes = [Math]::Max($gb * $script:GB, $pct); GB = $gb; ByGB = ($gb * $script:GB -ge $pct) }
}

function Test-DriveLow ($Drive, [hashtable]$Cfg, [string]$SystemDrive) {
    [long]$Drive.Size -gt 0 -and [long]$Drive.Free -lt (Get-FreeLimit $Drive $Cfg $SystemDrive).Bytes
}

# One finding per low drive. The texts name the limit, never the measured free space, so a
# finding stays the same while the problem stays (and is notified once).
function Get-DriveFindings ([object[]]$Drives, [hashtable]$Cfg, [string]$SystemDrive) {
    @(foreach ($d in @($Drives | Where-Object { $null -ne $_ })) {
        if (-not (Test-DriveLow $d $Cfg $SystemDrive)) { continue }
        $limit = Get-FreeLimit $d $Cfg $SystemDrive
        $name  = Format-DriveName $d
        $text  = if ($limit.ByGB) { "$name has less than $($limit.GB) GB free" }
                 else { "$name is more than $(100 - $Cfg.MinFreePercent) % full" }
        if ($d.Name -eq $SystemDrive) { $text += ' - Windows updates and programs may fail' }
        $text
    })
}

# Adds the current free space to the drive's samples and drops samples older than $HistoryDays
# (and any from the future, after a wrong clock). Drives that are gone stay until they age out.
function Add-SpaceSample ([hashtable]$History, [string]$Key, [long]$Free, [DateTime]$NowUtc) {
    $now    = ConvertTo-UnixSeconds $NowUtc
    $oldest = $now - [long]$script:HistoryDays * 86400
    $list   = [System.Collections.Generic.List[object]]::new()
    if ($History.ContainsKey($Key)) {
        foreach ($s in $History[$Key]) { if ($s.T -ge $oldest -and $s.T -lt $now) { $list.Add($s) } }
    }
    $list.Add([pscustomobject]@{ T = $now; Free = $Free })
    $History[$Key] = $list
    foreach ($k in @($History.Keys)) {
        if ($k -eq $Key) { continue }
        $kept = [System.Collections.Generic.List[object]]::new()
        foreach ($s in $History[$k]) { if ($s.T -ge $oldest -and $s.T -le $now) { $kept.Add($s) } }
        if ($kept.Count -gt 0) { $History[$k] = $kept } else { $History.Remove($k) }
    }
}

# Bytes per day the drive lost over the last $RateDays days (from the oldest sample in that window
# to the newest), or $null when there is not enough history or it did not lose space.
function Get-SpaceLossPerDay ([object[]]$Samples, [DateTime]$NowUtc) {
    $now    = ConvertTo-UnixSeconds $NowUtc
    $window = @($Samples | Where-Object { $null -ne $_ -and $_.T -ge ($now - [long]$script:RateDays * 86400) -and $_.T -le $now } |
                Sort-Object T)
    if ($window.Count -lt 2) { return $null }
    $first = $window[0]
    $last  = $window[$window.Count - 1]
    $hours = ($last.T - $first.T) / 3600
    $lost  = $first.Free - $last.Free
    if ($hours -lt $script:MinRateSpanHours -or $lost -lt $script:MinRateLossBytes) { return $null }
    [long]($lost / ($hours / 24))
}

function Get-TrendFindings ($Drive, $LossPerDay, [int]$Days) {
    if ($null -eq $LossPerDay -or [long]$LossPerDay -le 0) { return @() }
    if ([double]$Drive.Free / [double]$LossPerDay -gt $Days) { return @() }
    $unit = if ($Days -eq 1) { 'day' } else { 'days' }
    @("$(Format-DriveName $Drive) fills up within $Days $unit at the rate of the last days")
}

# Known space users of more than $MinUserBytes, alphabetical so the text stays the same.
function Get-SpaceUserFindings ($Drive, [object[]]$Users) {
    $big = @($Users | Where-Object { $null -ne $_ -and [long]$_.Bytes -gt $script:MinUserBytes } |
             ForEach-Object { $_.Name } | Sort-Object)
    if ($big.Count -eq 0) { return @() }
    @("known space users on drive $($Drive.Name) (more than $([long]($script:MinUserBytes / $script:GB)) GB each): $($big -join ', ')")
}

# The permanent cleanup runs only when asked for (-EnableCleanup) and never with -NoRepair.
function Get-CleanupEnabled ([bool]$Enable, [bool]$NoRep) { $Enable -and -not $NoRep }

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$Keep, [string]$Url, [bool]$NoRep = $false, [int]$MinGB = 10, [int]$MinPercent = 5,
                            [int]$SystemGB = 20, [int]$FullDays = 7, [string[]]$Exclude = @(), [bool]$Cleanup = $false) {
    $a = @('-KeepDays', $Keep, '-MinFreeGB', $MinGB, '-MinFreePercent', $MinPercent, '-SystemMinFreeGB', $SystemGB,
           '-FullWithinDays', $FullDays)
    if ($NoRep) { $a += '-NoRepair' }
    elseif ($Cleanup) { $a += '-EnableCleanup' }       # -NoRepair wins, as in a manual run
    $ex = @(ConvertTo-DriveList $Exclude)
    if ($ex.Count -gt 0) { $a += @('-ExcludeDrives', ($ex -join ',')) }
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === Measuring and repairing (call the I/O functions) =======================

# The watched drives: local fixed drives with a size, without -ExcludeDrives.
function Get-WatchedDrives ([string[]]$Exclude) {
    @(Get-LocalDrives | Where-Object { $null -ne $_ -and [long]$_.Size -gt 0 -and $_.Name -notin $Exclude })
}

# Temp folders the repair cleans and the summary measures: Windows, SYSTEM, every user.
function Get-TempFolders {
    $win = Get-WindowsFolder
    @((Join-WinPath $win 'Temp'), (Join-WinPath $win 'System32\config\systemprofile\AppData\Local\Temp')) + @(Get-UserTempFolders)
}

# Sizes of what typically fills a system drive: Name, Bytes.
function Measure-SpaceUsers ([string]$SystemDrive) {
    $win = Get-WindowsFolder
    [long]$temp = 0
    foreach ($t in @(Get-TempFolders)) { $temp += Get-PathSize $t }
    @(
        [pscustomobject]@{ Name = 'Recycle Bin';                 Bytes = Get-PathSize (Join-WinPath $SystemDrive '$Recycle.Bin') }
        [pscustomobject]@{ Name = 'Windows.old';                 Bytes = Get-PathSize (Join-WinPath $SystemDrive 'Windows.old') }
        [pscustomobject]@{ Name = 'Windows Update downloads';    Bytes = Get-PathSize (Join-WinPath $win 'SoftwareDistribution\Download') }
        [pscustomobject]@{ Name = 'Delivery Optimization cache'; Bytes = Get-PathSize (Get-DeliveryOptimizationFolder) }
        [pscustomobject]@{ Name = 'temporary files';             Bytes = $temp }
        [pscustomobject]@{ Name = 'memory dumps';                Bytes = (Get-PathSize (Join-WinPath $win 'MEMORY.DMP')) + (Get-PathSize (Join-WinPath $win 'Minidump')) }
        [pscustomobject]@{ Name = 'hibernation file';            Bytes = Get-PathSize (Join-WinPath $SystemDrive 'hiberfil.sys') }
    )
}

# When the system drive is low: old temporary files and the Delivery Optimization cache. Each
# cleanup that freed space is one repair text. A cleanup that fails only warns.
function Invoke-SpaceRepair ([hashtable]$Cfg) {
    $sys   = Get-SystemDriveName
    $drive = @(Get-WatchedDrives $Cfg.Exclude | Where-Object Name -eq $sys) | Select-Object -First 1
    if (-not $drive -or -not (Test-DriveLow $drive $Cfg $sys)) { return }

    [long]$freed = 0
    foreach ($t in @(Get-TempFolders)) {
        try { $freed += Remove-OldFiles $t $script:TempDays (Get-UtcNow) }
        catch { Write-Host "    $t not cleaned: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    if ($freed -gt 0) {
        Write-Host "    deleted old temporary files: $(Format-Size $freed)" -ForegroundColor Green
        "deleted temporary files older than $($script:TempDays) days on $sys (freed $(Format-Size $freed))"
    }

    try {
        $doFolder = Get-DeliveryOptimizationFolder
        $before = Get-PathSize $doFolder
        if ($before -gt 0) {
            Clear-DeliveryOptimizationCache
            $doFreed = $before - (Get-PathSize $doFolder)
            if ($doFreed -gt 0) {
                Write-Host "    emptied the Delivery Optimization cache: $(Format-Size $doFreed)" -ForegroundColor Green
                "emptied the Delivery Optimization cache on $sys (freed $(Format-Size $doFreed))"
            }
        }
    } catch { Write-Host "    Delivery Optimization cache not emptied: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# === Status collection (calls the I/O functions, never throws) ==============

function Get-SpaceStatus ([hashtable]$Cfg) {
    $found   = [System.Collections.Generic.List[string]]::new()
    $summary = [ordered]@{}
    $sys     = Get-SystemDriveName

    $drives = @()
    try { $drives = @(Get-WatchedDrives $Cfg.Exclude) }
    catch { $found.Add("could not read the drives: $($_.Exception.Message)") }

    foreach ($d in $drives) {
        $pct = [Math]::Round(100 * [double]$d.Free / [double]$d.Size)
        $summary[(Format-DriveName $d)] = '{0} free of {1} ({2} %)' -f (Format-Size $d.Free), (Format-Size $d.Size), $pct
    }
    foreach ($f in Get-DriveFindings $drives $Cfg $sys) { $found.Add($f) }

    # trend: read, add this run, write back; a broken file only costs the trend
    if ($drives.Count -gt 0) {
        try {
            $now     = Get-UtcNow
            $history = Read-SpaceHistory $Cfg.HistoryPath
            foreach ($d in $drives) {
                $key = Get-DriveKey $d
                Add-SpaceSample $history $key $d.Free $now
                $loss = Get-SpaceLossPerDay @($history[$key]) $now
                if ($null -ne $loss) { $summary["trend $($d.Name)"] = "-$(Format-Size $loss) per day" }
                foreach ($f in Get-TrendFindings $d $loss $Cfg.FullWithinDays) { $found.Add($f) }
            }
            Save-SpaceHistory $Cfg.HistoryPath $history
        } catch { $found.Add("could not update the trend file: $($_.Exception.Message)") }
    }

    # what takes the space, only when the system drive is low (walking the folders takes time)
    $sysDrive = @($drives | Where-Object Name -eq $sys) | Select-Object -First 1
    if ($sysDrive -and (Test-DriveLow $sysDrive $Cfg $sys)) {
        try {
            $users = @(Measure-SpaceUsers $sys)
            foreach ($u in $users) { $summary["  $($u.Name)"] = Format-Size $u.Bytes }
            foreach ($f in Get-SpaceUserFindings $sysDrive $users) { $found.Add($f) }
        } catch { $found.Add("could not measure the space users on ${sys}: $($_.Exception.Message)") }
    }

    [pscustomobject]@{ Summary = $summary; Findings = $found.ToArray() }
}

function Write-SpaceSummary ($Summary) {
    foreach ($e in $Summary.GetEnumerator()) {
        Write-Host ('    {0,-36} {1}' -f $e.Key, $e.Value) -ForegroundColor DarkGray
    }
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext ([bool]$Repair = (Get-CleanupEnabled $EnableCleanup.IsPresent $NoRepair.IsPresent), [int]$MinGB = $MinFreeGB,
                            [int]$MinPercent = $MinFreePercent, [int]$SystemGB = $SystemMinFreeGB,
                            [int]$FullDays = $FullWithinDays, [string[]]$Exclude = $ExcludeDrives,
                            [string]$Data = $DataDir) {
    $script:Cfg = @{
        NoRepair        = -not $Repair
        MinFreeGB       = $MinGB
        MinFreePercent  = $MinPercent
        SystemMinFreeGB = $SystemGB
        FullWithinDays  = $FullDays
        Exclude         = [string[]]@(ConvertTo-DriveList $Exclude)
        HistoryPath     = Join-Path $Data 'history.json'
    }

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::DrivesFound; Phase = 'Preflight'
            Test = { @(Get-WatchedDrives $script:Cfg.Exclude).Count -gt 0 }
            Hint = 'No local fixed drive found (or all of them in -ExcludeDrives)' }
    )

    $tasks = @(
        # old temporary files and the Delivery Optimization cache; deleting can not be undone,
        # so it only runs with -EnableCleanup ($Repair in New-ScriptContext)
        [pscustomobject]@{ State = [State]::SpaceFreed; Phase = 'Execute'
            Requires = [State]::DrivesFound
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                # a repair that can not run is no failure of the run: the findings show the problem
                try   { foreach ($r in @(Invoke-SpaceRepair $script:Cfg)) { $script:Repairs.Add($r) } }
                catch { Write-Host "    cleanup skipped: $($_.Exception.Message)" -ForegroundColor Yellow } } }

        # read-only (except the trend file): drives, trend, space users -> findings
        [pscustomobject]@{ State = [State]::StatusCollected; Phase = 'Execute'
            Requires = [State]::SpaceFreed
            Run    = {
                $status = Get-SpaceStatus $script:Cfg
                Write-SpaceSummary $status.Summary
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
                -ScriptArguments (Get-TaskArguments $KeepDays $NotifyUrl $NoRepair.IsPresent $MinFreeGB $MinFreePercent `
                                      $SystemMinFreeGB $FullWithinDays $ExcludeDrives `
                                      (Get-CleanupEnabled $EnableCleanup.IsPresent $NoRepair.IsPresent)) `
                -Description "Watches the free disk space every $IntervalMinutes min (DiskSpaceWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    if ($EnableCleanup -and $NoRepair) { Write-Host '  -NoRepair and -EnableCleanup together: nothing is deleted (-NoRepair wins).' -ForegroundColor Yellow }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'disk space watch' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Disk space OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
