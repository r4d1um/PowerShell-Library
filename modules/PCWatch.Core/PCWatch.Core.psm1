# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# PCWatch.Core - the shared part of every PCWatch script:
#   engine     shared state bitmask -> Preflight -> Prepare -> Execute -> Post,
#              commit or rollback, exit codes 10/20/30/40 (+5 when an Undo failed)
#   report     coloured [ OK ]/[FAIL] tables, banner, transcript
#   run record JSONL status line per run, last.json (temp file + rename), event log,
#              notification only on repairs, new findings and status changes, housekeeping
#   findings   one finding shape, a collector registry and an isolating runner
#   anonymise  personal data in a text -> placeholders, checked by a second pass or refused
#   installer  one scheduled task per script (SYSTEM), install folder locked down to
#              SYSTEM and Administrators, full rollback when the install fails
#
# The engine does not know a script's [State] enum: the script passes its enum type in
# (-StateType) and the engine computes with [long] masks, so every script keeps its own
# states and the module never changes for a new script. See README.md next to this file.
#
# Every system access is a small function (Test-PCWatchWindows, Register-PCWatchTask, ...)
# so Pester can mock it with -ModuleName PCWatch.Core.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ExitCodes = @{ Preflight = 10; Prepare = 20; Execute = 30; Post = 40 }

# State names every script's enum must have to use the installer / uninstaller.
$script:InstallStateNames = @('RunningOnWindows', 'RunningAsAdmin', 'ScheduledTasksAvailable', 'DataDirLocked',
                              'ScriptInstalled', 'EventSourceReady', 'TaskRegistered', 'TaskExists', 'TaskRunsCleanly')
$script:UninstallStateNames = @('RunningOnWindows', 'RunningAsAdmin', 'ScheduledTasksAvailable', 'TaskRemoved', 'TaskGone')

# Set by New-PCWatchInstallContext / New-PCWatchUninstallContext, read by their task blocks.
$script:Install = $null

# Event IDs in the Application log (same for every script, source = script name).
$script:EventIds = @{ Repaired = 1001; Failed = 1002; Found = 1003 }

# =============================================================================
# Small helpers
# =============================================================================

# Property of a pscustomobject or key of a hashtable, or the default (StrictMode-safe).
function Get-Field ($Obj, [string]$Name, $Default = $null) {
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $Default
    }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { $p.Value } else { $Default }
}

# A list field as string array without $null entries (works for hashtables and JSON objects).
function Get-ListField ($Obj, [string]$Name) {
    [string[]]@(Get-Field $Obj $Name @() | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
}

function Get-StateMap ([type]$StateType, [string[]]$Names) {
    $missing = @($Names | Where-Object { -not [Enum]::IsDefined($StateType, $_) })
    if ($missing.Count -gt 0) {
        throw "State enum $($StateType.Name) is missing these members: $($missing -join ', ')"
    }
    $map = @{}
    foreach ($n in $Names) { $map[$n] = [Enum]::Parse($StateType, $n) }
    $map
}

function Assert-PCWatchStateType {
    <#
    .SYNOPSIS
        Throws when the enum lacks one of the given member names (e.g. the installer's states).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][type]$StateType, [Parameter(Mandatory)][string[]]$Names)
    if (-not $StateType.IsEnum) { throw "$StateType is not an enum" }
    $null = Get-StateMap $StateType $Names
}

# =============================================================================
# Engine
# =============================================================================

function New-PCWatchContext {
    <#
    .SYNOPSIS
        Creates the context the engine walks: the script's checks and tasks plus run state.
    .PARAMETER StateType
        The script's [Flags()] state enum, e.g. ([State]). The engine only uses it to turn
        [long] masks back into names; Int32 and Int64 enums both work.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][type]$StateType,
        [object[]]$Checks = @(),
        [object[]]$Tasks  = @()
    )
    if (-not $StateType.IsEnum) { throw "StateType $StateType is not an enum" }
    @{
        StateType = $StateType
        State     = [Enum]::ToObject($StateType, [long]0)
        Errors    = @{}
        Checks    = @($Checks | Where-Object { $null -ne $_ })
        Tasks     = @($Tasks  | Where-Object { $null -ne $_ })
        Done      = [System.Collections.Generic.List[object]]::new()   # tasks that ran, for rollback/commit
        Rollback  = [ordered]@{}
        Repairs   = [System.Collections.Generic.List[string]]::new()   # what was fixed (notify every time)
        Findings  = [System.Collections.Generic.List[string]]::new()   # what is only reported (notify on change)
        Cfg       = @{}
        Json      = $false
        Step      = 'Preflight'
        ExitCode  = 0
    }
}

function Set-StateMask ($Ctx, [long]$Mask) { $Ctx.State = [Enum]::ToObject($Ctx.StateType, $Mask) }
function Add-State     ($Ctx, $Flag) { Set-StateMask $Ctx ([long]$Ctx.State -bor [long]$Flag) }
function Remove-State  ($Ctx, $Flag) { Set-StateMask $Ctx ([long]$Ctx.State -band -bnot [long]$Flag) }
function Test-State    ($Ctx, $Flag) { $f = [long]$Flag; ([long]$Ctx.State -band $f) -eq $f }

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
    $m
}

function Assert-State ($Ctx, [string]$What, $Mask) {
    [long]$missing = [long]$Mask -band -bnot [long]$Ctx.State
    if ($missing -ne 0) {
        throw ('{0} blocked, missing: {1} (0x{2:X})' -f $What, [Enum]::ToObject($Ctx.StateType, $missing), $missing)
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
            Assert-State $Ctx "$Phase/$name" (Get-Field $t 'Requires' 0)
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

function Invoke-PCWatchPreflight {
    <# .SYNOPSIS Runs the Preflight checks and throws when a required one failed. #>
    [CmdletBinding()] param([Parameter(Mandatory)]$Ctx)
    $Ctx.Step = 'Preflight'
    Set-StateMask $Ctx 0
    Invoke-Checks $Ctx 'Preflight'
    Assert-State $Ctx 'Preflight' (Get-PhaseMask $Ctx 'Preflight' -Checks)
}

function Invoke-PCWatchPrepare {
    <# .SYNOPSIS Runs the Prepare tasks, then the Prepare checks; throws when one failed. #>
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)]$Ctx)
    $Ctx.Step = 'Prepare'
    Invoke-TaskList $Ctx 'Prepare'
    if ($WhatIfPreference) { return }
    Invoke-Checks $Ctx 'Prepare'
    Assert-State $Ctx 'Prepare' (Get-PhaseMask $Ctx 'Prepare' -Checks -Tasks)
}

function Invoke-PCWatchExecute {
    <# .SYNOPSIS Runs the Execute tasks, then always the Post checks; throws on a failure. #>
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)]$Ctx)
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
            Write-Host ('  {0} {1} {2,-24} {3}' -f $tag, $kind, $name, $msg) -ForegroundColor $col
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

# What the rollback of a finished run really did, for scripts that report it (text and JSON).
#   NotNeeded  nothing failed, or the failing step had changed nothing yet
#   Skipped    a step failed but -NoRollback kept the changes
#   Complete   every step that ran was undone (the only state that counts as "rolled back")
#   Incomplete an Undo failed or a step has no Undo: Failed / Kept name them
function Get-PCWatchRollbackStatus ($Ctx, [bool]$Failed, [bool]$NoRollback = $false) {
    $undone = @(); $broken = @(); $kept = @()
    foreach ($e in @($Ctx.Rollback.GetEnumerator())) {
        if ($e.Value -eq 'UNDONE') { $undone += [string]$e.Key }
        elseif ([string]$e.Value -like 'FAILED*') { $broken += [string]$e.Key }
        else { $kept += [string]$e.Key }
    }
    $status = if (-not $Failed) { 'NotNeeded' }
              elseif ($NoRollback) { 'Skipped' }
              elseif ($broken.Count -or $kept.Count) { 'Incomplete' }
              elseif ($undone.Count) { 'Complete' }
              else { 'NotNeeded' }
    [pscustomobject]@{ Status = $status; RolledBack = ($status -eq 'Complete'); Undone = $undone; Failed = $broken; Kept = $kept }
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
            'UNDONE'  { Write-Host ('  [UNDO] task  {0,-24} reverted' -f $r.Key) -ForegroundColor Green }
            'KEEP'    { Write-Host ('  [KEEP] task  {0,-24} no Undo, change stays' -f $r.Key) -ForegroundColor Yellow }
            'FAILED*' { Write-Host ('  [ERR ] task  {0,-24} {1}' -f $r.Key, $r.Value) -ForegroundColor Red }
        }
    }
}

function Invoke-PCWatchRun {
    <#
    .SYNOPSIS
        Runs a whole context: Preflight -> Prepare -> Execute/Post -> Commit, or Rollback.
    .DESCRIPTION
        Sets $Ctx.ExitCode (0, 10, 20, 30, 40; +5 when an Undo failed). With $Ctx.Json the
        coloured report is off and one compact JSON object is written to the output instead.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Ctx, [switch]$PreflightOnly, [switch]$NoRollback)
    try {
        try { Invoke-PCWatchPreflight $Ctx } finally { Write-StateReport $Ctx 'Preflight' @('Preflight') }
        if ($PreflightOnly) { return }
        try { Invoke-PCWatchPrepare $Ctx }   finally { Write-StateReport $Ctx 'Prepare' @('Prepare') }
        try { Invoke-PCWatchExecute $Ctx }   finally { Write-StateReport $Ctx 'Execute' @('Execute', 'Post') }
        if ($WhatIfPreference) { return }
        Invoke-Commit $Ctx
        if (-not $Ctx.Json) { Write-Host "`n  ALL GREEN" -ForegroundColor Green }
    } catch {
        $Ctx.ExitCode = $script:ExitCodes[$Ctx.Step]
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

# =============================================================================
# System access shared by every script (mockable)
# =============================================================================

function Test-PCWatchWindows { $env:OS -eq 'Windows_NT' }   # $IsWindows does not exist on 5.1

function Test-PCWatchAdmin {
    if (-not (Test-PCWatchWindows)) { return $false }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-PCWatchScheduledTasks { [bool](Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue) }

function Get-PCWatchBaseChecks {
    <#
    .SYNOPSIS
        The Preflight checks every script needs: RunningOnWindows and RunningAsAdmin.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][type]$StateType)
    $st = Get-StateMap $StateType @('RunningOnWindows', 'RunningAsAdmin')
    @(
        [pscustomobject]@{ State = $st.RunningOnWindows; Phase = 'Preflight'
            Test = { Test-PCWatchWindows }
            Hint = 'Not Windows - this script only works there' }
        [pscustomobject]@{ State = $st.RunningAsAdmin; Phase = 'Preflight'
            Test = { Test-PCWatchAdmin }
            Hint = 'Run elevated ("Run as administrator") or as SYSTEM - the scheduled task does' }
    )
}

function Write-PCWatchEvent {
    <# .SYNOPSIS Writes to the Application log when the source is registered (-Install does that). #>
    [CmdletBinding()]
    param([string]$Source, [ValidateSet('Information', 'Warning', 'Error')][string]$Type, [int]$Id, [string]$Text)
    if (-not (Test-PCWatchWindows)) { return }
    if ([System.Diagnostics.EventLog]::SourceExists($Source)) {
        [System.Diagnostics.EventLog]::WriteEntry($Source, $Text, $Type, $Id)
    }
}

function Send-PCWatchNotification {
    <# .SYNOPSIS Plain-text HTTP POST with a Title header (works with ntfy and simple webhooks). #>
    [CmdletBinding()]
    param([string]$Url, [string]$Title, [string]$Text)
    Invoke-RestMethod -Uri $Url -Method Post -Body $Text -Headers @{ Title = $Title } -TimeoutSec 15 | Out-Null
}

function Test-PCWatchEventSource ([string]$Source)   { [System.Diagnostics.EventLog]::SourceExists($Source) }
function New-PCWatchEventSource ([string]$Source)    { [System.Diagnostics.EventLog]::CreateEventSource($Source, 'Application') }
function Remove-PCWatchEventSource ([string]$Source) { [System.Diagnostics.EventLog]::DeleteEventSource($Source) }

function Test-PCWatchTask ([string]$Name)   { [bool](Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) }
function Export-PCWatchTask ([string]$Name) { Export-ScheduledTask -TaskName $Name }
function Unregister-PCWatchTask ([string]$Name) {
    Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
}
function Restore-PCWatchTask ([string]$Name, [string]$Xml) {
    Register-ScheduledTask -TaskName $Name -Xml $Xml -User 'NT AUTHORITY\SYSTEM' -Force | Out-Null
}

# SYSTEM, at startup (2 min delay) and every IntervalMinutes; max 5 min per run, never twice at once.
function Register-PCWatchTask ([string]$Name, [string]$Arguments, [int]$IntervalMinutes, [string]$Description) {
    $action       = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $Arguments
    $atBoot       = New-ScheduledTaskTrigger -AtStartup
    $atBoot.Delay = 'PT2M'
    $repeat       = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                        -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
    $principal    = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings     = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
                        -MultipleInstances IgnoreNew -StartWhenAvailable `
                        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger @($atBoot, $repeat) `
        -Principal $principal -Settings $settings -Force -Description $Description | Out-Null
}

# Starts the task once and waits for it; true when it ended with 0.
function Invoke-PCWatchTaskTestRun ([string]$Name, [int]$TimeoutSeconds = 150) {
    Start-ScheduledTask -TaskName $Name
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do { Start-Sleep -Seconds 3 }
    while ((Get-ScheduledTask -TaskName $Name).State -eq 'Running' -and [DateTime]::UtcNow -lt $deadline)
    (Get-ScheduledTaskInfo -TaskName $Name).LastTaskResult -eq 0
}

# The scheduled task runs the installed copy as SYSTEM, so only SYSTEM and Administrators may
# change anything there. Under %ProgramData% normal users may create folders and then own them,
# so owner and permissions are reset (well-known SIDs, works on every Windows language).
# -NoRecurse: only the folder itself (used for the shared PCWatch root above the script folders).
# Every icacls call must end with exit code 0; links are never followed (/L). An empty folder has
# nothing to reset and is not an error, a failed reset of existing children is. The result is
# checked again by Test-PCWatchCodeTree, because icacls /C can skip items.
function Invoke-PCWatchIcacls ([string[]]$IcaclsArgs) {
    $out = & icacls.exe @IcaclsArgs 2>&1 | Out-String
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out.Trim() }
}

# Principals other than SYSTEM, Administrators and Users that still have an allow rule on the folder.
# icacls /inheritance:r and /grant:r leave explicit rules of other accounts alone: on a real runner
# the account that ran the install kept FullControl (found by the NTFS integration test).
function Get-PCWatchExtraSids ([string]$Path) {
    $keep = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545')
    @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $keep } |
        ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
}

function Set-PCWatchLockdown ([string]$Path, [switch]$NoRecurse) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $calls = [System.Collections.Generic.List[object]]::new()
    $owner = @($Path, '/setowner', '*S-1-5-32-544', '/C', '/Q', '/L')
    if (-not $NoRecurse) { $owner += '/T' }
    $calls.Add(@{ What = 'setowner'; Args = $owner })
    $calls.Add(@{ What = 'grant'; Args = @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F',
                                           '*S-1-5-32-545:(OI)(CI)RX', '/Q') })
    foreach ($sid in @(Get-PCWatchExtraSids $Path)) {
        $calls.Add(@{ What = "remove $sid"; Args = @($Path, '/remove:g', "*$sid", '/Q') })
    }
    $hasChildren = (-not $NoRecurse) -and (@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count -gt 0)
    if ($hasChildren) { $calls.Add(@{ What = 'reset'; Args = @((Join-Path $Path '*'), '/reset', '/T', '/C', '/Q', '/L') }) }
    foreach ($c in $calls) {
        $r = Invoke-PCWatchIcacls $c.Args
        if ($r.ExitCode -ne 0) { throw "icacls $($c.What) failed for $Path (exit $($r.ExitCode)): $($r.Output)" }
    }
}

$script:TrustedWriters = @('S-1-5-18', 'S-1-5-32-544')

function Test-PCWatchTrustedOwner ([string]$Sid) {
    $Sid -in $script:TrustedWriters -or $Sid -like 'S-1-5-80-*'      # S-1-5-80-*: TrustedInstaller
}

# What is wrong with the permissions of one item (null = fine). $Bits: rights that let someone change
# the item or, for a folder above the code, replace it. -RequireProtected: no inherited rules (roots).
function Get-PCWatchAclProblem ([string]$Path, [string]$Bits, [switch]$RequireProtected) {
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return "$Path is a link (reparse point)" }
        $acl   = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if (-not (Test-PCWatchTrustedOwner $owner)) { return "$Path is owned by $owner" }
        if ($RequireProtected -and -not $acl.AreAccessRulesProtected) { return "$Path inherits permissions from its parent" }
        $mask  = [long][System.Security.AccessControl.FileSystemRights]$Bits
        $bad = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $script:TrustedWriters -and
            $_.IdentityReference.Value -notlike 'S-1-5-80-*' -and ([long]$_.FileSystemRights -band $mask) -ne 0 })
        if ($bad.Count) { return "$Path can be changed by $($bad[0].IdentityReference.Value)" }
        return $null
    } catch { return "$Path cannot be checked: $($_.Exception.Message)" }
}

$script:WriteBits   = 'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
$script:ReplaceBits = 'Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'

function Test-PCWatchLockdown ([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return $false }
    $null -eq (Get-PCWatchAclProblem $Path $script:WriteBits -RequireProtected)
}

# Walks a folder tree without following links; every item must be trusted-owned, writable only by
# SYSTEM and Administrators and not a link. Returns the problems found (empty = fine).
function Test-PCWatchCodeTree ([string]$Root) {
    $problems = [System.Collections.Generic.List[string]]::new()
    $todo = [System.Collections.Generic.Stack[string]]::new()
    $todo.Push($Root)
    while ($todo.Count -gt 0 -and $problems.Count -lt 10) {
        $dir = $todo.Pop()
        try { $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) }
        catch { $problems.Add("$dir cannot be listed: $($_.Exception.Message)"); continue }
        foreach ($it in $items) {
            $pr = Get-PCWatchAclProblem $it.FullName $script:WriteBits
            if ($pr) { $problems.Add($pr); continue }
            if ($it.PSIsContainer) { $todo.Push($it.FullName) }
        }
    }
    , $problems.ToArray()
}

# The whole code path of the SYSTEM task: the locked folders, everything below DataDir and every
# folder above it (someone who can rename a parent can swap the code, also with a custom DataDir).
function Assert-PCWatchCodePath ([string]$DataDir, [string]$Root, [switch]$SkipTree) {
    $problems = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($Root, $DataDir) | Where-Object { $_ }) {
        if (-not (Test-Path -LiteralPath $r -PathType Container)) { $problems.Add("$r does not exist"); continue }
        $pr = Get-PCWatchAclProblem $r $script:WriteBits -RequireProtected
        if ($pr) { $problems.Add($pr) }
    }
    $top = if ($Root) { $Root } else { $DataDir }
    $up  = Split-Path -Parent $top
    while ($up) {
        $pr = Get-PCWatchAclProblem $up $script:ReplaceBits
        if ($pr) { $problems.Add($pr) }
        $next = Split-Path -Parent $up
        if (-not $next -or $next -eq $up) { break }
        $up = $next
    }
    if (-not $SkipTree -and $problems.Count -eq 0) { foreach ($t in (Test-PCWatchCodeTree $DataDir)) { $problems.Add($t) } }
    if ($problems.Count) { throw ('code path is not safe for a SYSTEM task: ' + (($problems | Select-Object -First 5) -join '; ')) }
    $true
}

# The installed script and module files must be byte-identical with the source.
function Test-PCWatchInstalledCode {
    $i = $script:Install
    $pairs = @()
    if (-not (Test-SamePath $i.ScriptPath $i.InstallPath)) { $pairs += , @($i.ScriptPath, $i.InstallPath) }
    if (-not (Test-SamePath $i.ModuleSource $i.ModuleTarget)) {
        foreach ($f in 'PCWatch.Core.psd1', 'PCWatch.Core.psm1') { $pairs += , @((Join-Path $i.ModuleSource $f), (Join-Path $i.ModuleTarget $f)) }
    }
    foreach ($pr in $pairs) {
        if (-not (Test-Path -LiteralPath $pr[1] -PathType Leaf)) { throw "$($pr[1]) was not installed" }
        if ((Get-FileHash -LiteralPath $pr[0] -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $pr[1] -Algorithm SHA256).Hash) {
            throw "$($pr[1]) differs from its source"
        }
    }
    $true
}

# =============================================================================
# After a monitor run: record, status files, event log, notification, housekeeping
# =============================================================================

function New-PCWatchRunRecord {
    <# .SYNOPSIS The status line of one run (fields are only ever added, never renamed). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Ctx, [string]$Name, [string]$Version)
    [ordered]@{
        timeUtc  = [DateTime]::UtcNow.ToString('o')
        host     = [string]$env:COMPUTERNAME
        script   = $Name
        version  = $Version
        exitCode = $Ctx.ExitCode
        step     = $Ctx.Step
        mask     = [long]$Ctx.State
        states   = $Ctx.State.ToString()
        repairs  = @($Ctx.Repairs)
        findings = @($Ctx.Findings)
        error    = if ($Ctx.Errors.ContainsKey('_step')) { $Ctx.Errors['_step'] } else { '' }
    }
}

function Test-PCWatchShouldNotify {
    <#
    .SYNOPSIS
        True for every repair, a failure that started or ended (exit code changed) and a
        changed set of findings - so an unchanged problem is reported once, not every run.
    #>
    [CmdletBinding()]
    param($Last, [Parameter(Mandatory)]$Current)
    if (@(Get-ListField $Current 'repairs').Count -gt 0) { return $true }
    $findings = @(Get-ListField $Current 'findings' | Sort-Object)
    if ($null -eq $Last) { return ([int](Get-Field $Current 'exitCode' 0) -ne 0) -or $findings.Count -gt 0 }
    if ([int](Get-Field $Current 'exitCode' 0) -ne [int](Get-Field $Last 'exitCode' 0)) { return $true }
    $before = @(Get-ListField $Last 'findings' | Sort-Object)
    ($findings -join "`n") -ne ($before -join "`n")
}

function Format-PCWatchMessage {
    <# .SYNOPSIS One-line text for event log, notification and console. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [string]$OkText = 'OK')
    if ([int](Get-Field $Record 'exitCode' 0) -ne 0) {
        return "FAILED in $(Get-Field $Record 'step' '') (exit $(Get-Field $Record 'exitCode' 0)): $(Get-Field $Record 'error' '')"
    }
    $parts    = @()
    $repairs  = @(Get-ListField $Record 'repairs')
    $findings = @(Get-ListField $Record 'findings')
    if ($repairs.Count -gt 0)  { $parts += 'Repaired: ' + ($repairs -join '; ') }
    if ($findings.Count -gt 0) { $parts += 'Found: ' + ($findings -join '; ') }
    if ($parts.Count -eq 0) { return $OkText }
    $parts -join ' | '
}

function Invoke-PCWatchHousekeeping {
    <# .SYNOPSIS Deletes entries older than -Days in the given subfolders of -Root. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [int]$Days = 30, [string[]]$Folders = @('logs'))
    $limit = [DateTime]::UtcNow.AddDays(-$Days)
    foreach ($sub in $Folders) {
        $p = Join-Path $Root $sub
        if (-not (Test-Path -LiteralPath $p)) { continue }
        Get-ChildItem -LiteralPath $p -Force | Where-Object { $_.LastWriteTimeUtc -lt $limit } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Complete-PCWatchRun {
    <#
    .SYNOPSIS
        After a monitor run: status line + last.json, event log, notification, housekeeping.
        Nothing here changes the exit code; each part only warns when it fails.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Ctx,
        [Parameter(Mandatory)][string]$Name,
        [string]$Version = '',
        [Parameter(Mandatory)][string]$DataDir,
        [int]$KeepDays = 30,
        [string]$NotifyUrl = '',
        [string]$OkText = 'OK',
        [string[]]$HousekeepFolders = @('logs')
    )
    $record = New-PCWatchRunRecord -Ctx $Ctx -Name $Name -Version $Version
    $text   = Format-PCWatchMessage -Record $record -OkText $OkText
    $line   = $record | ConvertTo-Json -Compress
    $last   = $null
    try {
        $logDir = Join-Path $DataDir 'logs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -LiteralPath (Join-Path $logDir ('status-{0:yyyy-MM-dd}.jsonl' -f [DateTime]::UtcNow)) -Value $line

        $lastPath = Join-Path $DataDir 'last.json'
        if (Test-Path -LiteralPath $lastPath) { $last = Get-Content -LiteralPath $lastPath -Raw | ConvertFrom-Json }
        # written under a temp name, then renamed, so a reader never sees half a file
        Set-Content -LiteralPath "$lastPath.tmp" -Value $line
        Move-Item -LiteralPath "$lastPath.tmp" -Destination $lastPath -Force
    } catch {
        Write-Host "  (status not written: $($_.Exception.Message))" -ForegroundColor Yellow
    }

    try {
        if ($record.exitCode -ne 0)              { Write-PCWatchEvent $Name 'Error'   $script:EventIds.Failed   $text }
        elseif (@($record.repairs).Count -gt 0)  { Write-PCWatchEvent $Name 'Warning' $script:EventIds.Repaired $text }
        elseif (@($record.findings).Count -gt 0) { Write-PCWatchEvent $Name 'Warning' $script:EventIds.Found    $text }
    } catch { Write-Host "  (event log: $($_.Exception.Message))" -ForegroundColor Yellow }

    if ($NotifyUrl -and (Test-PCWatchShouldNotify -Last $last -Current $record)) {
        try   { Send-PCWatchNotification $NotifyUrl "$Name $($record.host)" $text }
        catch { Write-Host "  (notification failed: $($_.Exception.Message))" -ForegroundColor Yellow }
    }

    try   { Invoke-PCWatchHousekeeping -Root $DataDir -Days $KeepDays -Folders $HousekeepFolders }
    catch { Write-Host "  (housekeeping: $($_.Exception.Message))" -ForegroundColor Yellow }

    if (-not $Ctx.Json) {
        $col = if ($record.exitCode -ne 0) { 'Red' } elseif ($text -ne $OkText) { 'Yellow' } else { 'Green' }
        Write-Host "  >> $text" -ForegroundColor $col
    }
}

# =============================================================================
# Console: banner and transcript
# =============================================================================

function Write-PCWatchBanner {
    [CmdletBinding()]
    param([string]$Name, [string]$Version, [string]$Title, [string]$Mode)
    $bar = '+' + ('-' * 62) + '+'
    Write-Host $bar -ForegroundColor DarkCyan
    Write-Host ('| {0,-60} |' -f "$Name $Version  -  $Title") -ForegroundColor Cyan
    Write-Host ('| {0,-60} |' -f ('host {0}   mode {1}   {2:yyyy-MM-dd HH:mm} UTC' -f $env:COMPUTERNAME, $Mode, [DateTime]::UtcNow)) -ForegroundColor Cyan
    Write-Host $bar -ForegroundColor DarkCyan
}

function Start-PCWatchTranscript ([string]$DataDir) {
    try {
        $logDir = Join-Path $DataDir 'logs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Start-Transcript -Path (Join-Path $logDir ('{0:yyyy-MM-dd}.log' -f [DateTime]::UtcNow)) -Append | Out-Null
        $true
    } catch {
        Write-Host "  (no log file: $($_.Exception.Message))" -ForegroundColor Yellow
        $false
    }
}

function Stop-PCWatchTranscript { Stop-Transcript | Out-Null }

function Invoke-PCWatchScript {
    <#
    .SYNOPSIS
        The whole run of a PCWatch script: transcript, banner, engine, and after a monitor
        run the status files, event log, notification and housekeeping.
    .DESCRIPTION
        The script calls this last and then exits with $Context.ExitCode. Pass
        -WhatIf:$WhatIfPreference: a module does not see the script's preference variables.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][hashtable]$Context,
        [Parameter(Mandatory)][string]$Name,
        [string]$Version = '',
        [string]$Title = '',
        [ValidateSet('Monitor', 'Install', 'Uninstall')][string]$Mode = 'Monitor',
        [Parameter(Mandatory)][string]$DataDir,
        [int]$KeepDays = 30,
        [string]$NotifyUrl = '',
        [string]$OkText = 'OK',
        [string[]]$HousekeepFolders = @('logs'),
        [switch]$PreflightOnly,
        [switch]$NoRollback,
        [switch]$Json
    )
    $Context.Json = $Json.IsPresent
    $transcript = $false
    if (-not $Json) {
        $transcript = Start-PCWatchTranscript $DataDir
        Write-PCWatchBanner -Name $Name -Version $Version -Title $Title -Mode $Mode
    }
    try {
        Invoke-PCWatchRun $Context -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback
        if ($Mode -eq 'Monitor' -and -not $PreflightOnly -and -not $WhatIfPreference) {
            Complete-PCWatchRun -Ctx $Context -Name $Name -Version $Version -DataDir $DataDir -KeepDays $KeepDays `
                -NotifyUrl $NotifyUrl -OkText $OkText -HousekeepFolders $HousekeepFolders
        }
    } finally {
        if ($transcript) { Stop-PCWatchTranscript }
    }
}

# =============================================================================
# Installer
# =============================================================================

function ConvertTo-PCWatchArgumentString {
    <#
    .SYNOPSIS
        Joins command line arguments for powershell.exe; values with anything but letters,
        digits and . _ - : \ / are put in double quotes. A double quote inside a value is
        refused (it can't be passed safely).
    #>
    [CmdletBinding()]
    param([object[]]$Arguments = @())
    $parts = foreach ($a in $Arguments) {
        $s = [string]$a
        if ($s.Contains('"')) { throw "Argument contains a double quote: $s" }
        if ($s -match '^[A-Za-z0-9_.:\\/-]+$') { $s; continue }
        if ($s.EndsWith('\')) { $s += '\' }        # "C:\x\" would escape the closing quote
        '"' + $s + '"'
    }
    @($parts) -join ' '
}

function New-PCWatchInstallContext {
    <#
    .SYNOPSIS
        Checks and tasks that install a script as its own scheduled task (SYSTEM).
    .DESCRIPTION
        Prepare  DataDirLocked     DataDir (and a parent folder named PCWatch) owned by
                                   Administrators, only SYSTEM/Administrators may write (no Undo)
                 ScriptInstalled   script -> <DataDir>\<file>, this module -> <DataDir>\modules\PCWatch.Core
                                   (old copies kept as .bak until Commit, restored by Undo)
                 EventSourceReady  event source <Name> in the Application log
        Execute  TaskRegistered    scheduled task <Name> (old task definition restored by Undo)
        Post     TaskExists, TaskRunsCleanly (optional: one test run must end with 0)
        The script's enum must have the member names listed in the module README.
    .PARAMETER ScriptArguments
        Monitor arguments stored in the task, e.g. @('-KeepDays', 30). -File and -DataDir are added.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][type]$StateType,
        [Parameter(Mandatory)][string]$Name,
        [string]$Version = '',
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)][string]$DataDir,
        [object[]]$ScriptArguments = @(),
        [ValidateRange(1, 1440)][int]$IntervalMinutes = 10,
        [string]$Description = ''
    )
    $st      = Get-StateMap $StateType $script:InstallStateNames
    $dataDir = $DataDir.TrimEnd('\', '/')
    $parent  = Split-Path -Parent $dataDir
    $install = Join-Path $dataDir (Split-Path -Leaf $ScriptPath)
    $modDir  = Join-Path (Join-Path $dataDir 'modules') 'PCWatch.Core'
    $args0   = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $install, '-DataDir', $dataDir) +
               @($ScriptArguments)
    if (-not $Description) { $Description = "PCWatch $Name $Version, every $IntervalMinutes min" }

    $script:Install = @{
        Name            = $Name
        DataDir         = $dataDir
        Root            = if ($parent -and (Split-Path -Leaf $parent) -eq 'PCWatch') { $parent } else { $null }
        ScriptPath      = $ScriptPath
        InstallPath     = $install
        ModuleSource    = $PSScriptRoot
        ModuleTarget    = $modDir
        TaskArgs        = ConvertTo-PCWatchArgumentString $args0
        IntervalMinutes = $IntervalMinutes
        Description     = $Description
        HadOldScript    = $false
        CopiedScript    = $false
        HadOldModule    = $false
        CopiedModule    = $false
        CreatedEventSrc = $false
        OldTaskXml      = $null
    }

    $checks = @(Get-PCWatchBaseChecks $StateType) + @(
        [pscustomobject]@{ State = $st.ScheduledTasksAvailable; Phase = 'Preflight'
            Test = { Test-PCWatchScheduledTasks }
            Hint = 'ScheduledTasks module missing' }
        [pscustomobject]@{ State = $st.TaskExists; Phase = 'Post'
            Test = { Test-PCWatchTask $script:Install.Name }
            Hint = 'Scheduled task not found after registering' }
        [pscustomobject]@{ State = $st.TaskRunsCleanly; Phase = 'Post'; Optional = $true
            Test = { Invoke-PCWatchTaskTestRun $script:Install.Name }
            Hint = 'first run did not end with 0 - see the log in <DataDir>\logs' }
    )

    $tasks = @(
        # must come before the copy: nobody but admins/SYSTEM may change what SYSTEM runs.
        # No Undo on purpose - tighter permissions on our own folders are harmless if the
        # install fails, and the old (possibly user-owned) state must not come back.
        [pscustomobject]@{ State = $st.DataDirLocked; Phase = 'Prepare'
            Run    = {
                if ($script:Install.Root) { Set-PCWatchLockdown $script:Install.Root -NoRecurse }
                Set-PCWatchLockdown $script:Install.DataDir }
            # throws with the reason; a folder that cannot be secured stops the install before any
            # file is copied and before the task is touched
            Verify = { Assert-PCWatchCodePath $script:Install.DataDir $script:Install.Root } }

        [pscustomobject]@{ State = $st.ScriptInstalled; Phase = 'Prepare'
            Requires = $st.DataDirLocked
            Run    = { Install-PCWatchFiles }
            # same bytes as the source, and still nothing below DataDir that others could change
            Verify = {
                (Test-PCWatchInstalledCode) -and
                (Assert-PCWatchCodePath $script:Install.DataDir $script:Install.Root) }
            Undo   = { Undo-PCWatchFiles }
            Commit = {
                Remove-Item -LiteralPath "$($script:Install.InstallPath).bak" -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath "$($script:Install.ModuleTarget).bak" -Recurse -Force -ErrorAction SilentlyContinue } }

        [pscustomobject]@{ State = $st.EventSourceReady; Phase = 'Prepare'
            Run    = {
                if (-not (Test-PCWatchEventSource $script:Install.Name)) {
                    New-PCWatchEventSource $script:Install.Name
                    $script:Install.CreatedEventSrc = $true
                } }
            Verify = { Test-PCWatchEventSource $script:Install.Name }
            Undo   = {
                if ($script:Install.CreatedEventSrc -and (Test-PCWatchEventSource $script:Install.Name)) {
                    Remove-PCWatchEventSource $script:Install.Name } } }

        [pscustomobject]@{ State = $st.TaskRegistered; Phase = 'Execute'
            Requires = [long]$st.ScriptInstalled -bor [long]$st.EventSourceReady
            Run    = {
                if (Test-PCWatchTask $script:Install.Name) { $script:Install.OldTaskXml = Export-PCWatchTask $script:Install.Name }
                Register-PCWatchTask -Name $script:Install.Name -Arguments $script:Install.TaskArgs `
                    -IntervalMinutes $script:Install.IntervalMinutes -Description $script:Install.Description }
            Undo   = {
                if ($script:Install.OldTaskXml) { Restore-PCWatchTask $script:Install.Name $script:Install.OldTaskXml }
                else { Unregister-PCWatchTask $script:Install.Name } } }
    )

    New-PCWatchContext -StateType $StateType -Checks $checks -Tasks $tasks
}

function Test-SamePath ([string]$A, [string]$B) {
    [IO.Path]::GetFullPath($A).TrimEnd('\', '/') -eq [IO.Path]::GetFullPath($B).TrimEnd('\', '/')
}

# Copy the script and this module into DataDir; old copies go to .bak first.
function Install-PCWatchFiles {
    $i = $script:Install
    New-Item -ItemType Directory -Path $i.DataDir -Force | Out-Null
    if (-not (Test-SamePath $i.ScriptPath $i.InstallPath)) {
        if (Test-Path -LiteralPath $i.InstallPath) {
            Copy-Item -LiteralPath $i.InstallPath -Destination "$($i.InstallPath).bak" -Force
            $i.HadOldScript = $true
        }
        $i.CopiedScript = $true
        Copy-Item -LiteralPath $i.ScriptPath -Destination $i.InstallPath -Force
    }
    if (-not (Test-SamePath $i.ModuleSource $i.ModuleTarget)) {
        $bak = "$($i.ModuleTarget).bak"
        if (Test-Path -LiteralPath $i.ModuleTarget) {
            if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Recurse -Force }
            Move-Item -LiteralPath $i.ModuleTarget -Destination $bak
            $i.HadOldModule = $true
        }
        $i.CopiedModule = $true
        New-Item -ItemType Directory -Path $i.ModuleTarget -Force | Out-Null
        foreach ($f in 'PCWatch.Core.psd1', 'PCWatch.Core.psm1') {
            Copy-Item -LiteralPath (Join-Path $i.ModuleSource $f) -Destination (Join-Path $i.ModuleTarget $f) -Force
        }
    }
}

# Undo of Install-PCWatchFiles: idempotent, copes with a half-done copy.
function Undo-PCWatchFiles {
    $i = $script:Install
    if ($i.CopiedScript) {
        if ($i.HadOldScript -and (Test-Path -LiteralPath "$($i.InstallPath).bak")) {
            Move-Item -LiteralPath "$($i.InstallPath).bak" -Destination $i.InstallPath -Force
        } elseif (-not $i.HadOldScript) {
            Remove-Item -LiteralPath $i.InstallPath -Force -ErrorAction SilentlyContinue
        }
        $i.CopiedScript = $false
    }
    if ($i.CopiedModule) {
        Remove-Item -LiteralPath $i.ModuleTarget -Recurse -Force -ErrorAction SilentlyContinue
        if ($i.HadOldModule -and (Test-Path -LiteralPath "$($i.ModuleTarget).bak")) {
            Move-Item -LiteralPath "$($i.ModuleTarget).bak" -Destination $i.ModuleTarget
        }
        $i.CopiedModule = $false
    }
}

function New-PCWatchUninstallContext {
    <#
    .SYNOPSIS
        Removes the script's scheduled task (Undo re-registers the exported definition).
        Logs, status files and the installed copy stay.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][type]$StateType, [Parameter(Mandatory)][string]$Name)
    $st = Get-StateMap $StateType $script:UninstallStateNames
    $script:Install = @{ Name = $Name; OldTaskXml = $null }

    $checks = @(Get-PCWatchBaseChecks $StateType) + @(
        [pscustomobject]@{ State = $st.ScheduledTasksAvailable; Phase = 'Preflight'
            Test = { Test-PCWatchScheduledTasks }
            Hint = 'ScheduledTasks module missing' }
        [pscustomobject]@{ State = $st.TaskGone; Phase = 'Post'
            Test = { -not (Test-PCWatchTask $script:Install.Name) }
            Hint = 'Scheduled task still exists' }
    )
    $tasks = @(
        [pscustomobject]@{ State = $st.TaskRemoved; Phase = 'Execute'
            Run  = {
                if (Test-PCWatchTask $script:Install.Name) {
                    $script:Install.OldTaskXml = Export-PCWatchTask $script:Install.Name
                    Unregister-PCWatchTask $script:Install.Name
                } }
            Undo = {
                if ($script:Install.OldTaskXml -and -not (Test-PCWatchTask $script:Install.Name)) {
                    Restore-PCWatchTask $script:Install.Name $script:Install.OldTaskXml
                } } }
    )
    New-PCWatchContext -StateType $StateType -Checks $checks -Tasks $tasks
}

# === Findings and collectors ================================================
# One finding shape for every diagnostic script, and a registry of collectors: a collector is
# one check that reads data (Reader), turns it into findings (Analyser) and may add plain
# detail lines for the log (Details). The runner isolates each collector, so one that throws
# or finds no data is listed as not checked instead of stopping the run. A script registers
# its collectors in code or loads them from files (see Import-PCWatchCollectorFile).

$script:FindingSchema = 1

function Get-PCWatchFindingId ([string]$Category, [string]$Title) {
    # Stable across runs: digits in the title (counts, days, ports) are masked, so "3 expired
    # certificates" and "4 expired certificates" are the same finding. Names inside a title
    # still change the id; pass -Id to New-PCWatchFinding where that matters.
    $norm = (($Title -replace '\d+', '#').ToLowerInvariant() -replace '\s+', ' ').Trim()
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($norm)) } finally { $sha.Dispose() }
    $slug = ($Category.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    '{0}.{1}' -f $slug, (-join ($h[0..3] | ForEach-Object { $_.ToString('x2') }))
}

function New-PCWatchFinding {
    param(
        [Parameter(Mandatory)][string]$Category, [Parameter(Mandatory)][string]$Level, [Parameter(Mandatory)][string]$Title,
        [string[]]$Actions = @(), [string]$Id, [string]$Cause, $Evidence = $null, [string]$Source
    )
    [pscustomobject][ordered]@{
        Schema = $script:FindingSchema
        Id = $(if ($Id) { $Id } else { Get-PCWatchFindingId $Category $Title })
        Category = $Category; Level = $Level; Title = $Title; Actions = @($Actions)
        Cause = $Cause; Evidence = $Evidence; Source = $Source
    }
}

function New-PCWatchCollectorRegistry { [pscustomobject]@{ Collectors = [Collections.Generic.List[object]]::new() } }

function Register-PCWatchCollector {
    # Reader, Analyser and Details are scriptblocks, or command names that the runner's -Invoker calls.
    # -When decides per run whether the collector takes part (it gets the context); omitted = always.
    param(
        [Parameter(Mandatory)]$Registry, [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Reader, [Parameter(Mandatory)]$Analyser, $Details, [scriptblock]$When
    )
    if (@($Registry.Collectors | Where-Object { $_.Name -eq $Name }).Count) { throw "Collector '$Name' is already registered." }
    $Registry.Collectors.Add([pscustomobject]@{ Name = $Name; Reader = $Reader; Analyser = $Analyser; Details = $Details; When = $When })
}

function Import-PCWatchCollectorFile ($Registry, [string]$Path) {
    # A collector file is a .ps1 that outputs one or more hashtables: Name, Reader, Analyser and
    # optionally Details and When (scriptblocks). It runs with the rights of the script: load only
    # files that ship with the library.
    foreach ($d in @(& $Path)) {
        Register-PCWatchCollector -Registry $Registry -Name $d['Name'] -Reader $d['Reader'] -Analyser $d['Analyser'] -Details $d['Details'] -When $d['When']
    }
}

function Import-PCWatchCollectors ($Registry, [string]$Directory) {
    # Every *.ps1 of a folder, sorted by name. A file that fails to load is reported by name and skipped.
    $failed = [Collections.Generic.List[string]]::new()
    if (Test-Path -LiteralPath $Directory -PathType Container) {
        foreach ($f in @(Get-ChildItem -LiteralPath $Directory -Filter '*.ps1' -File | Sort-Object Name)) {
            try { Import-PCWatchCollectorFile $Registry $f.FullName } catch { $failed.Add($f.Name) }
        }
    }
    return $failed.ToArray()
}

function Invoke-PCWatchCollectors {
    param([Parameter(Mandatory)]$Registry, $Ctx, [scriptblock]$Progress = {}, [scriptblock]$Invoker)
    # -Invoker: how to call a collector part that is a command name, as { param($Name, $Argument) ... }.
    # The caller supplies it because only the caller's scope can see its own functions (and Pester mocks).
    $named = $Invoker
    $call = { param($Part, [object[]]$Arguments) if ($Part -is [scriptblock]) { & $Part @Arguments } else { & $named $Part @Arguments } }
    $findings = [Collections.Generic.List[object]]::new()
    $notChecked = [Collections.Generic.List[string]]::new()
    $notApplicable = [Collections.Generic.List[string]]::new()
    $details = [Collections.Generic.List[object]]::new()
    $active = @($Registry.Collectors | Where-Object { !$_.When -or (& $_.When $Ctx) })
    $i = 0
    foreach ($c in $active) {
        $i++
        & $Progress $i $active.Count $c.Name
        try {
            $raw = & $call $c.Reader @($Ctx)
            if ($null -eq $raw) { $notChecked.Add($c.Name); continue }
            if ($raw.PSObject.Properties['NotApplicable']) { $notApplicable.Add($c.Name); continue }   # e.g. no battery in a desktop
            foreach ($f in @(& $call $c.Analyser @($raw, $Ctx))) {
                if (!$f.PSObject.Properties['Source']) { $f | Add-Member -NotePropertyName Source -NotePropertyValue $c.Name }
                elseif (!$f.Source) { $f.Source = $c.Name }
                if (!$f.PSObject.Properties['Id']) { $f | Add-Member -NotePropertyName Id -NotePropertyValue (Get-PCWatchFindingId $f.Category $f.Title) }
                $findings.Add($f)
            }
            if ($c.Details) { $details.Add([pscustomobject]@{ Name = $c.Name; Lines = @(& $call $c.Details @($raw, $Ctx)) }) }
        } catch { $notChecked.Add($c.Name) }
    }
    return [pscustomobject]@{ Findings = $findings.ToArray(); NotChecked = $notChecked.ToArray(); NotApplicable = $notApplicable.ToArray(); Details = $details.ToArray(); Modules = $active.Count }
}

# =============================================================================
# Anonymising text (log files that leave the PC)
# =============================================================================

# Words that are never treated as a person's or computer's name, even if an account is called that:
# masking them everywhere would make a log unreadable. The account folder itself is still masked.
$script:AnonStopWords = @('admin', 'administrator', 'all', 'app', 'authenticator', 'benutzer', 'config', 'data', 'debug',
    'default', 'desktop', 'elster', 'error', 'false', 'file', 'files', 'guest', 'home', 'host', 'info', 'java', 'laptop',
    'local', 'localhost', 'log', 'main', 'microsoft', 'none', 'null', 'owner', 'public', 'root', 'server', 'service',
    'system', 'temp', 'test', 'token', 'trace', 'true', 'unknown', 'user', 'users', 'warn', 'windows', 'workgroup')

$script:AnonPlaceholder = '^["''\s]*(?:<[A-Z]+(?:-\d+)?>["''\s]*)+$'

# Type, pattern with the group v = the part that is replaced, optional Keep = values that stay readable.
# The order matters: structured data first, then addresses, numbers and random-looking strings.
$script:AnonRules = @(
    @{ Type = 'BLOB';   Rx = '(?s)(?<v>-----BEGIN [^-\r\n]+-----.*?(?:-----END [^-\r\n]+-----|\z))' }
    @{ Type = 'SECRET'; Rx = '(?im)(?:authorization|cookie)["'']?\s*[=:]\s*(?<v>\S[^\r\n]*)' }
    @{ Type = 'TEXT';   Rx = '(?i)<(?:[\w.-]+:)?[\w.-]+(?:\s[^<>]*)?>(?<v>[^<>\r\n]*[^<>\s][^<>\r\n]*)</' }
    # secrets: up to the end of the line, because a password may hold any separator
    @{ Type = 'SECRET'; Rx = '(?i)(?:pass(?:word|wort|phrase)|kennwort|(?<![a-z])(?:pwd|pin|puk)|(?-i:Pin|PIN|Pwd)|secret|token|api[-_ ]?key|session(?:[-_ ]?id)?|challenge|nonce|signature|signatur)["'']?\s*(?:=>|[=:])\s*(?<v>"(?:\\.|[^"\\\r\n])*"|''[^''\r\n]*''|[^\s"''][^\r\n]*)' }
    @{ Type = 'SECRET'; Rx = '(?i)\bbearer\s+(?<v>[^\s"''<>]+)' }
    @{ Type = 'SECRET'; Rx = '://(?<v>[^/\s"''<>]+)@' }
    @{ Type = 'QUERY';  Rx = '://[^\s"''?#]+[?#](?<v>[^\s"''<>]+)' }
    @{ Type = 'MAIL';   Rx = '(?<v>[\p{L}\d._%+-]+@[\p{L}\d-]+(?:\.[\p{L}\d-]+)+)' }
    @{ Type = 'NAME';   Rx = '(?i)[\\/](?:users|benutzer|home|dokumente und einstellungen|documents and settings)[\\/]+(?:(?<v>[^\\/:*?"<>|,;\r\n]{1,64})(?=[\\/])|(?<v>[^\\/\s:*?"''<>|,;)\]]+))'
       Keep = '^(?:public|default|default user|all users)$' }
    @{ Type = 'HOST';   Rx = '(?<![\\\w:])\\\\{1,3}(?<v>[\p{L}\d._-]+\\+[^\\\s"''<>|]+)' }
    @{ Type = 'FILE';   Rx = '(?i)(?:(?<=[\\/])(?<v>[^\\/:*?"<>|\r\n]+)|(?<=["''])(?<v>[^\\/:*?"''<>|\r\n]+)|(?<v>[^\\/\s:*?"''<>|=]+))\.(?:pfx|p12|cer|crt|pem|key|jks|elfo|esl)(?!\w)' }
    # distinguished names in certificates
    @{ Type = 'DN';     Rx = '(?<![\w.])(?:CN|OU|O|L|ST|S|C|DC|SN|GN|G|T|E|UID|(?i:serialnumber|givenname|surname|street|emailaddress|postalcode|title)|(?:OID\.)?\d+(?:\.\d+){3,})\s?=\s?(?<v>"[^"\r\n]*"|(?:\\.|[^,+\]\r\n"\\])+)' }
    @{ Type = 'NAME';   Rx = '(?i)(?:(?<![\p{L}.])(?:user(?:[-_. ]?(?:name|id))?|benutzer(?:name|konto|kennung)?|login|account(?:[-_ ]?(?:id|name))?|konto(?:nummer|[-_ ]?id)?|vorname|nachname|name|inhaber|owner|holder|subject|issuer|alias|label|kurzname|firma|organisation|stra(?:sse|\u00dfe)|ort|plz|geburtsdatum|telefon|serial(?:[-_ ]?(?:number|no|nr))?|seriennummer|steuer[-_ ]?(?:nummer|id|nr)|idnr|computer[-_ ]?name|machine)|(?-i:User(?:[Nn]ame|Id)?|Alias|Serial(?:Number)?|Login|Account(?:Id)?|Owner))["'']?\s*(?:=>|[=:])\s*(?<v>"[^"\r\n]*"|''[^''\r\n]*''|[^\s,;"''\])}][^,;"\])}\r\n]*)'
       Keep = '^["'']?(?:null|true|false|none|unknown|\d{1,4})["'']?$' }
    # computers and addresses
    @{ Type = 'HOST';   Rx = '://(?:[^/\s@]*@)?(?<v>[\p{L}\d][\p{L}\d._-]*)'; Host = $true }
    @{ Type = 'HOST';   Rx = '(?i)(?:(?<![\p{L}])|(?-i:(?<=[a-z])(?=H)))host(?:name)?["'']?\s*[=:]\s*["'']?(?<v>[\p{L}\d][\p{L}\d._-]*)'; Host = $true }
    @{ Type = 'HOST';   Rx = '(?:UnknownHostException|NoRouteToHostException):\s*(?<v>[\p{L}\d][\p{L}\d._-]*)'; Host = $true }
    @{ Type = 'HOST';   Rx = '(?<![\p{L}\d._-])(?<v>[\p{L}\d][\p{L}\d._-]*)/(?=\d{1,3}(?:\.\d{1,3}){3})'; Host = $true }
    @{ Type = 'HOST';   Rx = '(?i)(?<![\p{L}\d._@$-])(?<v>(?:[\p{L}\d-]+\.)+(?:de|com|net|org|eu|info|at|ch|local|lan|intern|internal|corp|home|box|arpa))(?![\p{L}\d_$(=-]|\.[\p{L}\d])'; Host = $true }
    @{ Type = 'HOST';   Rx = '(?i)(?<![\p{L}\d._$@-])(?!(?:port|pid|code|thread|error|line|id|size|length|status|time|timeout|version|localhost)[=:])(?<v>\p{L}[\p{L}\d-]*):\d{4,5}(?![\d.])' ; Host = $true }
    @{ Type = 'IP';     Rx = '(?<![\d.])(?<v>\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)'; Keep = '^(?:127\.|0\.0\.0\.0$|255\.)' }
    @{ Type = 'IP';     Rx = '(?i)(?<![0-9a-z:])(?<v>(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:)+(?::[0-9a-f]{1,4})+|(?:[0-9a-f]{1,4}:){2,7}:)(?![0-9a-z:])' }
    # identifiers, keys, fingerprints, card answers
    @{ Type = 'ID';     Rx = '(?i)(?<![0-9a-z])(?<v>[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?![0-9a-z])' }
    @{ Type = 'ID';     Rx = '(?<v>S-1-\d+(?:-\d+){3,})' }
    @{ Type = 'ID';     Rx = '(?i)(?<![0-9a-z])(?<v>[0-9a-f]{2}([: -])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4,})(?![0-9a-z])' }
    @{ Type = 'ID';     Rx = '(?i)(?<![0-9a-z])(?<v>(?:0x)?[0-9a-f]{12,})(?![0-9a-z])' }
    @{ Type = 'ID';     Rx = '(?i)(?<![0-9a-z])(?<v>(?:0x)?(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,11})(?![0-9a-z])'; Keep = '^0x[8C][0-9a-fA-F]{7}$' }
    @{ Type = 'BLOB';   Rx = '(?<![\w+/=-])(?=[\w+/-]*\d)(?=[\w+/-]*[a-z])(?=[\w+/-]*[A-Z])(?<v>[A-Za-z0-9_+/-]{24,}={0,2})' }
    # numbers: bank account, German tax numbers, phone, any other long number
    @{ Type = 'NUMBER'; Rx = '(?<![A-Za-z\d])(?<v>[A-Z]{2}\d{2}(?: ?[0-9A-Z]{4}){3,7}(?: ?[0-9A-Z]{1,3})?)(?![A-Za-z\d])' }
    @{ Type = 'NUMBER'; Rx = '(?<![\d.:-])(?<v>\d{2,5}[/ ]\d{3,4}[/ ]\d{3,5}(?:[/ ]\d{1,3})?)(?![\d:-])' }
    @{ Type = 'NUMBER'; Rx = '(?<![\d.:,/-])(?<v>(?:\+\d{2}[ (/-]*\d{2,5}|0\d{2,5})[ )/-]+\d{3,}(?:[ -]?\d+)*)(?![\d:])' }
    @{ Type = 'NUMBER'; Rx = '(?<!\d|0[xX][0-9a-fA-F]{0,8})(?<v>\d{6,})(?!\d)'; Number = $true }
)

function Get-AnonNamePattern ([string]$Word) {
    # One word in every spelling a log may hold: as is, umlauts as ae/oe/ue/ss, URL-encoded and
    # UTF-8 read as Latin-1. Four letters and more match anywhere (max_elster.pfx), shorter ones only alone.
    $forms = [Collections.Generic.List[string]]::new()
    $forms.Add($Word)
    $plain = $Word
    foreach ($p in @(@(0xE4, 'ae'), @(0xF6, 'oe'), @(0xFC, 'ue'), @(0xC4, 'Ae'), @(0xD6, 'Oe'), @(0xDC, 'Ue'), @(0xDF, 'ss'))) {
        $plain = $plain.Replace([string][char]$p[0], $p[1])
    }
    $forms.Add($plain)
    $forms.Add([uri]::EscapeDataString($Word))
    $forms.Add([Text.Encoding]::GetEncoding(28591).GetString([Text.Encoding]::UTF8.GetBytes($Word)))
    $rx = '(?:' + (@($forms | Select-Object -Unique | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
    if ($Word.Length -lt 4) { return '(?<![\p{L}\d])' + $rx + '(?![\p{L}\d])' }
    return $rx
}

function Add-AnonName ($Anonymizer, [string]$Type, [string]$Name) {
    # A person: the whole name and each of its words. A computer: the whole name and the part before the first dot.
    $words = [Collections.Generic.List[string]]::new()
    $words.Add($Name.Trim())
    if ($Type -eq 'HOST') { $words.Add(($Name.Trim() -split '\.')[0]) }
    else { foreach ($w in @($Name -split '[\s,;.@\\/"''()_-]+')) { $words.Add($w) } }
    foreach ($w in $words) {
        if ($w.Length -lt 2 -or $w -match '^\d{1,5}$' -or $script:AnonStopWords -contains $w -or $w -match '[<>]') { continue }
        $key = $w.ToLowerInvariant()
        if (!$Anonymizer.Names.ContainsKey($key)) {
            $Anonymizer.Names[$key] = [pscustomobject]@{ Type = $Type; Word = $w; Rx = [regex]::new((Get-AnonNamePattern $w), 'IgnoreCase, CultureInvariant') }
        }
    }
}

function Get-AnonToken ($Anonymizer, [string]$Type, [string]$Value) {
    # The same value always gets the same placeholder, so a log stays readable. Secrets get no number:
    # nobody should see that two of them are equal.
    $Anonymizer.Counts[$Type] = 1 + [int]$Anonymizer.Counts[$Type]
    if ($Type -in 'SECRET', 'BLOB', 'QUERY', 'TEXT') { return "<$Type>" }
    $key = $Type + '|' + $Value.Trim('"', "'", ' ').ToLowerInvariant()
    if (!$Anonymizer.Map.ContainsKey($key)) {
        $Anonymizer.Next[$Type] = 1 + [int]$Anonymizer.Next[$Type]
        $Anonymizer.Map[$key] = '<{0}-{1}>' -f $Type, $Anonymizer.Next[$Type]
    }
    return $Anonymizer.Map[$key]
}

function Invoke-AnonRule ($Anonymizer, [string]$Text, [regex]$Rx, [string]$Type, $Rule, [ref]$Changed) {
    $found = $Rx.Matches($Text)
    if ($found.Count -eq 0) { return $Text }
    $sb = [Text.StringBuilder]::new($Text.Length)
    $pos = 0
    foreach ($m in $found) {
        $g = if ($Rule) { $m.Groups['v'] } else { $m }
        $v = $g.Value
        if ($v -cmatch $script:AnonPlaceholder) { continue }
        if ($Rule) {
            if ($Rule['Keep'] -and $v -match $Rule.Keep) { continue }
            if ($Rule['Host'] -and ($v -match $Anonymizer.KeepHosts -or $v -match '^\d{1,3}(?:\.\d{1,3}){3}$')) { continue }   # addresses: rule IP
            if ($Rule['Number'] -and $Anonymizer.KeepNumbers -and $v -match $Anonymizer.KeepNumbers) { continue }
        }
        $null = $sb.Append($Text.Substring($pos, $g.Index - $pos))   # Append(string, int, int) copies all of $Text each time
        # an item in quotes keeps its quotes
        $q = if ($v.Length -ge 2 -and $v[0] -eq $v[$v.Length - 1] -and $v[0] -in [char]'"', [char]"'") { [string]$v[0] } else { '' }
        $null = $sb.Append($q).Append((Get-AnonToken $Anonymizer $Type $v)).Append($q)
        $pos = $g.Index + $g.Length
        $Changed.Value = $true
    }
    $null = $sb.Append($Text.Substring($pos))
    return $sb.ToString()
}

function New-PCWatchAnonymizer {
    <#
    .SYNOPSIS
        Rules and memory for ConvertTo-PCWatchAnonymousText.
    .PARAMETER Names
        Known names of people and accounts. Split into words; every word is masked wherever it appears.
    .PARAMETER Hosts
        Known names of this PC, its domain and other computers.
    .PARAMETER KeepHosts
        Regular expression: host names that stay readable. localhost always does.
    .PARAMETER KeepNumbers
        Regular expression: long numbers that stay readable (for example a program's error codes).
    #>
    param([string[]]$Names = @(), [string[]]$Hosts = @(), [string]$KeepHosts, [string]$KeepNumbers)
    $a = [pscustomobject]@{
        Names = @{}; Map = @{}; Next = @{}; Counts = @{}; KeepNumbers = $KeepNumbers
        KeepHosts = $(if ($KeepHosts) { "^localhost$|$KeepHosts" } else { '^localhost$' })
        Rules = @($script:AnonRules | ForEach-Object { [pscustomobject]@{ Rule = $_; Rx = [regex]::new($_.Rx, 'CultureInvariant') } })
    }
    foreach ($n in @($Names)) { if ($n) { Add-AnonName $a 'NAME' $n } }
    foreach ($h in @($Hosts)) { if ($h) { Add-AnonName $a 'HOST' $h } }
    return $a
}

function ConvertTo-PCWatchAnonymousText {
    <#
    .SYNOPSIS
        Replaces personal data in a text with placeholders such as <NAME-1>, or throws.
    .DESCRIPTION
        Masks names, accounts, mail and network addresses, computers, passwords and other secrets,
        certificate subjects, serial numbers, tax and bank numbers, keys and random-looking strings.
        Account names found in the text itself (C:\Users\..., user=...) are then masked everywhere.
        The result is run through all rules again until nothing is found any more; if that does not
        settle, the function throws, so an unsafe text is never returned. A name that is neither
        known (-Names) nor in one of the known places cannot be recognised: look at the result.
    #>
    param([Parameter(Mandatory)]$Anonymizer, [AllowEmptyString()][string]$Text)
    if (!$Text) { return '' }
    # learn account names from the text before anything is replaced
    foreach ($m in [regex]::Matches($Text, '(?i)[\\/](?:users|benutzer|home)[\\/]+([^\\/:*?"<>|,;\r\n]{1,64})(?=[\\/])')) { Add-AnonName $Anonymizer 'NAME' $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($Text, '(?i)(?<![\p{L}.])(?:user[-_. ]?name|user|benutzer(?:name|konto)?|vorname|nachname|proxyuser)["'']?\s*[=:]\s*["'']?([\p{L}\d._-]{2,64})')) { Add-AnonName $Anonymizer 'NAME' $m.Groups[1].Value }
    foreach ($pass in 1..4) {
        $changed = $false
        foreach ($r in $Anonymizer.Rules) { $Text = Invoke-AnonRule $Anonymizer $Text $r.Rx $r.Rule.Type $r.Rule ([ref]$changed) }
        foreach ($n in @($Anonymizer.Names.Values | Sort-Object { -$_.Word.Length }, Word)) { $Text = Invoke-AnonRule $Anonymizer $Text $n.Rx $n.Type $null ([ref]$changed) }
        if (!$changed) { return $Text }
    }
    throw 'The text could not be anonymised completely.'
}

Export-ModuleMember -Function @(
    # engine
    'New-PCWatchContext', 'Invoke-PCWatchPreflight', 'Invoke-PCWatchPrepare', 'Invoke-PCWatchExecute',
    'Invoke-PCWatchRun', 'Invoke-PCWatchScript', 'Assert-PCWatchStateType', 'Get-PCWatchBaseChecks'
    # run record
    'New-PCWatchRunRecord', 'Test-PCWatchShouldNotify', 'Format-PCWatchMessage', 'Complete-PCWatchRun',
    'Invoke-PCWatchHousekeeping', 'Get-PCWatchRollbackStatus'
    # system access
    'Test-PCWatchWindows', 'Test-PCWatchAdmin', 'Write-PCWatchEvent', 'Send-PCWatchNotification'
    # installer
    'New-PCWatchInstallContext', 'New-PCWatchUninstallContext', 'ConvertTo-PCWatchArgumentString'
    # findings and collectors
    'New-PCWatchFinding', 'Get-PCWatchFindingId', 'New-PCWatchCollectorRegistry', 'Register-PCWatchCollector',
    'Import-PCWatchCollectorFile', 'Import-PCWatchCollectors', 'Invoke-PCWatchCollectors'
    # anonymising text
    'New-PCWatchAnonymizer', 'ConvertTo-PCWatchAnonymousText'
)
