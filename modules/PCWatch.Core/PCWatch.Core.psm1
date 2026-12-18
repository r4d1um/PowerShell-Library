# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# PCWatch.Core - the shared part of every PCWatch script:
#   engine     shared state bitmask -> Preflight -> Prepare -> Execute -> Post,
#              commit or rollback, exit codes 10/20/30/40 (+5 when an Undo failed)
#   report     coloured [ OK ]/[FAIL] tables, banner, transcript
#   run record JSONL status line per run, last.json (temp file + rename), event log,
#              notification only on repairs, new findings and status changes, housekeeping
#   log sink   central log receiver: Set-PCWatchLogSink once, Send-PCWatchLog, every run's status line,
#              Get-PCWatchLog / Get-PCWatchLogSource read it back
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
function Set-PCWatchLockdown ([string]$Path, [switch]$NoRecurse) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $owner = @($Path, '/setowner', '*S-1-5-32-544', '/C', '/Q')
    if (-not $NoRecurse) { $owner += '/T' }
    $calls = [System.Collections.Generic.List[object]]::new()
    $calls.Add($owner)
    $calls.Add(@($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F',
                 '*S-1-5-32-545:(OI)(CI)RX', '/Q'))
    if (-not $NoRecurse) { $calls.Add(@((Join-Path $Path '*'), '/reset', '/T', '/C', '/Q')) }
    foreach ($a in $calls) {
        $out = & icacls.exe @a 2>&1
        if ($LASTEXITCODE -ne 0 -and $a[1] -ne '/reset') { throw "icacls $($a[1]) failed: $out" }
    }
}

function Test-PCWatchLockdown ([string]$Path) {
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

# =============================================================================
# Log sink: send log entries to a central receiver (e.g. the logsink container)
# =============================================================================
# Configured once per PC with Set-PCWatchLogSink (as Administrator): URL and token in
# %ProgramData%\PCWatch\logsink.json, readable only by SYSTEM and Administrators (the token is
# a secret). Every PCWatch script then sends its status line after each run (Complete-PCWatchRun);
# any script can send its own entries with Send-PCWatchLog. Order, highest first:
#   1. -Url / -Token passed to Send-PCWatchLog
#   2. environment variables PCWATCH_LOGSINK_URL / PCWATCH_LOGSINK_TOKEN
#   3. the config file (PCWATCH_LOGSINK_CONFIG names another file)
# Contract of the receiver: POST <url> with 'Authorization: Bearer <token>' and a JSON array of
# entries {source, host, time, level, message, fields}; the answer is {"accepted": n}.

function Get-PCWatchLogSinkPath {
    <# .SYNOPSIS The log sink's config file: PCWATCH_LOGSINK_CONFIG, else %ProgramData%\PCWatch\logsink.json ('' when neither exists). #>
    if ($env:PCWATCH_LOGSINK_CONFIG) { return [string]$env:PCWATCH_LOGSINK_CONFIG }
    if ($env:ProgramData) { return (Join-Path $env:ProgramData 'PCWatch\logsink.json') }
    ''
}

function Test-PCWatchLogSinkUrl ([string]$Url) {
    $u = $null
    [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u) -and $u.Scheme -in 'http', 'https' -and $u.Host
}

# Only SYSTEM and Administrators may read or change the file (no inherited rights).
function Protect-PCWatchSecretFile ([string]$Path) {
    if (-not (Test-PCWatchWindows)) { return }
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.SecurityIdentifier]$sid, 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-PCWatchLogSink {
    <#
    .SYNOPSIS
        Configures the central log receiver for every PCWatch script on this PC.
    .DESCRIPTION
        Writes URL, token and switch to the config file (Get-PCWatchLogSinkPath), readable only by
        SYSTEM and Administrators; run it as Administrator. The file is written under a temporary
        name, protected, then renamed, so the token is never readable by other users.
    .EXAMPLE
        Set-PCWatchLogSink -Url 'http://<server>:<port>/api/v1/logs' -Token '<token>'
    .EXAMPLE
        Set-PCWatchLogSink -Disable      # keep URL and token, stop sending
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Set')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Set')][string]$Url,
        [Parameter(Mandatory, ParameterSetName = 'Set')][string]$Token,
        [Parameter(ParameterSetName = 'Set')][ValidateRange(1, 120)][int]$TimeoutSec = 10,
        [Parameter(ParameterSetName = 'Set')][ValidateSet('All', 'Changes')][string]$Runs = 'All',
        [Parameter(Mandatory, ParameterSetName = 'Disable')][switch]$Disable,
        [Parameter(Mandatory, ParameterSetName = 'Enable')][switch]$Enable,
        [string]$Path = (Get-PCWatchLogSinkPath)
    )
    if (-not $Path) { throw 'No config path: set PCWATCH_LOGSINK_CONFIG or pass -Path.' }
    if ($PSCmdlet.ParameterSetName -eq 'Set') {
        if (-not (Test-PCWatchLogSinkUrl $Url)) { throw "-Url must be an absolute http(s) URL, e.g. http://<server>:<port>/api/v1/logs" }
        if ($Token.Trim().Length -lt 16) { throw '-Token must have at least 16 characters (the receiver refuses shorter ones).' }
        if ($Token -match '\s') { throw '-Token must not contain spaces.' }
        $cfg = [ordered]@{ url = $Url; token = $Token; enabled = $true; timeoutSec = $TimeoutSec; runs = $Runs.ToLowerInvariant() }
    } else {
        if (-not (Test-Path -LiteralPath $Path)) { throw "No log sink configured yet ($Path): run Set-PCWatchLogSink -Url ... -Token ... first." }
        $old = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $cfg = [ordered]@{ url = [string]$old.url; token = [string]$old.token; enabled = ([bool]$Enable -and -not $Disable)
                           timeoutSec = [int](Get-Field $old 'timeoutSec' 10); runs = [string](Get-Field $old 'runs' 'all') }
    }
    if (-not $PSCmdlet.ShouldProcess($Path, 'write log sink config')) { return }
    $dir = Split-Path -Parent $Path
    if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $tmp = "$Path.tmp"
    Set-Content -LiteralPath $tmp -Value '' -NoNewline
    Protect-PCWatchSecretFile $tmp       # protected before the token goes in
    Set-Content -LiteralPath $tmp -Value ($cfg | ConvertTo-Json -Compress)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
    Get-PCWatchLogSink -Path $Path
}

function Get-PCWatchLogSink {
    <#
    .SYNOPSIS
        The log sink as the scripts will use it (environment variables before the config file).
        Never shows the token, only whether one is set.
    #>
    [CmdletBinding()]
    param([string]$Path = (Get-PCWatchLogSinkPath), [switch]$IncludeToken)
    $cfg = $null
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        try { $cfg = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json } catch { throw "Log sink config $Path is not valid JSON: $($_.Exception.Message)" }
    }
    $url   = if ($env:PCWATCH_LOGSINK_URL)   { [string]$env:PCWATCH_LOGSINK_URL }   else { [string](Get-Field $cfg 'url' '') }
    $token = if ($env:PCWATCH_LOGSINK_TOKEN) { [string]$env:PCWATCH_LOGSINK_TOKEN } else { [string](Get-Field $cfg 'token' '') }
    $out = [ordered]@{
        Url        = $url
        Enabled    = [bool](Get-Field $cfg 'enabled' ($null -ne $cfg -or [bool]$env:PCWATCH_LOGSINK_URL)) -and [bool]$url -and [bool]$token
        TokenSet   = [bool]$token
        TimeoutSec = [int](Get-Field $cfg 'timeoutSec' 10)
        Runs       = [string](Get-Field $cfg 'runs' 'all')
        Path       = $Path
    }
    if ($IncludeToken) { $out.Token = $token }
    [pscustomobject]$out
}

function Remove-PCWatchLogSink {
    <# .SYNOPSIS Deletes the log sink config: the scripts stop sending. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path = (Get-PCWatchLogSinkPath))
    if ($Path -and (Test-Path -LiteralPath $Path) -and $PSCmdlet.ShouldProcess($Path, 'delete log sink config')) {
        Remove-Item -LiteralPath $Path -Force
    }
}

function Invoke-PCWatchLogPost {
    <# .SYNOPSIS System access: one JSON POST to the receiver; returns its answer. #>
    [CmdletBinding()]
    param([string]$Url, [string]$Token, [string]$Json, [int]$TimeoutSec = 10)
    $body = [System.Text.Encoding]::UTF8.GetBytes($Json)   # UTF-8 on 5.1 too
    Invoke-RestMethod -Uri $Url -Method Post -Body $body -ContentType 'application/json; charset=utf-8' `
        -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec $TimeoutSec -UseBasicParsing
}

function New-PCWatchLogEntry {
    <# .SYNOPSIS One entry for Send-PCWatchLog -Entry (pure). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Source,
        [AllowEmptyString()][string]$Message = '',
        [ValidateSet('debug', 'info', 'warning', 'error', 'critical')][string]$Level = 'info',
        $Fields = $null,
        [string]$ComputerName = [string]$env:COMPUTERNAME,
        [DateTime]$Time = [DateTime]::UtcNow
    )
    if ($Source -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
        throw "-Source '$Source': letters, digits, . _ -, at most 64, not starting with . or -"
    }
    $e = [ordered]@{ source = $Source; host = $ComputerName; time = $Time.ToUniversalTime().ToString('o'); level = $Level; message = $Message }
    if ($null -ne $Fields) { $e.fields = $Fields }
    $e
}

function Send-PCWatchLog {
    <#
    .SYNOPSIS
        Sends one message or a batch of entries to the configured log receiver.
    .DESCRIPTION
        Uses -Url/-Token, else PCWATCH_LOGSINK_URL/PCWATCH_LOGSINK_TOKEN, else the config file
        written by Set-PCWatchLogSink. Returns the number of accepted entries; without a
        configured (and enabled) sink it returns 0 and sends nothing. A refused or failed request
        throws, so the caller decides whether that matters.
    .EXAMPLE
        Send-PCWatchLog -Source 'MyScript' -Level warning -Message 'disk almost full' -Fields @{ drive = 'C'; freeGB = 3 }
    .EXAMPLE
        $batch = 1..3 | ForEach-Object { New-PCWatchLogEntry -Source 'MyScript' -Message "step $_" }
        Send-PCWatchLog -Entry $batch
    #>
    [CmdletBinding(DefaultParameterSetName = 'One')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'One')][string]$Source,
        [Parameter(Mandatory, ParameterSetName = 'One', Position = 0)][AllowEmptyString()][string]$Message,
        [Parameter(ParameterSetName = 'One')][ValidateSet('debug', 'info', 'warning', 'error', 'critical')][string]$Level = 'info',
        [Parameter(ParameterSetName = 'One')]$Fields = $null,
        [Parameter(Mandatory, ParameterSetName = 'Batch')][object[]]$Entry,
        [string]$Url = '',
        [string]$Token = '',
        [int]$TimeoutSec = 0,
        [string]$ConfigPath = (Get-PCWatchLogSinkPath)
    )
    $sink = Get-PCWatchLogSink -Path $ConfigPath -IncludeToken
    if ($Url)   { $sink.Url = $Url; $sink.Enabled = [bool]($Token -or $sink.Token) }
    if ($Token) { $sink.Token = $Token; $sink.TokenSet = $true }
    if ($TimeoutSec -gt 0) { $sink.TimeoutSec = $TimeoutSec }
    if (-not $sink.Enabled -or -not $sink.Url -or -not $sink.Token) { return 0 }
    if (-not (Test-PCWatchLogSinkUrl $sink.Url)) { throw "Log sink URL is not an absolute http(s) URL." }
    if ($PSCmdlet.ParameterSetName -eq 'One') {
        $Entry = @(New-PCWatchLogEntry -Source $Source -Message $Message -Level $Level -Fields $Fields)
    }
    if (@($Entry).Count -eq 0) { return 0 }
    $json = ConvertTo-Json -InputObject @($Entry) -Depth 8 -Compress
    $answer = Invoke-PCWatchLogPost -Url $sink.Url -Token $sink.Token -Json $json -TimeoutSec $sink.TimeoutSec
    [int](Get-Field $answer 'accepted' 0)
}

# Reading back: the receiver's GET API next to the configured URL (<url>/sources, <url>/entries).
function Get-PCWatchLogSinkBase ([string]$Url) {
    if (-not (Test-PCWatchLogSinkUrl $Url)) { throw 'Log sink URL is not an absolute http(s) URL: run Set-PCWatchLogSink or pass -Url.' }
    $Url.TrimEnd('/')
}

function Invoke-PCWatchLogGet {
    <# .SYNOPSIS System access: one GET to the receiver; returns its answer. #>
    [CmdletBinding()]
    param([string]$Url, [string]$Token, [int]$TimeoutSec = 10)
    $h = @{}
    if ($Token) { $h.Authorization = "Bearer $Token" }
    Invoke-RestMethod -Uri $Url -Method Get -Headers $h -TimeoutSec $TimeoutSec -UseBasicParsing
}

function Resolve-PCWatchLogSinkRead ([string]$Url, [string]$ConfigPath) {
    $sink = Get-PCWatchLogSink -Path $ConfigPath -IncludeToken
    if ($Url) { $sink.Url = $Url }
    if (-not $sink.Url) { throw 'No log sink configured: run Set-PCWatchLogSink or pass -Url.' }
    $sink.Url = Get-PCWatchLogSinkBase $sink.Url
    $sink
}

function Get-PCWatchLogSource {
    <#
    .SYNOPSIS
        The sources the log receiver holds, with their stored days (UTC), size and last write.
    .EXAMPLE
        Get-PCWatchLogSource | Format-Table Name, Days, Bytes, LastReceived
    #>
    [CmdletBinding()]
    param([string]$Url = '', [string]$ConfigPath = (Get-PCWatchLogSinkPath))
    $sink = Resolve-PCWatchLogSinkRead $Url $ConfigPath
    $r = Invoke-PCWatchLogGet -Url "$($sink.Url)/sources" -Token $sink.Token -TimeoutSec $sink.TimeoutSec
    foreach ($s in @(Get-ListObjects $r 'sources')) {
        [pscustomobject]@{
            Name         = [string]$s.name
            Days         = [string[]]@(Get-ListObjects $s 'days')
            Bytes        = [long](Get-Field $s 'bytes' 0)
            LastReceived = Get-Field $s 'last_received' $null
        }
    }
}

# A list field as objects (JSON arrays, also when 5.1 hands them over as one object).
function Get-ListObjects ($Obj, [string]$Name) { @(Get-Field $Obj $Name @() | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }

function Get-PCWatchLog {
    <#
    .SYNOPSIS
        Reads entries back from the log receiver.
    .DESCRIPTION
        Without -Source: every source. Without -Day/-Days: today (UTC). -Days n reads today and the
        n-1 days before. Each day gives its newest -Last matching entries (default 200, at most
        2000); the result is sorted by receipt time, oldest first. Filters run on the receiver:
        -Level (exact) and -Text (part of message or host, case ignored).
    .EXAMPLE
        Get-PCWatchLog -Source BackupWatch -Days 5 -Level error
    .EXAMPLE
        Get-PCWatchLog -Text 'disk' | Format-Table Received, Source, Host, Level, Message -Wrap
    #>
    [CmdletBinding(DefaultParameterSetName = 'Days')]
    param(
        [string[]]$Source = @(),
        [Parameter(ParameterSetName = 'Day')][DateTime]$Day,
        [Parameter(ParameterSetName = 'Days')][ValidateRange(1, 90)][int]$Days = 1,
        [string]$Level = '',
        [string]$Text = '',
        [ValidateRange(1, 2000)][int]$Last = 200,
        [string]$Url = '',
        [string]$ConfigPath = (Get-PCWatchLogSinkPath)
    )
    $sink = Resolve-PCWatchLogSinkRead $Url $ConfigPath
    $dayList = if ($PSCmdlet.ParameterSetName -eq 'Day') { @($Day.ToString('yyyy-MM-dd')) } else {
        $today = [DateTime]::UtcNow.Date
        @(($Days - 1)..0 | ForEach-Object { $today.AddDays(-$_).ToString('yyyy-MM-dd') })
    }
    $known = @(Get-PCWatchLogSource -Url $sink.Url -ConfigPath $ConfigPath)
    $names = if (@($Source).Count -gt 0) { @($Source) } else { @($known | ForEach-Object { $_.Name }) }
    $out = foreach ($n in $names) {
        $have = @($known | Where-Object { $_.Name -eq $n } | ForEach-Object { $_.Days })
        foreach ($d in $dayList) {
            if ($have -notcontains $d) { continue }   # nothing stored: no request
            $q = 'source=' + [Uri]::EscapeDataString($n) + '&day=' + $d + '&limit=' + $Last
            if ($Level) { $q += '&level=' + [Uri]::EscapeDataString($Level.ToLowerInvariant()) }
            if ($Text)  { $q += '&q=' + [Uri]::EscapeDataString($Text) }
            $r = Invoke-PCWatchLogGet -Url "$($sink.Url)/entries?$q" -Token $sink.Token -TimeoutSec $sink.TimeoutSec
            foreach ($e in @(Get-ListObjects $r 'entries')) {
                [pscustomobject]@{
                    Received = [DateTime]::Parse([string](Get-Field $e 'received' ''), [Globalization.CultureInfo]::InvariantCulture,
                                                 [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
                    Source   = [string](Get-Field $e 'source' $n)
                    Host     = [string](Get-Field $e 'host' '')
                    Level    = [string](Get-Field $e 'level' '')
                    Message  = [string](Get-Field $e 'message' '')
                    Time     = [string](Get-Field $e 'time' '')
                    Fields   = Get-Field $e 'fields' $null
                    Addr     = [string](Get-Field $e 'addr' '')
                }
            }
        }
    }
    @($out) | Sort-Object Received
}

# The level of a run record: error when it failed, warning with repairs or findings, else info.
function Get-PCWatchRunLevel ($Record) {
    if ([int](Get-Field $Record 'exitCode' 0) -ne 0) { return 'error' }
    if (@(Get-ListField $Record 'repairs').Count -gt 0 -or @(Get-ListField $Record 'findings').Count -gt 0) { return 'warning' }
    'info'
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
        After a monitor run: status line + last.json, event log, notification, log sink, housekeeping.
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

    # the central log receiver, when one is configured (Set-PCWatchLogSink); 'changes' sends only what is notified
    try {
        $sink = Get-PCWatchLogSink
        if ($sink.Enabled -and ($sink.Runs -ne 'changes' -or (Test-PCWatchShouldNotify -Last $last -Current $record))) {
            $entry = New-PCWatchLogEntry -Source $Name -Message $text -Level (Get-PCWatchRunLevel $record) -Fields $record
            Send-PCWatchLog -Entry @($entry) | Out-Null
        }
    } catch { Write-Host "  (log sink: $($_.Exception.Message))" -ForegroundColor Yellow }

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
            Verify = {
                (Test-PCWatchLockdown $script:Install.DataDir) -and
                (-not $script:Install.Root -or (Test-PCWatchLockdown $script:Install.Root)) } }

        [pscustomobject]@{ State = $st.ScriptInstalled; Phase = 'Prepare'
            Requires = $st.DataDirLocked
            Run    = { Install-PCWatchFiles }
            Verify = {
                (Test-Path -LiteralPath $script:Install.InstallPath -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $script:Install.ModuleTarget 'PCWatch.Core.psd1') -PathType Leaf) }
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

Export-ModuleMember -Function @(
    # engine
    'New-PCWatchContext', 'Invoke-PCWatchPreflight', 'Invoke-PCWatchPrepare', 'Invoke-PCWatchExecute',
    'Invoke-PCWatchRun', 'Invoke-PCWatchScript', 'Assert-PCWatchStateType', 'Get-PCWatchBaseChecks'
    # run record
    'New-PCWatchRunRecord', 'Test-PCWatchShouldNotify', 'Format-PCWatchMessage', 'Complete-PCWatchRun',
    'Invoke-PCWatchHousekeeping'
    # system access
    'Test-PCWatchWindows', 'Test-PCWatchAdmin', 'Write-PCWatchEvent', 'Send-PCWatchNotification'
    # log sink
    'Set-PCWatchLogSink', 'Get-PCWatchLogSink', 'Remove-PCWatchLogSink', 'Send-PCWatchLog', 'New-PCWatchLogEntry',
    'Get-PCWatchLogSinkPath', 'Invoke-PCWatchLogPost', 'Get-PCWatchLog', 'Get-PCWatchLogSource', 'Invoke-PCWatchLogGet'
    # installer
    'New-PCWatchInstallContext', 'New-PCWatchUninstallContext', 'ConvertTo-PCWatchArgumentString'
)
