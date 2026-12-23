#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    List the members of an Active Directory group, including those in nested groups.
.DESCRIPTION
    Read-only and on demand. Lists every member once with its type, whether the account is
    enabled and through which nested group it got in (shortest way). Groups that contain each
    other are followed only once. Members through the primary group (e.g. Domain Users) count too.
    A member that this domain cannot resolve is listed as Unresolved instead of being dropped.
    Needs the ActiveDirectory module (RSAT). Changes nothing in the directory.
.PARAMETER Group
    Name (sAMAccountName), distinguished name, SID or GUID of the group.
.PARAMETER DirectOnly
    Only the direct members; do not follow nested groups.
.PARAMETER Server
    Domain or domain controller to ask. Default: the domain of this PC.
.PARAMETER Csv
    Optional new absolute path ending in .csv. An existing file is never replaced.
.PARAMETER Json
    Print one JSON object instead of the screen.
.PARAMETER PreflightOnly
    Only check that the module is there and the group exists.
.PARAMETER NoRollback
    Kept for the common interface; there is nothing to roll back.
.OUTPUTS
    Exit code 0 complete list, 10 module or group missing, 40 list incomplete or CSV not written.
.EXAMPLE
    .\Invoke-AdGroupMembers.ps1 -Group 'Example-Group'
.EXAMPLE
    .\Invoke-AdGroupMembers.ps1 -Group 'Example-Group' -Csv C:\Temp\members-1.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Position = 0)][string]$Group,
    [switch]$DirectOnly, [string]$Server, [string]$Csv,
    [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback
)
$script:Version = '1.0.0'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum AdGroupState {
    None = 0
    ModuleFound = 1
    GroupFound = 2
    MembersRead = 4
    AllResolved = 8
}

# --- Directory access (mocked in the tests) ---

function Test-AdModule { return [bool](Get-Module -ListAvailable -Name ActiveDirectory) }

function Get-RawAdGroup ($Identity, $Server) {
    $extra = @{}
    if ($Server) { $extra.Server = $Server }
    return Get-ADGroup -Identity $Identity -Properties member -ErrorAction Stop @extra
}

function Get-RawAdMembers ($Filter, $Server) {
    $extra = @{}
    if ($Server) { $extra.Server = $Server }
    # One query per group instead of one per member, and without the 5000 member limit of
    # Get-ADGroupMember.
    return Get-ADObject -LDAPFilter $Filter -Properties sAMAccountName, userAccountControl -ErrorAction Stop @extra
}

# --- Logic ---

function ConvertTo-LdapValue ([string]$Text) {
    # RFC 4515: the backslash first, or the other escapes would be escaped again.
    return $Text.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}

function Get-AdMemberFilter ($AdGroup) {
    $rid = ([string]$AdGroup.SID).Split('-')[-1]
    return '(|(memberOf={0})(primaryGroupID={1}))' -f (ConvertTo-LdapValue $AdGroup.DistinguishedName), $rid
}

function Get-AdValue ($Object, $Name) {
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-NameFromDn ([string]$Dn) {
    if ($Dn -match '^[^=]+=((?:\\.|[^,\\])+)') { return ($Matches[1] -replace '\\([^0-9A-Fa-f])', '$1') }
    return $Dn
}

function ConvertTo-AdMemberRow ($Object, $Via) {
    $flags = Get-AdValue $Object 'userAccountControl'
    return [pscustomobject]@{
        Name    = [string]$Object.Name
        Account = [string](Get-AdValue $Object 'sAMAccountName')
        Type    = [string]$Object.ObjectClass
        Enabled = $(if ($null -eq $flags) { $null } else { ([int]$flags -band 2) -eq 0 })
        Via     = $Via
    }
}

function Get-AdMemberList ($AdGroup, [bool]$DirectOnly, $Server) {
    $rows = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $null = $seen.Add([string]$AdGroup.DistinguishedName)
    # Breadth first, so Via is always the shortest way into the group.
    $queue = [Collections.Generic.Queue[object]]::new()
    $queue.Enqueue([pscustomobject]@{ Group = $AdGroup; Via = '' })
    while ($queue.Count) {
        $item = $queue.Dequeue()
        $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($object in @(Get-RawAdMembers (Get-AdMemberFilter $item.Group) $Server)) {
            $dn = [string]$object.DistinguishedName
            $null = $found.Add($dn)
            if (!$seen.Add($dn)) { continue }
            $rows.Add((ConvertTo-AdMemberRow $object $item.Via))
            if ($object.ObjectClass -eq 'group' -and !$DirectOnly) {
                $via = if ($item.Via) { $item.Via + ' > ' + $object.Name } else { [string]$object.Name }
                $queue.Enqueue([pscustomobject]@{ Group = (Get-RawAdGroup $dn $Server); Via = $via })
            }
        }
        # Listed in the group but not returned by the query, e.g. from another domain.
        foreach ($dn in @(Get-AdValue $item.Group 'member')) {
            if (!$dn -or $found.Contains([string]$dn) -or !$seen.Add([string]$dn)) { continue }
            $rows.Add([pscustomobject]@{ Name = (Get-NameFromDn $dn); Account = ''; Type = 'Unresolved'; Enabled = $null; Via = $item.Via })
        }
    }
    return @($rows | Sort-Object Type, Name)
}

function Export-AdMemberCsv ($Rows, $Path) {
    if (![IO.Path]::IsPathRooted($Path) -or $Path -notmatch '\.csv$') { throw 'Use an absolute path ending in .csv' }
    # The list separator of this PC and a BOM, so Excel opens the file with columns and umlauts.
    $lines = @($Rows | ConvertTo-Csv -NoTypeInformation -UseCulture)
    $stream = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($true))
    try { foreach ($line in $lines) { $writer.WriteLine($line) } } finally { $writer.Dispose() }
}

function Write-AdScreen ($Rows, $Name) {
    Write-Host ''
    Write-Host ('  AD GROUP MEMBERS {0}  |  {1}' -f $script:Version, $Name) -ForegroundColor Cyan
    Write-Host ''
    foreach ($row in $Rows) {
        $note = if ($row.Enabled -eq $false) { 'disabled' } else { '' }
        $color = if ($row.Type -eq 'Unresolved') { 'Yellow' } elseif ($note) { 'DarkGray' } else { 'Gray' }
        $via = if ($row.Via) { 'via ' + $row.Via } else { '' }
        Write-Host ('  {0,-32} {1,-22} {2,-12} {3,-9} {4}' -f $row.Name, $row.Account, $row.Type, $note, $via) -ForegroundColor $color
    }
    if (!$Rows.Count) { Write-Host '  The group has no members.' }
    Write-Host ''
}

function Invoke-AdGroupReport {
    param($Group, $DirectOnly, $Server, $Csv, $Json, $PreflightOnly, $NoRollback)
    $state = @{ Module = $false; Group = $false; Read = $false; Resolved = $false }
    $problems = [Collections.Generic.List[string]]::new()
    $adGroup = $null
    $rows = @()
    $only = $PreflightOnly -or $WhatIfPreference
    $state.Module = Test-AdModule
    if (!$state.Module) { $problems.Add('ActiveDirectory module missing; install the RSAT Active Directory tools') }
    elseif (!$Group) { $problems.Add('No group given; use -Group') }
    else {
        try { $adGroup = Get-RawAdGroup $Group $Server; $state.Group = $true }
        catch { $problems.Add("Cannot read the group: $($_.Exception.Message)") }
    }
    if ($state.Group -and !$only) {
        try {
            $rows = @(Get-AdMemberList $adGroup ([bool]$DirectOnly) $Server)
            $state.Read = $true
            $missing = @($rows | Where-Object Type -eq 'Unresolved').Count
            $state.Resolved = $missing -eq 0
            if ($missing) { $problems.Add("$missing member(s) not resolved, e.g. from another domain; nested groups among them were not followed") }
        } catch { $problems.Add("Cannot read the members: $($_.Exception.Message)") }
    }
    $checks = @(
        @{ State = [AdGroupState]::ModuleFound; Phase = 'Preflight'; Test = { $state.Module }.GetNewClosure() }
        @{ State = [AdGroupState]::GroupFound; Phase = 'Preflight'; Test = { $state.Group }.GetNewClosure() }
        @{ State = [AdGroupState]::MembersRead; Phase = 'Post'; Test = { $state.Read }.GetNewClosure() }
        @{ State = [AdGroupState]::AllResolved; Phase = 'Post'; Test = { $state.Resolved }.GetNewClosure() }
    )
    $ctx = New-PCWatchContext -StateType ([AdGroupState]) -Checks $checks
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback:$NoRollback -WhatIf:$WhatIfPreference
    $exit = $ctx.ExitCode
    if ($Csv -and $state.Read) {
        try { Export-AdMemberCsv $rows $Csv }
        catch {
            $problems.Add("CSV not written: $($_.Exception.Message)")
            if (!$exit) { $exit = 40 }
        }
    }
    $name = if ($adGroup) { [string]$adGroup.Name } else { [string]$Group }
    if ($Json) {
        [ordered]@{
            Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx.State
            Group = $name; DirectOnly = [bool]$DirectOnly; Count = $rows.Count
            Members = $rows; Problems = $problems.ToArray()
        } | ConvertTo-Json -Depth 4
    } else {
        if ($state.Read) { Write-AdScreen $rows $name }
        foreach ($problem in $problems) { Write-Host "  [WARN]  $problem" -ForegroundColor Yellow }
        $disabled = @($rows | Where-Object { $_.Enabled -eq $false }).Count
        Write-Host ('  ----  Exit {0}  |  Mask {1}  |  {2} members, {3} disabled' -f $exit, [long]$ctx.State, $rows.Count, $disabled)
    }
    $script:AdExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-AdGroupReport $Group $DirectOnly $Server $Csv $Json $PreflightOnly $NoRollback
    exit $script:AdExit
}
