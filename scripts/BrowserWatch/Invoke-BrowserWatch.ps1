#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Reports changes to the Chrome and Edge browsers of every user on this PC: extensions,
    notification permissions, homepage, startup pages, default search engine and browser policies.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    BrowserWatch never changes a browser. It reads every Chrome and Edge profile of every user
    and the machine-wide browser policies, compares them with the accepted state (the baseline,
    <DataDir>\baseline.json) and reports each difference as a finding:

      Preflight  Windows, admin; optional (warn only): at least one browser profile found
      Prepare    data folder exists and is writable
      Execute    read the inventory -> compare with the baseline -> save the baseline
                 (only on the first run or with -AcceptCurrent)
      Post       the baseline exists and can be read

    Findings stay until the change is undone or accepted with -AcceptCurrent. They go to the
    Application event log (source BrowserWatch, ID 1003) on every run and, with -NotifyUrl,
    as a POST (e.g. https://ntfy.sh/<topic>) only when the set of findings changes.

    -Install copies the script and the PCWatch.Core module to <DataDir>, registers the event
    source and the scheduled task. -Uninstall removes the scheduled task (logs and baseline stay).

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks and change nothing.
.PARAMETER Json
    Print no coloured report; write one compact JSON object to stdout instead.
.PARAMETER NoRollback
    On a failure keep every change made so far (only the baseline file) instead of undoing it.
.PARAMETER AcceptCurrent
    Accept the current state: it becomes the new baseline and the findings are cleared.
    Run this after you have looked at the findings (and removed what should not be there).
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "BrowserWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
.PARAMETER Uninstall
    Remove the scheduled task. Logs, baseline and the event log source stay.
.PARAMETER IntervalMinutes
    Install only: how often the scheduled task runs. Default 60.
.PARAMETER KeepDays
    Logs older than this are deleted after each monitor run. Default 30.
.PARAMETER NotifyUrl
    Optional URL that gets an HTTP POST with a one-line text when the findings change (e.g. an
    ntfy topic URL). Stored in the scheduled task - treat it like a password, never commit it.
.PARAMETER DataDir
    Folder for the installed script, logs, status files and the baseline.
    Default: %ProgramData%\PCWatch\BrowserWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM (to read the
    profiles of every user) and the PCWatch.Core module.
.EXAMPLE
    ./Invoke-BrowserWatch.ps1                  # compare with the baseline and report
    ./Invoke-BrowserWatch.ps1 -AcceptCurrent   # the current state becomes the baseline
    ./Invoke-BrowserWatch.ps1 -Install -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-BrowserWatch.ps1 -Uninstall
    ./Invoke-BrowserWatch.ps1 -Json            # machine-readable result on stdout
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions and task script blocks, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$AcceptCurrent,
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateRange(1, 1440)][int]$IntervalMinutes = 60,
    [ValidateRange(1, 365)][int]$KeepDays         = 30,
    [string]$NotifyUrl = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'BrowserWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'BrowserWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'BrowserWatch'
$script:Version = '1.0.1'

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
    BrowserProfilesFound    = 4          # 0x00004  (optional)
    # Prepare (monitor)
    DataDirReady            = 8          # 0x00008  task
    DataDirWritable         = 16         # 0x00010  check
    # Execute (monitor)
    InventoryCollected      = 32         # 0x00020  task
    ChangesCompared         = 64         # 0x00040  task
    BaselineSaved           = 128        # 0x00080  task
    # Post (monitor)
    BaselinePresent         = 256        # 0x00100
    # Install
    ScheduledTasksAvailable = 512        # 0x00200  preflight check
    DataDirLocked           = 1024       # 0x00400  prepare task
    ScriptInstalled         = 2048       # 0x00800  prepare task
    EventSourceReady        = 4096       # 0x01000  prepare task
    TaskRegistered          = 8192       # 0x02000  execute task
    TaskExists              = 16384      # 0x04000  post check
    TaskRunsCleanly         = 32768      # 0x08000  post check (optional)
    # Uninstall
    TaskRemoved             = 65536      # 0x10000  execute task
    TaskGone                = 131072     # 0x20000  post check
}

# Browsers: where their profiles live below a user folder, and their policy key below HKLM.
$script:Browsers = @(
    [pscustomobject]@{ Name = 'Chrome'; UserData = @('AppData', 'Local', 'Google', 'Chrome', 'User Data'); PolicyKey = 'Google\Chrome' }
    [pscustomobject]@{ Name = 'Edge';   UserData = @('AppData', 'Local', 'Microsoft', 'Edge', 'User Data'); PolicyKey = 'Microsoft\Edge' }
)
$script:PolicyScope = 'machine policy'
$script:MaxFindings = 25

# Chromium extension locations (extensions.settings.<id>.location).
$script:ExtensionSources = @{
    1 = 'installed by a user'; 2 = 'installed by other software'; 3 = 'installed by other software'
    4 = 'unpacked (developer mode)'; 6 = 'installed by other software'; 7 = 'forced by policy'
    8 = 'loaded from the command line'; 9 = 'forced by policy'
}
$script:ComponentLocations = @(5, 10)     # built into the browser, not shown

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log, notification and scheduled task are in PCWatch.Core)

# Profile folders of real users (S-1-5-21-...) from the registry.
function Get-UserProfileDirs {
    if (-not (Test-PCWatchWindows)) { return @() }
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    @(Get-ChildItem -LiteralPath $list -ErrorAction Stop | Where-Object { $_.PSChildName -like 'S-1-5-21-*' } | ForEach-Object {
        $p = [Environment]::ExpandEnvironmentVariables([string]$_.GetValue('ProfileImagePath'))
        if ($p -and (Test-Path -LiteralPath $p -PathType Container)) {
            [pscustomobject]@{ User = Split-Path -Path $p -Leaf; Path = $p }
        }
    })
}

# Every value below HKLM\SOFTWARE\Policies\<browser>, subkeys included.
function Get-BrowserPolicyValues {
    if (-not (Test-PCWatchWindows)) { return @() }
    @(foreach ($b in $script:Browsers) {
        $root = "HKLM:\SOFTWARE\Policies\$($b.PolicyKey)"
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in @(Get-Item -LiteralPath $root) + @(Get-ChildItem -LiteralPath $root -Recurse)) {
            $sub = ($key.Name -split [regex]::Escape($b.PolicyKey), 2)[1].TrimStart('\')
            foreach ($valueName in $key.GetValueNames()) {
                $data = $key.GetValue($valueName)
                if ($data -is [array]) { $data = $data -join ', ' }
                [pscustomobject]@{
                    Browser = $b.Name
                    Name    = if ($sub) { "$sub\$valueName" } else { $valueName }
                    Value   = [string]$data
                }
            }
        }
    })
}

# Chromium JSON can hold keys that differ only in case; ConvertFrom-Json without -AsHashtable
# fails on those, so 7+ uses -AsHashtable and 5.1 the .NET JavaScriptSerializer.
function ConvertFrom-BrowserJson ([string]$Text) {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return (ConvertFrom-Json -InputObject $Text -AsHashtable)
    }
    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength  = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    $serializer.DeserializeObject($Text)
}

function Read-BrowserJson ([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    ConvertFrom-BrowserJson ([IO.File]::ReadAllText($Path))
}

# Browser profiles of the given users: <user data>\Default and <user data>\Profile N with Preferences.
function Get-BrowserProfiles ([object[]]$UserDirs) {
    @(foreach ($u in @($UserDirs | Where-Object { $null -ne $_ })) {
        foreach ($b in $script:Browsers) {
            $userData = $u.Path
            foreach ($part in $b.UserData) { $userData = Join-Path $userData $part }
            if (-not (Test-Path -LiteralPath $userData -PathType Container)) { continue }
            Get-ChildItem -LiteralPath $userData -Directory |
                Where-Object { ($_.Name -eq 'Default' -or $_.Name -like 'Profile *') -and
                               (Test-Path -LiteralPath (Join-Path $_.FullName 'Preferences') -PathType Leaf) } |
                Sort-Object Name |
                ForEach-Object {
                    [pscustomobject]@{
                        Browser = $b.Name; User = $u.User; Profile = $_.Name; Dir = $_.FullName
                        Scope   = '{0} {1}/{2}' -f $b.Name, $u.User, $_.Name
                    }
                }
        }
    })
}

# Name of an extension from its manifest on disk; __MSG_x__ is looked up in _locales.
function Get-ExtensionDiskName ([string]$ProfileDir, [string]$Id) {
    $extDir = Join-Path (Join-Path $ProfileDir 'Extensions') $Id
    if (-not (Test-Path -LiteralPath $extDir -PathType Container)) { return '' }
    $versionDir = Get-ChildItem -LiteralPath $extDir -Directory | Sort-Object Name -Descending |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') } | Select-Object -First 1
    if (-not $versionDir) { return '' }
    $manifest = Read-BrowserJson (Join-Path $versionDir.FullName 'manifest.json')
    $name = [string](Get-JsonNode $manifest @('name'))
    if ($name -notmatch '^__MSG_(.+)__$') { return $name }
    $msgKey = $Matches[1]
    $locale = [string](Get-JsonNode $manifest @('default_locale'))
    if (-not $locale) { $locale = 'en' }
    $messages = Read-BrowserJson (Join-Path (Join-Path (Join-Path $versionDir.FullName '_locales') $locale) 'messages.json')
    if ($messages -is [System.Collections.IDictionary]) {
        foreach ($k in @($messages.Keys)) {
            if ($k -ieq $msgKey) { return [string](Get-JsonNode $messages[$k] @('message')) }
        }
    }
    $name
}

# === Pure logic (no I/O) ====================================================

# Walks fixed keys of a parsed JSON object; $null when a key is missing.
function Get-JsonNode ($Node, [string[]]$Path) {
    foreach ($k in $Path) {
        if ($Node -isnot [System.Collections.IDictionary] -or -not $Node.ContainsKey($k)) { return $null }
        $Node = $Node[$k]
    }
    $Node
}

function Get-DictionaryKeys ($Node) {
    if ($Node -is [System.Collections.IDictionary]) { @($Node.Keys | ForEach-Object { [string]$_ } | Sort-Object) } else { @() }
}

function New-InventoryItem ([string]$Kind, [string]$Scope, [string]$Name, [string]$Value, [bool]$Suspicious = $false) {
    [pscustomobject]@{
        Key        = "$Kind|$Scope|$Name"
        Kind       = $Kind
        Scope      = $Scope
        Name       = $Name
        Value      = $Value
        Suspicious = $Suspicious
    }
}

# "https://news.example.com:443,*" -> "https://news.example.com"
function ConvertTo-SiteName ([string]$Pattern) {
    $site = ($Pattern -split ',', 2)[0]
    $site -replace '^(https://[^/]+):443$', '$1' -replace '^(http://[^/]+):80$', '$1'
}

function Get-ExtensionState ($Settings) {
    $state   = Get-JsonNode $Settings @('state')
    $reasons = Get-JsonNode $Settings @('disable_reasons')
    if ($null -ne $state) { if ([int]$state -eq 1) { return 'enabled' } else { return 'disabled' } }
    $disabled = $false
    foreach ($r in @($reasons)) { if ($null -ne $r -and "$r" -ne '0') { $disabled = $true } }
    if ($disabled) { 'disabled' } else { 'enabled' }
}

# Items of one profile from its parsed Preferences and Secure Preferences. Extension names that
# the preferences do not hold are read from the manifest below -ProfileDir (when given).
function ConvertTo-ProfileItems ([string]$Scope, $Prefs, $SecurePrefs, [string]$ProfileDir = '') {
    $items = [System.Collections.Generic.List[object]]::new()

    # Extensions: Secure Preferences wins over Preferences for the same id.
    $ext = @{}
    foreach ($src in @($Prefs, $SecurePrefs)) {
        $settings = Get-JsonNode $src @('extensions', 'settings')
        foreach ($id in Get-DictionaryKeys $settings) { $ext[$id] = $settings[$id] }
    }
    foreach ($id in @($ext.Keys | Sort-Object)) {
        $s = $ext[$id]
        $location = Get-JsonNode $s @('location')
        $location = if ($null -ne $location) { [int]$location } else { 0 }
        if ($script:ComponentLocations -contains $location) { continue }
        $name = [string](Get-JsonNode $s @('manifest', 'name'))
        if (-not $name -or $name -match '^__MSG_') {
            $diskName = if ($ProfileDir) { [string](Get-ExtensionDiskName $ProfileDir $id) } else { '' }
            if ($diskName) { $name = $diskName }
        }
        if (-not $name) { $name = 'unknown name' }
        $source = if ($script:ExtensionSources.ContainsKey($location)) { $script:ExtensionSources[$location] } else { "location $location" }
        if ($location -eq 1 -and [bool](Get-JsonNode $s @('from_webstore'))) { $source = 'from the store' }
        $value = '{0}, {1}' -f (Get-ExtensionState $s), $source
        $items.Add((New-InventoryItem 'extension' $Scope "$name ($id)" $value ($location -ne 1)))
    }

    # Sites allowed to send notifications (setting 1 = allow, 2 = block).
    $notif = Get-JsonNode $Prefs @('profile', 'content_settings', 'exceptions', 'notifications')
    foreach ($pattern in Get-DictionaryKeys $notif) {
        if ([int](Get-JsonNode $notif[$pattern] @('setting')) -eq 1) {
            $items.Add((New-InventoryItem 'notification' $Scope (ConvertTo-SiteName $pattern) 'allowed' $true))
        }
    }

    # Homepage
    $homepage = 'default'
    if ([bool](Get-JsonNode $Prefs @('homepage_is_newtabpage'))) { $homepage = 'new tab page' }
    elseif (Get-JsonNode $Prefs @('homepage'))                   { $homepage = [string](Get-JsonNode $Prefs @('homepage')) }
    $items.Add((New-InventoryItem 'homepage' $Scope 'homepage' $homepage))

    # Startup pages
    $startup = switch ([string](Get-JsonNode $Prefs @('session', 'restore_on_startup'))) {
        '1'     { 'restore last session' }
        '4'     { $urls = Get-JsonNode $Prefs @('session', 'startup_urls'); 'open pages: ' + (@($urls | Where-Object { $_ }) -join ', ') }
        '5'     { 'new tab page' }
        ''      { 'default' }
        default { "mode $_" }
    }
    $items.Add((New-InventoryItem 'startup' $Scope 'startup' $startup))

    # Default search engine (only stored when someone picked one)
    $search = Get-JsonNode $Prefs @('default_search_provider_data', 'template_url_data')
    $searchText = 'default'
    if ($search -is [System.Collections.IDictionary]) {
        $searchText = '{0} ({1})' -f [string](Get-JsonNode $search @('short_name')), [string](Get-JsonNode $search @('url'))
    }
    $items.Add((New-InventoryItem 'search' $Scope 'search' $searchText))

    $items.ToArray()
}

function ConvertTo-PolicyItems ([object[]]$Values) {
    @($Values | Where-Object { $null -ne $_ } | ForEach-Object {
        New-InventoryItem 'policy' $script:PolicyScope "$($_.Browser): $($_.Name)" $_.Value $true
    })
}

$script:KindLabels = @{
    extension = 'extension'; notification = 'notification permission'; homepage = 'homepage'
    startup = 'startup pages'; search = 'default search engine'; policy = 'browser policy'
}
$script:SingleValueKinds = @('homepage', 'startup', 'search')

function Format-ItemFinding ([string]$Verb, $Item, $Old = $null) {
    $label = $script:KindLabels[[string]$Item.Kind]
    if (-not $label) { $label = [string]$Item.Kind }
    switch ($Verb) {
        'changed' {
            if ($script:SingleValueKinds -contains $Item.Kind) {
                return ('{0} changed in {1}: {2} -> {3}' -f $label, $Item.Scope, $Old.Value, $Item.Value)
            }
            return ('{0} changed in {1}: {2}: {3} -> {4}' -f $label, $Item.Scope, $Item.Name, $Old.Value, $Item.Value)
        }
        'removed' {
            if ($script:SingleValueKinds -contains $Item.Kind) { return ('{0} reset in {1} (was {2})' -f $label, $Item.Scope, $Item.Value) }
            return ('removed {0} in {1}: {2}' -f $label, $Item.Scope, $Item.Name)
        }
        default {
            if ($script:SingleValueKinds -contains $Item.Kind) { return ('{0} {1} in {2}: {3}' -f $Verb, $label, $Item.Scope, $Item.Value) }
            $text = '{0} {1} in {2}: {3}' -f $Verb, $label, $Item.Scope, $Item.Name
            if ($Item.Kind -ne 'notification' -and $Item.Value) { $text += " [$($Item.Value)]" }
            return $text
        }
    }
}

# Findings: what differs between the baseline (accepted state) and the current inventory.
# -FirstRun: there is no baseline yet. Profiles in $Unreadable are skipped,
# so a profile that could not be read does not look like everything in it was removed.
function Get-InventoryFindings ([object[]]$Baseline = @(), [object[]]$Current = @(), [string[]]$Unreadable = @(), [switch]$FirstRun) {
    $out = [System.Collections.Generic.List[string]]::new()
    $cur = @($Current | Where-Object { $null -ne $_ } | Sort-Object Key)

    if ($FirstRun) {
        $profiles = @($cur | Where-Object Scope -ne $script:PolicyScope | ForEach-Object { $_.Scope } | Sort-Object -Unique)
        $out.Add(('baseline created: {0} browser profile(s), {1} extension(s), {2} notification permission(s), {3} browser policy value(s)' -f
            $profiles.Count, @($cur | Where-Object Kind -eq 'extension').Count,
            @($cur | Where-Object Kind -eq 'notification').Count, @($cur | Where-Object Kind -eq 'policy').Count))
        foreach ($i in @($cur | Where-Object Suspicious)) { $out.Add((Format-ItemFinding 'found' $i)) }
        return $out.ToArray()
    }

    $base       = @($Baseline | Where-Object { $null -ne $_ } | Sort-Object Key)
    $baseScopes = @($base | ForEach-Object { [string]$_.Scope } | Sort-Object -Unique)
    $curScopes  = @($cur  | ForEach-Object { [string]$_.Scope } | Sort-Object -Unique)

    foreach ($w in $curScopes) {
        if ($w -eq $script:PolicyScope -or $baseScopes -contains $w) { continue }
        $out.Add("new browser profile: $w")
        foreach ($i in @($cur | Where-Object { $_.Scope -eq $w -and $_.Suspicious })) { $out.Add((Format-ItemFinding 'new' $i)) }
    }
    foreach ($w in $baseScopes) {
        if ($w -eq $script:PolicyScope -or $curScopes -contains $w -or $Unreadable -contains $w) { continue }
        $out.Add("browser profile gone: $w")
    }

    $common   = @($curScopes | Where-Object { $baseScopes -contains $_ }) + @($script:PolicyScope)
    $baseByKey = @{}
    foreach ($i in $base) { if ($common -contains $i.Scope -and $Unreadable -notcontains $i.Scope) { $baseByKey[[string]$i.Key] = $i } }
    $curByKey = @{}
    foreach ($i in $cur) { if ($common -contains $i.Scope) { $curByKey[[string]$i.Key] = $i } }

    foreach ($k in @($curByKey.Keys | Sort-Object)) {
        $i = $curByKey[$k]
        if (-not $baseByKey.ContainsKey($k))                       { $out.Add((Format-ItemFinding 'new' $i)) }
        elseif ([string]$baseByKey[$k].Value -ne [string]$i.Value) { $out.Add((Format-ItemFinding 'changed' $i $baseByKey[$k])) }
    }
    foreach ($k in @($baseByKey.Keys | Sort-Object)) {
        if (-not $curByKey.ContainsKey($k)) { $out.Add((Format-ItemFinding 'removed' $baseByKey[$k])) }
    }
    $out.ToArray()
}

# What -AcceptCurrent writes as the new baseline: the current inventory, plus the old entries of
# profiles that could not be read this time. Without them an accepted run would erase what is known
# about a profile that is only locked for a moment, and the next change in it would go unnoticed.
# A profile that is simply gone (not unreadable) is not carried over.
function Get-BaselineToSave ([object[]]$Baseline = @(), [object[]]$Current = @(), [string[]]$Unreadable = @()) {
    $keep = @($Baseline | Where-Object { $null -ne $_ -and $Unreadable -contains [string]$_.Scope })
    @(@($Current | Where-Object { $null -ne $_ }) + $keep)
}

# Keeps the notification short: at most $Max findings plus a count of the rest.
function Limit-Findings ([string[]]$Findings, [int]$Max = $script:MaxFindings) {
    $all = @($Findings | Where-Object { $_ })
    if ($all.Count -le $Max) { return $all }
    @($all[0..($Max - 1)]) + "... and $($all.Count - $Max) more (see the log)"
}

# === Inventory and baseline (file I/O) ======================================

# Reads every profile; a profile that can't be read is returned in Unreadable with the reason.
function Get-BrowserInventory {
    $items      = [System.Collections.Generic.List[object]]::new()
    $unreadable = [ordered]@{}
    foreach ($p in Get-BrowserProfiles (Get-UserProfileDirs)) {
        try {
            $prefs  = Read-BrowserJson (Join-Path $p.Dir 'Preferences')
            $secure = Read-BrowserJson (Join-Path $p.Dir 'Secure Preferences')
            if ($prefs -isnot [System.Collections.IDictionary]) { throw 'Preferences is not a JSON object' }
            foreach ($i in ConvertTo-ProfileItems $p.Scope $prefs $secure $p.Dir) { $items.Add($i) }
        } catch {
            $unreadable[$p.Scope] = $_.Exception.Message
        }
    }
    foreach ($i in ConvertTo-PolicyItems (Get-BrowserPolicyValues)) { $items.Add($i) }
    [pscustomobject]@{ Items = $items.ToArray(); Unreadable = $unreadable }
}

function Read-Baseline ([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $doc = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
    [pscustomobject]@{
        SavedUtc = [string]$doc.savedUtc
        Items    = @(@($doc.items) | Where-Object { $null -ne $_ } | ForEach-Object {
            New-InventoryItem ([string]$_.kind) ([string]$_.scope) ([string]$_.name) ([string]$_.value) ([bool]$_.suspicious)
        })
    }
}

# Written under a temp name, then renamed, so a reader never sees half a file.
function Save-Baseline ([string]$Path, [object[]]$Items) {
    $doc = [ordered]@{
        version  = 1
        savedUtc = [DateTime]::UtcNow.ToString('o')
        items    = @($Items | Where-Object { $null -ne $_ } | Sort-Object Key | ForEach-Object {
            [ordered]@{ kind = $_.Kind; scope = $_.Scope; name = $_.Name; value = $_.Value; suspicious = [bool]$_.Suspicious }
        })
    }
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, ($doc | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Write-Inventory ([object[]]$Items) {
    foreach ($i in @($Items | Sort-Object Scope, Kind, Name)) {
        $col  = if ($i.Suspicious) { 'Yellow' } else { 'DarkGray' }
        $what = if ($script:SingleValueKinds -contains $i.Kind) { $i.Value } else { "$($i.Name) [$($i.Value)]" }
        Write-Host ('    {0,-28} {1,-13} {2}' -f $i.Scope, $i.Kind, $what) -ForegroundColor $col
    }
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$Keep, [string]$Url) {
    $a = @('-KeepDays', $Keep)
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext ([string]$Data = $DataDir, [bool]$Accept = $AcceptCurrent.IsPresent) {
    $script:Cfg = @{
        DataDir  = $Data
        Baseline = Join-Path $Data 'baseline.json'
        Accept   = $Accept
    }
    $script:Inventory       = $null
    $script:SaveBaseline    = $false
    $script:SaveItems       = @()
    $script:BaselineBackup  = $false
    $script:CreatedBaseline = $false
    $script:CreatedDataDir  = $false

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::BrowserProfilesFound; Phase = 'Preflight'; Optional = $true
            Test = { @(Get-BrowserProfiles (Get-UserProfileDirs)).Count -gt 0 }
            Hint = 'no Chrome or Edge profile found - only browser policies are compared' }

        [pscustomobject]@{ State = [State]::DataDirWritable; Phase = 'Prepare'
            Test = {
                $probe = Join-Path $script:Cfg.DataDir ".probe-$PID"
                try   { [IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force; $true }
                catch { $false } }
            Hint = 'No write access to the data folder' }

        [pscustomobject]@{ State = [State]::BaselinePresent; Phase = 'Post'
            Test = { $null -ne (Read-Baseline $script:Cfg.Baseline) }
            Hint = 'baseline.json is missing or can not be read' }
    )

    $tasks = @(
        [pscustomobject]@{ State = [State]::DataDirReady; Phase = 'Prepare'
            Run    = {
                $script:CreatedDataDir = -not (Test-Path -LiteralPath $script:Cfg.DataDir)
                New-Item -ItemType Directory -Path $script:Cfg.DataDir -Force | Out-Null }
            Verify = { Test-Path -LiteralPath $script:Cfg.DataDir -PathType Container }
            Undo   = {
                if ($script:CreatedDataDir -and (Test-Path -LiteralPath $script:Cfg.DataDir) -and
                    -not (Get-ChildItem -LiteralPath $script:Cfg.DataDir -Force)) {
                    Remove-Item -LiteralPath $script:Cfg.DataDir -Force } } }

        # read-only: every profile of every user plus the machine policies
        [pscustomobject]@{ State = [State]::InventoryCollected; Phase = 'Execute'
            Run    = {
                $script:Inventory = Get-BrowserInventory
                Write-Inventory $script:Inventory.Items
                foreach ($u in $script:Inventory.Unreadable.GetEnumerator()) {
                    Write-Host ("    could not read {0}: {1}" -f $u.Key, $u.Value) -ForegroundColor Yellow
                } }
            Verify = { $null -ne $script:Inventory } }

        # read-only: findings = difference to the baseline
        [pscustomobject]@{ State = [State]::ChangesCompared; Phase = 'Execute'
            Requires = [State]::InventoryCollected
            Run    = {
                $baseline = Read-Baseline $script:Cfg.Baseline
                $unread   = [string[]]@($script:Inventory.Unreadable.Keys)
                $old      = if ($null -ne $baseline) { $baseline.Items } else { @() }
                $found    = @(Get-InventoryFindings -Baseline $old -Current $script:Inventory.Items -Unreadable $unread -FirstRun:($null -eq $baseline))
                $script:SaveBaseline = ($null -eq $baseline) -or $script:Cfg.Accept
                $script:SaveItems    = Get-BaselineToSave $old $script:Inventory.Items $unread
                if ($script:SaveBaseline -and $null -ne $baseline -and $unread.Count) {
                    Write-Host "    kept the old baseline of $($unread.Count) profile(s) that could not be read" -ForegroundColor Yellow }
                if ($script:Cfg.Accept -and $null -ne $baseline) {
                    foreach ($f in $found) { Write-Host "    accepted: $f" -ForegroundColor Green }
                    $found = @()
                }
                foreach ($u in $script:Inventory.Unreadable.GetEnumerator()) { $found += "could not read $($u.Key): $($u.Value)" }
                foreach ($f in Limit-Findings $found) { $script:Findings.Add($f) } } }

        # the only write: baseline.json on the first run or with -AcceptCurrent
        [pscustomobject]@{ State = [State]::BaselineSaved; Phase = 'Execute'
            Requires = [State]'ChangesCompared, DataDirWritable'
            Run    = {
                if (-not $script:SaveBaseline) { return }
                $path = $script:Cfg.Baseline
                if (Test-Path -LiteralPath $path) {
                    Copy-Item -LiteralPath $path -Destination "$path.bak" -Force
                    $script:BaselineBackup = $true
                } else {
                    $script:CreatedBaseline = $true
                }
                Save-Baseline -Path $path -Items $script:SaveItems
                Write-Host "    baseline saved: $(@($script:SaveItems).Count) item(s)" -ForegroundColor Green }
            Verify = { -not $script:SaveBaseline -or (Test-Path -LiteralPath $script:Cfg.Baseline -PathType Leaf) }
            Undo   = {
                $path = $script:Cfg.Baseline
                Remove-Item -LiteralPath "$path.tmp" -Force -ErrorAction SilentlyContinue
                if ($script:BaselineBackup -and (Test-Path -LiteralPath "$path.bak")) {
                    Move-Item -LiteralPath "$path.bak" -Destination $path -Force
                } elseif ($script:CreatedBaseline) {
                    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                } }
            Commit = { Remove-Item -LiteralPath "$($script:Cfg.Baseline).bak" -Force -ErrorAction SilentlyContinue } }
    )

    $ctx = New-PCWatchContext -StateType ([State]) -Checks $checks -Tasks $tasks
    $ctx.Cfg = $script:Cfg
    $script:Findings = $ctx.Findings     # the task blocks add to it; the run record reads it
    $ctx
}

# Dot-sourcing (tests) only loads the functions; running the file executes.
if ($MyInvocation.InvocationName -ne '.') {
    $mode = if ($Install) { 'Install' } elseif ($Uninstall) { 'Uninstall' } else { 'Monitor' }
    $ctx = switch ($mode) {
        'Install' {
            New-PCWatchInstallContext -StateType ([State]) -Name $script:Name -Version $script:Version `
                -ScriptPath $PSCommandPath -DataDir $DataDir -IntervalMinutes $IntervalMinutes `
                -ScriptArguments (Get-TaskArguments $KeepDays $NotifyUrl) `
                -Description "Reports browser extension, notification and homepage changes every $IntervalMinutes min (BrowserWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'browser change report' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Browsers unchanged' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
