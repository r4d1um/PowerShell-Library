#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Watches the network connection of this PC: adapters and addresses, router, name resolution
    and the internet, plus settings that redirect traffic (DNS servers set by hand, hosts file,
    proxy).
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    NetWatch repairs only two things, because both are harmless and Windows does them itself
    sooner or later: it asks the router for a new address (DHCP) when an adapter has none, and it
    clears the DNS cache when name resolution fails. Everything else is reported as a finding:

      Preflight  Windows, admin, network cmdlets (NetAdapter, NetTCPIP) available
      Execute    AddressesRenewed - renew the DHCP lease of a connected adapter without an address
                                    (skipped with -NoRepair)
                 DnsCacheCleared  - clear the DNS cache when name resolution fails
                                    (skipped with -NoRepair)
                 StatusCollected  - read-only: adapters, router, DNS, internet test, DNS servers
                                    set by hand, hosts file, proxy of every logged-on user -> findings

    Neither repair has an Undo: a renewed lease and an empty DNS cache leave nothing to restore.

    Findings go to the Application event log (source NetWatch, ID 1003) on every run and, with
    -NotifyUrl, as a POST (e.g. https://ntfy.sh/<topic>) only when the set of findings changes.
    Repairs are logged with ID 1001 and always notified.

    -Install copies the script and the PCWatch.Core module to <DataDir>, registers the event
    source and the scheduled task. -Uninstall removes the scheduled task (logs stay).

    Full documentation: README.md next to this script.
.PARAMETER PreflightOnly
    Run only the read-only Preflight checks and change nothing.
.PARAMETER Json
    Print no coloured report; write one compact JSON object to stdout instead.
.PARAMETER NoRollback
    Kept for the common interface; NetWatch's repairs have nothing to roll back.
.PARAMETER NoRepair
    Change nothing at all: no DHCP renewal, no clearing of the DNS cache.
.PARAMETER AllowedDnsServers
    DNS servers that may be set by hand on an adapter without a finding (e.g. 1.1.1.1). Several
    as a list or comma-separated.
.PARAMETER Install
    Copy this script and PCWatch.Core to -DataDir, register the event log source and the
    scheduled task "NetWatch" (runs as SYSTEM at startup and every -IntervalMinutes).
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
.PARAMETER DataDir
    Folder for the installed script, logs and status files.
    Default: %ProgramData%\PCWatch\NetWatch.
.OUTPUTS
    Exit code: 0 all good (findings do not change it), 10 Preflight, 20 Prepare, 30 Execute,
    40 Post failed; +5 (25/35/45) when the rollback could not undo everything.
.NOTES
    Runs on Windows PowerShell 5.1 and PowerShell 7. Needs admin rights or SYSTEM and the
    PCWatch.Core module.
.EXAMPLE
    ./Invoke-NetWatch.ps1 -PreflightOnly                     # only the Preflight checks
    ./Invoke-NetWatch.ps1 -NoRepair                          # full report, change nothing
    ./Invoke-NetWatch.ps1 -AllowedDnsServers 1.1.1.1,1.0.0.1
    ./Invoke-NetWatch.ps1 -Install -NotifyUrl https://ntfy.sh/my-parents-pc
    ./Invoke-NetWatch.ps1 -Uninstall
    ./Invoke-NetWatch.ps1 -Json                              # machine-readable result on stdout
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions and task script blocks, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$NoRepair,
    [string[]]$AllowedDnsServers = @(),
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateRange(15, 1440)][int]$IntervalMinutes = 60,
    [ValidateRange(1, 365)][int]$KeepDays          = 30,
    [string]$NotifyUrl = '',
    [string]$DataDir = $(if ($env:ProgramData) { Join-Path (Join-Path $env:ProgramData 'PCWatch') 'NetWatch' }
                         else { Join-Path (Join-Path ([IO.Path]::GetTempPath()) 'PCWatch') 'NetWatch' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Name    = 'NetWatch'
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
    RunningOnWindows        = 1          # 0x0001
    RunningAsAdmin          = 2          # 0x0002
    # Preflight checks (monitor)
    NetCmdletsAvailable     = 4          # 0x0004
    # Execute (monitor)
    AddressesRenewed        = 8          # 0x0008  task (repair)
    DnsCacheCleared         = 16         # 0x0010  task (repair)
    StatusCollected         = 32         # 0x0020  task (read-only)
    # Install
    ScheduledTasksAvailable = 64         # 0x0040  preflight check
    DataDirLocked           = 128        # 0x0080  prepare task
    ScriptInstalled         = 256        # 0x0100  prepare task
    EventSourceReady        = 512        # 0x0200  prepare task
    TaskRegistered          = 1024       # 0x0400  execute task
    TaskExists              = 2048       # 0x0800  post check
    TaskRunsCleanly         = 4096       # 0x1000  post check (optional)
    # Uninstall
    TaskRemoved             = 8192       # 0x2000  execute task
    TaskGone                = 16384      # 0x4000  post check
}

# The probes Windows itself uses to decide whether a network has internet (NCSI): the page
# returns exactly this text, the name resolves to exactly this address. Anything else means
# something answers in their place (a login page, a proxy, a redirecting DNS server).
$script:ProbeUrl     = 'http://www.msftconnecttest.com/connecttest.txt'
$script:ProbeText    = 'Microsoft Connect Test'
$script:ProbeHost    = 'dns.msftncsi.com'
$script:ProbeAddress = '131.107.255.255'

# Names in the hosts file that are no redirection.
$script:LocalHostNames = @('localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback')

$script:MaxFindings = 25

# === I/O: every system access goes through these, so Pester can mock them ====
# (Windows/admin checks, event log writing, notification and scheduled task are in PCWatch.Core)

function Test-NetCmdlets {
    [bool](Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) -and
    [bool](Get-Command Get-NetIPAddress -ErrorAction SilentlyContinue)
}

# Physical adapters: Name, Description, Guid, Kind (Ethernet, Wi-Fi, Other), Status (Up,
# Disconnected, Disabled, ...), Dhcp, IPv4 addresses, IPv4 default gateways, DNS servers set by
# hand (from the registry; empty when they come from DHCP).
function Get-NetAdapterInfo {
    @(foreach ($a in @(Get-NetAdapter -Physical -ErrorAction Stop)) {
        $ipv4 = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                  ForEach-Object { [string]$_.IPAddress })
        $gw   = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                  ForEach-Object { [string]$_.NextHop } | Where-Object { $_ -and $_ -ne '0.0.0.0' } | Select-Object -Unique)
        $key  = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
        $reg  = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        $dhcp   = $true
        $static = @()
        if ($reg) {
            if ($reg.PSObject.Properties['EnableDHCP']) { $dhcp = [int]$reg.EnableDHCP -ne 0 }
            if ($reg.PSObject.Properties['NameServer'] -and $reg.NameServer) { $static = @(ConvertTo-AddressList ([string]$reg.NameServer)) }
        }
        [pscustomobject]@{
            Name        = [string]$a.Name
            Description = [string]$a.InterfaceDescription
            Guid        = [string]$a.InterfaceGuid
            Kind        = ConvertTo-AdapterKind ([string]$a.PhysicalMediaType)
            Status      = [string]$a.Status
            Dhcp        = $dhcp
            IPv4        = [string[]]$ipv4
            Gateways    = [string[]]$gw
            StaticDns   = [string[]]$static
        }
    })
}

# Asks the DHCP server for a new lease; true when Windows accepted the request.
function Invoke-DhcpRenew ([string]$Guid) {
    $cfg = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "SettingID='$Guid'")
    if ($cfg.Count -eq 0) { return $false }
    $r = Invoke-CimMethod -InputObject $cfg[0] -MethodName RenewDHCPLease
    [int]$r.ReturnValue -eq 0
}

function Clear-DnsCache { Clear-DnsClientCache }

# One ping that may be lost: true when any of $Tries answers.
function Test-Ping ([string]$Address, [int]$Tries = 3, [int]$TimeoutMs = 1000) {
    $ping = [System.Net.NetworkInformation.Ping]::new()
    try {
        foreach ($i in 1..$Tries) {
            try { if ($ping.Send($Address, $TimeoutMs).Status -eq 'Success') { return $true } }
            catch { Write-Verbose "ping ${Address}: $($_.Exception.Message)" }
        }
        $false
    } finally { $ping.Dispose() }
}

# Addresses for a name, empty when it does not resolve within the timeout.
function Resolve-HostAddresses ([string]$Name, [int]$TimeoutMs = 5000) {
    try {
        $t = [System.Net.Dns]::GetHostAddressesAsync($Name)
        if (-not $t.Wait($TimeoutMs)) { return @() }
        @($t.Result | ForEach-Object { $_.IPAddressToString })
    } catch { @() }
}

# Text of the probe page, $null when it can not be loaded.
function Get-WebProbeContent ([string]$Url, [int]$TimeoutSec = 10) {
    $ProgressPreference = 'SilentlyContinue'      # the progress bar makes 5.1 slow
    try {
        $c = (Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop).Content
        if ($c -is [byte[]]) { $c = [Text.Encoding]::ASCII.GetString($c) }
        [string]$c
    } catch { $null }
}

function Get-HostsFileLines {
    $path = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    @(Get-Content -LiteralPath $path)
}

# Proxy settings (Internet Options) of every user whose registry is loaded, i.e. who is logged on.
function Get-UserProxySettings {
    $users = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop |
               Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' })
    @(foreach ($u in $users) {
        $sid = $u.PSChildName
        $p   = Get-ItemProperty -LiteralPath "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        if (-not $p) { continue }
        try   { $user = ([Security.Principal.SecurityIdentifier]::new($sid)).Translate([Security.Principal.NTAccount]).Value }
        catch { $user = $sid }
        [pscustomobject]@{
            User          = $user
            ProxyEnable   = if ($p.PSObject.Properties['ProxyEnable'])   { [int]$p.ProxyEnable } else { 0 }
            ProxyServer   = if ($p.PSObject.Properties['ProxyServer'])   { [string]$p.ProxyServer } else { '' }
            AutoConfigUrl = if ($p.PSObject.Properties['AutoConfigURL']) { [string]$p.AutoConfigURL } else { '' }
        }
    })
}

# === Pure logic (no I/O) ====================================================

# "1.1.1.1, 9.9.9.9", "1.1.1.1 9.9.9.9" or a list of those -> one address per entry.
function ConvertTo-AddressList ([string[]]$Values) {
    @(foreach ($v in @($Values)) { if ($v) { ([string]$v) -split '[,;\s]+' | Where-Object { $_ } } })
}

function ConvertTo-AdapterKind ([string]$MediaType) {
    if ($MediaType -match '802\.11') { return 'Wi-Fi' }
    if ($MediaType -match '802\.3')  { return 'Ethernet' }
    'Other'
}

# IPv4 addresses that work: not 169.254.x.x, which Windows picks itself when no DHCP server answers.
function Get-UsableAddresses ($Adapter) {
    @($Adapter.IPv4 | Where-Object { $_ -and $_ -notmatch '^169\.254\.' })
}

function Select-UpAdapters ([object[]]$Adapters) { @($Adapters | Where-Object { $null -ne $_ -and $_.Status -eq 'Up' }) }

# Connected adapters with an address that works, so the router and the internet can be probed.
function Select-UsableAdapters ([object[]]$Adapters) {
    @(Select-UpAdapters $Adapters | Where-Object { @(Get-UsableAddresses $_).Count -gt 0 })
}

# Connected DHCP adapters without an address that works: their lease is worth renewing.
function Select-DhcpRenewals ([object[]]$Adapters) {
    @(Select-UpAdapters $Adapters | Where-Object { $_.Dhcp -and @(Get-UsableAddresses $_).Count -eq 0 })
}

function Format-Adapter ($Adapter) {
    if ($Adapter.Description -and $Adapter.Description -ne $Adapter.Name) { '{0} ({1})' -f $Adapter.Name, $Adapter.Description }
    else { $Adapter.Name }
}

# No connection at all, adapters without an address, without a router.
function Get-AdapterFindings ([object[]]$Adapters) {
    $all = @($Adapters | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) { return @('no network adapter found') }
    $up  = @(Select-UpAdapters $all)
    if ($up.Count -eq 0) {
        $out = @('no network connection - no adapter is connected, check the cable or Wi-Fi')
        foreach ($a in @($all | Where-Object Status -eq 'Disabled')) { $out += "network adapter $(Format-Adapter $a) is disabled" }
        return $out
    }
    @(foreach ($a in $up) {
        if (@(Get-UsableAddresses $a).Count -eq 0) {
            if ($a.Dhcp) { "$($a.Name): no address from the router (DHCP) - restart the router or check the cable" }
            else         { "$($a.Name): no usable IPv4 address" }
        } elseif (@($a.Gateways | Where-Object { $_ }).Count -eq 0) {
            "$($a.Name): no default gateway, the router can not be reached"
        }
    })
}

# DNS servers set by hand on a connected adapter that are not in the allowed list - malware and
# "speed-up" tools set them to redirect every name.
function Get-StaticDnsFindings ([object[]]$Adapters, [string[]]$Allowed = @()) {
    $ok = @(ConvertTo-AddressList $Allowed)
    @(foreach ($a in @(Select-UpAdapters $Adapters)) {
        $set = @($a.StaticDns | Where-Object { $_ })
        $bad = @($set | Where-Object { $_ -notin $ok })
        if ($bad.Count -gt 0) { "$($a.Name): DNS servers set by hand ($($set -join ', ')) - check they are wanted" }
    })
}

# 'ok', 'fail' (no answer) or 'wrong' (answers with another address).
function Get-DnsResult ([string[]]$Addresses) {
    $got = @($Addresses | Where-Object { $_ })
    if ($got.Count -eq 0) { return 'fail' }
    if ($script:ProbeAddress -in $got) { return 'ok' }
    'wrong'
}

# 'ok', 'fail' (not loaded) or 'wrong' (something else answered).
function Get-WebResult ($Content) {
    if ($null -eq $Content) { return 'fail' }
    if (([string]$Content).Trim() -eq $script:ProbeText) { return 'ok' }
    'wrong'
}

# What the probes say, from the router outwards. $GatewayOk is $null when there is no gateway to
# ask. A router that does not answer ping is only reported when the internet is gone too (many
# routers ignore ping).
function Get-ConnectivityFindings ([string[]]$Gateways, $GatewayOk, [string]$Dns, [string]$Web) {
    $out = [System.Collections.Generic.List[string]]::new()
    $gw  = @($Gateways | Where-Object { $_ })
    switch ($Web) {
        'ok'    { }
        'wrong' { $out.Add('the internet test page returns something else - a login page (hotel, guest Wi-Fi) or a proxy is in the way') }
        default {
            if ($GatewayOk -eq $false) {
                $out.Add("no internet - the router ($($gw -join ', ')) does not answer, check the cable or Wi-Fi and restart the router")
            } elseif ($Dns -eq 'fail') {
                $out.Add('no internet - name resolution (DNS) does not work, restart the router or check DNS servers set by hand')
            } else {
                $out.Add("no internet - the router answers but the internet does not, check the router's internet connection")
            }
        }
    }
    if ($Dns -eq 'wrong') {
        $out.Add("DNS gives a wrong address for $($script:ProbeHost) - name resolution may be redirected (router or DNS settings changed?)")
    }
    $out.ToArray()
}

# Entries of the hosts file as Name/Address pairs, without comments and localhost.
function Get-HostsEntries ([string[]]$Lines) {
    @(foreach ($line in @($Lines)) {
        $text  = ([string]$line -replace '#.*$', '').Trim()
        if (-not $text) { continue }
        $parts = @($text -split '\s+')
        if ($parts.Count -lt 2) { continue }
        foreach ($n in $parts[1..($parts.Count - 1)]) {
            if ($n.ToLowerInvariant() -in $script:LocalHostNames) { continue }
            [pscustomobject]@{ Name = $n; Address = $parts[0] }
        }
    })
}

function Get-HostsFindings ([object[]]$Entries) {
    @($Entries | Where-Object { $null -ne $_ } | ForEach-Object { 'hosts file sends {0} to {1}' -f $_.Name, $_.Address })
}

# A proxy or proxy script set in a user's Internet Options sends that user's web traffic elsewhere.
function Get-ProxyFindings ([object[]]$Settings) {
    @(foreach ($s in @($Settings | Where-Object { $null -ne $_ })) {
        if ([int]$s.ProxyEnable -ne 0 -and $s.ProxyServer) { "user $($s.User): proxy $($s.ProxyServer) is set (Internet Options)" }
        if ($s.AutoConfigUrl) { "user $($s.User): proxy script $($s.AutoConfigUrl) is set (Internet Options)" }
    })
}

function Format-Result ([string]$Result, [string]$Fail = 'failed', [string]$Wrong = 'wrong answer') {
    switch ($Result) { 'ok' { 'ok' } 'wrong' { $Wrong } default { $Fail } }
}

# Keeps the notification short: at most $Max findings plus a count of the rest.
function Limit-Findings ([string[]]$Findings, [int]$Max = $script:MaxFindings) {
    $all = @($Findings | Where-Object { $_ })
    if ($all.Count -le $Max) { return $all }
    @($all[0..($Max - 1)]) + "... and $($all.Count - $Max) more (see the log)"
}

# Monitor settings that -Install stores in the scheduled task (-File and -DataDir are added by PCWatch.Core).
function Get-TaskArguments ([int]$Keep, [string]$Url, [bool]$NoRep = $false, [string[]]$AllowedDns = @()) {
    $a   = @('-KeepDays', $Keep)
    if ($NoRep) { $a += '-NoRepair' }
    $dns = @(ConvertTo-AddressList $AllowedDns)
    if ($dns.Count -gt 0) { $a += @('-AllowedDnsServers', ($dns -join ',')) }
    if ($Url) { $a += @('-NotifyUrl', $Url) }
    $a
}

# === Repairs (call the I/O functions) =======================================

# Renews the lease of every connected DHCP adapter without an address; a renewal only counts as a
# repair when the adapter has an address afterwards. Returns the repair texts.
function Invoke-AddressRepair {
    @(foreach ($a in @(Select-DhcpRenewals (Get-NetAdapterInfo))) {
        $accepted = $false
        try { $accepted = [bool](Invoke-DhcpRenew $a.Guid) }
        catch { Write-Host "    DHCP renewal of $($a.Name) failed: $($_.Exception.Message)" -ForegroundColor Yellow }
        $addr  = @(Get-NetAdapterInfo | Where-Object { $_.Guid -eq $a.Guid } | Select-Object -First 1 |
                   ForEach-Object { Get-UsableAddresses $_ })
        if ($accepted -and $addr.Count -gt 0) {
            Write-Host ('    {0}: new address {1}' -f $a.Name, $addr[0]) -ForegroundColor Green
            'renewed the DHCP lease of {0}, address now {1}' -f $a.Name, $addr[0]
        } else {
            Write-Host "    $($a.Name): still no address after the DHCP renewal" -ForegroundColor Yellow
        }
    })
}

# Clears the DNS cache when the probe name does not resolve to the right address while an adapter
# is usable; a repair only when it resolves afterwards. Returns the repair texts.
function Invoke-DnsRepair {
    if (@(Select-UsableAdapters (Get-NetAdapterInfo)).Count -eq 0) { return @() }
    $before = Get-DnsResult @(Resolve-HostAddresses $script:ProbeHost)
    if ($before -eq 'ok') { return @() }
    Clear-DnsCache
    $after = Get-DnsResult @(Resolve-HostAddresses $script:ProbeHost)
    if ($after -eq 'ok') {
        Write-Host '    DNS cache cleared, name resolution works again' -ForegroundColor Green
        return @("cleared the DNS cache - name resolution works again (was: $(Format-Result $before))")
    }
    Write-Host '    DNS cache cleared, name resolution still does not work' -ForegroundColor Yellow
    @()
}

# === Status collection (calls the I/O functions, never throws) ==============

# Every source on its own: one that can not be read becomes a finding, the others still run.
function Get-NetStatus ([hashtable]$Cfg) {
    $found   = [System.Collections.Generic.List[string]]::new()
    $summary = [ordered]@{}

    $adapters     = @()
    $adaptersRead = $false
    try {
        $adapters     = @(Get-NetAdapterInfo)
        $adaptersRead = $true
        foreach ($a in $adapters) {
            $addr = @($a.IPv4 | Where-Object { $_ })
            $text = $a.Status
            if ($a.Status -eq 'Up') {
                $text += ', ' + $(if ($addr.Count) { $addr -join ' ' } else { 'no address' })
                $text += ', gateway ' + $(if (@($a.Gateways).Count) { $a.Gateways -join ' ' } else { '-' })
                $text += ', DNS ' + $(if (@($a.StaticDns).Count) { 'by hand ' + ($a.StaticDns -join ' ') } elseif ($a.Dhcp) { 'from DHCP' } else { '-' })
            }
            $summary["$($a.Kind): $($a.Name)"] = $text
        }
        foreach ($f in Get-AdapterFindings $adapters) { $found.Add($f) }
        foreach ($f in Get-StaticDnsFindings $adapters $Cfg.AllowedDns) { $found.Add($f) }
    } catch { $found.Add("could not read the network adapters: $($_.Exception.Message)") }

    # Probe only when an adapter can reach anything; without the adapters, probe anyway.
    $usable = @(Select-UsableAdapters $adapters)
    if (-not $adaptersRead -or $usable.Count -gt 0) {
        try {
            $gws  = @($usable | ForEach-Object { $_.Gateways } | Where-Object { $_ } | Select-Object -Unique)
            $gwOk = $null
            if ($gws.Count -gt 0) { $gwOk = [bool](@($gws | Where-Object { Test-Ping $_ }).Count) }
            $dns = Get-DnsResult @(Resolve-HostAddresses $script:ProbeHost)
            $web = Get-WebResult (Get-WebProbeContent $script:ProbeUrl)
            $summary['router answers']   = if ($null -eq $gwOk) { '-' } elseif ($gwOk) { 'yes' } else { 'no' }
            $summary['name resolution']  = Format-Result $dns
            $summary['internet test']    = Format-Result $web -Wrong 'other content'
            foreach ($f in Get-ConnectivityFindings $gws $gwOk $dns $web) { $found.Add($f) }
        } catch { $found.Add("could not test the connection: $($_.Exception.Message)") }
    }

    try {
        $entries = @(Get-HostsEntries (Get-HostsFileLines))
        $summary['hosts file entries'] = [string]$entries.Count
        foreach ($f in Get-HostsFindings $entries) { $found.Add($f) }
    } catch { $found.Add("could not read the hosts file: $($_.Exception.Message)") }

    try {
        $proxy = @(Get-ProxyFindings @(Get-UserProxySettings))
        $summary['user proxies'] = [string]$proxy.Count
        foreach ($f in $proxy) { $found.Add($f) }
    } catch { $found.Add("could not read the proxy settings: $($_.Exception.Message)") }

    [pscustomobject]@{ Summary = $summary; Findings = $found.ToArray() }
}

function Write-NetSummary ($Summary) {
    foreach ($e in $Summary.GetEnumerator()) {
        Write-Host ('    {0,-28} {1}' -f $e.Key, $e.Value) -ForegroundColor DarkGray
    }
}

# === CONFIG 2: monitor - checks and tasks ===================================
function New-ScriptContext (
    [bool]$Repair        = (-not $NoRepair.IsPresent),
    [string[]]$AllowedDns = $AllowedDnsServers
) {
    $script:Cfg = @{
        NoRepair   = -not $Repair
        AllowedDns = [string[]]@(ConvertTo-AddressList $AllowedDns)
    }

    $checks = @(Get-PCWatchBaseChecks ([State])) + @(       # RunningOnWindows, RunningAsAdmin
        [pscustomobject]@{ State = [State]::NetCmdletsAvailable; Phase = 'Preflight'
            Test = { Test-NetCmdlets }
            Hint = 'Network cmdlets (Get-NetAdapter, Get-NetIPAddress) not available' }
    )

    $tasks = @(
        # repair 1: a connected adapter without an address asks the router again
        [pscustomobject]@{ State = [State]::AddressesRenewed; Phase = 'Execute'
            Requires = [State]::NetCmdletsAvailable
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                # a repair that can not run is no failure of the run: the findings show the problem
                try   { foreach ($r in Invoke-AddressRepair) { $script:Repairs.Add($r) } }
                catch { Write-Host "    DHCP renewal skipped: $($_.Exception.Message)" -ForegroundColor Yellow } } }

        # repair 2: name resolution fails -> clear the DNS cache
        [pscustomobject]@{ State = [State]::DnsCacheCleared; Phase = 'Execute'
            Requires = [State]::AddressesRenewed
            Run    = {
                if ($script:Cfg.NoRepair) { return }
                try   { foreach ($r in Invoke-DnsRepair) { $script:Repairs.Add($r) } }
                catch { Write-Host "    clearing the DNS cache skipped: $($_.Exception.Message)" -ForegroundColor Yellow } } }

        # read-only: adapters, router, DNS, internet, DNS by hand, hosts, proxy -> findings
        [pscustomobject]@{ State = [State]::StatusCollected; Phase = 'Execute'
            Requires = [State]::NetCmdletsAvailable
            Run    = {
                $status = Get-NetStatus $script:Cfg
                Write-NetSummary $status.Summary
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
                -ScriptArguments (Get-TaskArguments $KeepDays $NotifyUrl $NoRepair.IsPresent $AllowedDnsServers) `
                -Description "Watches the network connection every $IntervalMinutes min (NetWatch $script:Version)"
        }
        'Uninstall' { New-PCWatchUninstallContext -StateType ([State]) -Name $script:Name }
        default     { New-ScriptContext }
    }
    Invoke-PCWatchScript -Context $ctx -Name $script:Name -Version $script:Version -Title 'network watch' `
        -Mode $mode -DataDir $DataDir -KeepDays $KeepDays -NotifyUrl $NotifyUrl -OkText 'Network OK' `
        -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback -Json:$Json -WhatIf:$WhatIfPreference
    exit $ctx.ExitCode
}
