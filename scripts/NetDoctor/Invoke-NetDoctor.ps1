#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Finds out why the internet did not work: when the connection was lost, what lay behind it
    and whether it works right now.
.DESCRIPTION
    Reads the Windows event logs of the last days (network connected / disconnected, Wi-Fi
    drops, DHCP problems, DNS time-outs, sleep, shutdown and restart), builds the list of
    outages and gives each one a cause: the PC was off or asleep (no real outage), the Wi-Fi
    connection dropped, the router gave no address, or the link was lost with no local sign of
    a cause (cable, router, modem, provider). Name-resolution failures while the connection
    was up are reported separately. A short live test shows which layer fails right now:
    adapter, address, router, internet by address, name resolution, web probe.
    Nothing is changed. The result is written to a log file and the folder opens in the
    Explorer with the log selected. The log holds outage times and fixed labels only: no
    adapter, network or Wi-Fi names, no addresses.
.PARAMETER Days
    How many days of history to read (1-30). Default 3.
.PARAMETER ReportDir
    Folder for the log. Default: %LOCALAPPDATA%\NetDoctor. A new file per run.
.PARAMETER NoOpen
    Do not open the folder of the new log in the Explorer.
.PARAMETER NoLog
    Do not write a log file and do not open the Explorer (used by DeepScan, which puts the
    result into its own log).
.PARAMETER NoLive
    Skip the live test (no ping, name lookup or web request is sent).
.PARAMETER Json
    Print one JSON object instead of the screen.
.PARAMETER PreflightOnly
    Only check that this is Windows.
.PARAMETER NoRollback
    Kept for the common interface; NetDoctor changes nothing, so there is nothing to roll back.
.OUTPUTS
    Exit code 0 nothing found, 10 preflight, 40 problems or hints to review.
.EXAMPLE
    .\Invoke-NetDoctor.ps1
.EXAMPLE
    .\Invoke-NetDoctor.ps1 -Days 14 -NoOpen
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1,30)][int]$Days = 3,
    [string]$ReportDir, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen, [switch]$NoLive, [switch]$NoLog
)
$script:Version = '1.1.2'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum DoctorState {
    None = 0
    Windows = 1
    Analysed = 2
}

# What the web probe of Windows itself (NCSI) must answer; anything else means a login page,
# a proxy or a redirecting DNS server sits in between.
$script:ProbeUrl = 'http://www.msftconnecttest.com/connecttest.txt'
$script:ProbeText = 'Microsoft Connect Test'
$script:ProbeHost = 'dns.msftncsi.com'
$script:MinOutageSeconds = 30

$script:Causes = [ordered]@{
    PcOff       = 'PC was off or restarting'
    Asleep      = 'PC was asleep'
    WifiDropped = 'Wi-Fi connection dropped'
    Dhcp        = 'No address from the router (DHCP)'
    LinkLost    = 'Link lost, no local sign of a cause'
}

# === I/O: every system access goes through these, so Pester can mock them ====

function Read-NetLog ([string]$LogName, [int[]]$Ids, [datetime]$Since, [int[]]$Levels, [string]$Provider) {
    # $null when the log cannot be read (missing, switched off, no access); @() when it holds
    # no such event.
    $filter = @{ LogName = $LogName; StartTime = $Since }
    if ($Ids) { $filter.Id = $Ids }
    if ($Levels) { $filter.Level = $Levels }
    if ($Provider) { $filter.ProviderName = $Provider }
    try {
        $found = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
        return @($found | ForEach-Object { [pscustomobject]@{ Id = [int]$_.Id; At = [datetime]$_.TimeCreated } } | Sort-Object At)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        return $null
    }
}

function Read-NetEvents ([datetime]$Since) {
    [pscustomobject]@{
        Network = Read-NetLog 'Microsoft-Windows-NetworkProfile/Operational' @(10000, 10001) $Since
        Wlan    = Read-NetLog 'Microsoft-Windows-WLAN-AutoConfig/Operational' @(8002, 8003) $Since
        Dhcp    = Read-NetLog 'Microsoft-Windows-Dhcp-Client/Admin' $null $Since @(2, 3)
        Dns     = Read-NetLog 'Microsoft-Windows-DNS-Client/Operational' @(1014) $Since
        Sleep   = Read-NetLog 'System' @(42, 107) $Since $null 'Microsoft-Windows-Kernel-Power'
        Boot    = Read-NetLog 'System' @(12, 13) $Since $null 'Microsoft-Windows-Kernel-General'
    }
}

function Test-NetPing ([string]$Address, [int]$Tries = 3, [int]$TimeoutMs = 1000) {
    $ping = [System.Net.NetworkInformation.Ping]::new()
    try {
        foreach ($i in 1..$Tries) {
            try { if ($ping.Send($Address, $TimeoutMs).Status -eq 'Success') { return $true } } catch { Write-Verbose "ping: $($_.Exception.Message)" }
        }
        return $false
    } finally { $ping.Dispose() }
}

function Resolve-NetName ([string]$Name, [int]$TimeoutMs = 5000) {
    try {
        $t = [System.Net.Dns]::GetHostAddressesAsync($Name)
        if (!$t.Wait($TimeoutMs)) { return @() }
        return @($t.Result | ForEach-Object { $_.IPAddressToString })
    } catch { return @() }
}

function Get-NetWebProbe ([string]$Url, [int]$TimeoutSec = 10) {
    $ProgressPreference = 'SilentlyContinue'
    try {
        $c = (Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop).Content
        if ($c -is [byte[]]) { $c = [Text.Encoding]::ASCII.GetString($c) }
        return [string]$c
    } catch { return $null }
}

function Get-NetLive {
    # One probe per layer, from the PC outwards. $null = not tested because an inner layer failed.
    $r = [ordered]@{ AdapterUp = $false; HasAddress = $false; GatewayPing = $null; InternetPing = $null; Dns = $null; Web = $null }
    try {
        $cfg = @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.NetAdapter.Status -eq 'Up' })
        $r.AdapterUp = $cfg.Count -gt 0
        $withIp = @($cfg | Where-Object { $_.IPv4Address -and ([string]$_.IPv4Address[0].IPAddress) -notlike '169.254.*' })
        $r.HasAddress = $withIp.Count -gt 0
        $gw = @($withIp | Where-Object { $_.IPv4DefaultGateway } | ForEach-Object { [string]$_.IPv4DefaultGateway.NextHop } | Select-Object -First 1)
    } catch { return [pscustomobject]$r }
    if (!$r.HasAddress) { return [pscustomobject]$r }
    if ($gw.Count) { $r.GatewayPing = Test-NetPing $gw[0] }
    $r.InternetPing = Test-NetPing '1.1.1.1'
    $r.Dns = (@(Resolve-NetName $script:ProbeHost).Count -gt 0)
    if ($r.Dns) { $r.Web = ((Get-NetWebProbe $script:ProbeUrl) -eq $script:ProbeText) }
    return [pscustomobject]$r
}

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    # Show the new log in Explorer (selected). Never in -Json runs, with -NoOpen, off Windows
    # or without a desktop session.
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

# === Pure logic (no I/O) ====================================================

function Get-NetOutages ($Events, [datetime]$Until) {
    # NetworkProfile 10000 = a network connected, 10001 = disconnected. An outage starts when
    # the last connected network goes and ends when one comes back. Shorter than
    # MinOutageSeconds counts as a blip.
    $depth = -1
    $from = $null
    $all = [Collections.Generic.List[object]]::new()
    foreach ($e in @($Events | Where-Object { $_.Id -in 10000, 10001 } | Sort-Object At)) {
        if ($depth -lt 0) { $depth = if ($e.Id -eq 10001) { 1 } else { 0 } }   # state before the first event
        if ($e.Id -eq 10000) {
            if ($depth -eq 0 -and $null -ne $from) { $all.Add([pscustomobject]@{ From = $from; To = $e.At; Ongoing = $false }); $from = $null }
            $depth++
        } else {
            if ($depth -gt 0) { $depth-- }
            if ($depth -eq 0 -and $null -eq $from) { $from = $e.At }
        }
    }
    if ($null -ne $from) { $all.Add([pscustomobject]@{ From = $from; To = $Until; Ongoing = $true }) }
    $real = @($all | Where-Object { ($_.To - $_.From).TotalSeconds -ge $script:MinOutageSeconds })
    return [pscustomobject]@{
        Outages = @($real | ForEach-Object { [pscustomobject]@{ From = $_.From; To = $_.To; Ongoing = $_.Ongoing; Seconds = [int]($_.To - $_.From).TotalSeconds } })
        Blips = $all.Count - $real.Count
    }
}

function Get-NetSleepIntervals ($PowerEvents) {
    $out = [Collections.Generic.List[object]]::new()
    $from = $null
    foreach ($e in @($PowerEvents | Where-Object { $_.Id -in 42, 107 } | Sort-Object At)) {
        if ($e.Id -eq 42) { if ($null -eq $from) { $from = $e.At } }
        elseif ($null -ne $from) { $out.Add([pscustomobject]@{ From = $from; To = $e.At }); $from = $null }
    }
    if ($null -ne $from) { $out.Add([pscustomobject]@{ From = $from; To = [datetime]::MaxValue }) }
    return $out.ToArray()
}

function Test-NetNear ($Events, [datetime]$From, [datetime]$To, [int]$PadMinutes = 2) {
    $pad = [TimeSpan]::FromMinutes($PadMinutes)
    foreach ($e in @($Events)) { if ($e.At -ge ($From - $pad) -and $e.At -le ($To + $pad)) { return $true } }
    return $false
}

function Get-OutageCause ($Outage, $Events, $SleepIntervals) {
    # Tested in this order; the first match wins.
    if (Test-NetNear $Events.Boot $Outage.From $Outage.To) { return 'PcOff' }
    foreach ($i in @($SleepIntervals)) { if ($i.From -le $Outage.To -and $i.To -ge $Outage.From) { return 'Asleep' } }
    if (Test-NetNear $Events.Wlan $Outage.From $Outage.To) { return 'WifiDropped' }
    if (Test-NetNear $Events.Dhcp $Outage.From $Outage.To) { return 'Dhcp' }
    return 'LinkLost'
}

function Get-DnsIncidents ($DnsEvents, $Outages, [int]$GapMinutes = 10, [int]$MinEvents = 3) {
    # Clusters of name-resolution time-outs that are not explained by a lost connection.
    $incidents = [Collections.Generic.List[object]]::new()
    $cluster = [Collections.Generic.List[object]]::new()
    $flush = {
        if ($cluster.Count -ge $MinEvents) {
            $f = $cluster[0].At
            $t = $cluster[$cluster.Count - 1].At
            $explained = $false
            foreach ($o in @($Outages)) { if ($f -le ($o.To + [TimeSpan]::FromMinutes(5)) -and $t -ge ($o.From - [TimeSpan]::FromMinutes(2))) { $explained = $true } }
            if (!$explained) { $incidents.Add([pscustomobject]@{ From = $f; To = $t; Count = $cluster.Count }) }
        }
        $cluster.Clear()
    }
    foreach ($e in @($DnsEvents | Sort-Object At)) {
        if ($cluster.Count -and ($e.At - $cluster[$cluster.Count - 1].At).TotalMinutes -gt $GapMinutes) { & $flush }
        $cluster.Add($e)
    }
    & $flush
    return $incidents.ToArray()
}

function Get-NetLiveVerdict ($Live) {
    # The innermost failing layer, in plain words. Level OK when everything answers.
    if (!$Live.AdapterUp) { return [pscustomobject]@{ Level = 'PROBLEM'; Layer = 'Adapter'; Title = 'No network adapter is connected right now.'; Actions = @('Check the cable, the Wi-Fi switch and airplane mode.') } }
    if (!$Live.HasAddress) { return [pscustomobject]@{ Level = 'PROBLEM'; Layer = 'Address'; Title = 'The adapter is connected but has no usable address (the router did not hand one out).'; Actions = @('Restart the router, then disconnect and reconnect the PC.') } }
    if ($Live.GatewayPing -eq $false) { return [pscustomobject]@{ Level = 'PROBLEM'; Layer = 'Router'; Title = 'The router does not answer.'; Actions = @('Check that the router is on and the cable or Wi-Fi is connected; restart the router.') } }
    if ($Live.InternetPing -eq $false) { return [pscustomobject]@{ Level = 'PROBLEM'; Layer = 'Internet'; Title = 'The router answers, but there is no internet behind it.'; Actions = @('Look at the router status page and restart router and modem; if it stays, the provider has a fault.') } }
    if ($Live.Dns -eq $false) { return [pscustomobject]@{ Level = 'PROBLEM'; Layer = 'Dns'; Title = 'The internet answers by address, but names do not resolve (DNS).'; Actions = @('Restart the router; check the DNS servers set on the adapter.') } }
    if ($Live.Web -eq $false) { return [pscustomobject]@{ Level = 'HINT'; Layer = 'Web'; Title = 'Names resolve, but the Windows web probe gets a wrong answer or none (login page, proxy or filter in between).'; Actions = @('Open a web page and look for a login or block page; check the proxy settings.') } }
    return [pscustomobject]@{ Level = 'OK'; Layer = 'None'; Title = 'The connection works right now (adapter, router, internet, DNS and web probe answer).'; Actions = @() }
}

function Get-NetDiagnosis ($Analysis, $Live, [int]$Days = 3) {
    $out = [Collections.Generic.List[object]]::new()
    $real = @($Analysis.Outages | Where-Object { $_.Cause -notin 'PcOff', 'Asleep' })
    $n = $real.Count
    if (!$Analysis.NetworkKnown) {
        $out.Add([pscustomobject]@{ Level = 'HINT'; Title = 'The network event log could not be read (missing, switched off or no access).'; Actions = @('Run again from an administrator window.') })
    }
    elseif ($Analysis.OutageCount -eq 0 -and $Analysis.Blips -eq 0 -and !$Analysis.AnyEvents) {
        $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('The network log holds no connect or disconnect event in the last {0} days.' -f $Days); Actions = @('The internet may not have been down, or the log was cleared. Try -Days with a larger number.') })
    }
    elseif ($n -eq 0) {
        $out.Add([pscustomobject]@{ Level = 'OK'; Title = ('No lost connection in the last {0} days that this PC did not cause itself.' -f $Days); Actions = @('If a single site or an app failed, the cause is on its side or at the provider, not here.') })
    }
    else {
        $by = @{}
        foreach ($o in $real) { $by[$o.Cause] = 1 + [int]$by[$o.Cause] }
        $minutes = [int][math]::Round((($real | Measure-Object Seconds -Sum).Sum) / 60)
        $out.Add([pscustomobject]@{ Level = $(if ($n -ge 2) { 'PROBLEM' } else { 'HINT' }); Title = ('{0} real outage(s) in {1} days, {2} minute(s) in total without a connection.' -f $n, $Days, $minutes); Actions = @() })
        if ($by['WifiDropped'] -ge 1) {
            $out.Add([pscustomobject]@{ Level = $(if ($by['WifiDropped'] * 2 -ge $n) { 'PROBLEM' } else { 'HINT' }); Title = ('{0} outage(s) came with a dropped Wi-Fi connection.' -f $by['WifiDropped'])
                Actions = @('Move closer to the router or use a cable.', 'Update the Wi-Fi driver; switch off "Allow the computer to turn off this device" for the Wi-Fi adapter.') })
        }
        if ($by['Dhcp'] -ge 1) {
            $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('{0} outage(s) came with address problems (DHCP).' -f $by['Dhcp']); Actions = @('Restart the router; check that its address pool is not full.') })
        }
        if ($by['LinkLost'] -ge 1) {
            $out.Add([pscustomobject]@{ Level = $(if ($by['LinkLost'] * 2 -ge $n) { 'PROBLEM' } else { 'HINT' }); Title = ('{0} outage(s) with no local cause: the PC saw the link go away.' -f $by['LinkLost'])
                Actions = @('Typical causes: cable or port, router or modem restart, provider fault.', 'Look at the router event log for the same times (the log lists them).') })
        }
        $hours = @($real | Group-Object { $_.From.Hour } | Where-Object Count -ge 3 | Sort-Object Count -Descending)
        if ($hours.Count) {
            $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('{0} outages began around {1}:00. A timer is likely.' -f $hours[0].Count, ([int]$hours[0].Name).ToString('00')); Actions = @('Check the router for a nightly reconnect, update or restart timer.') })
        }
    }
    if ($Analysis.DnsIncidents -gt 0) {
        $out.Add([pscustomobject]@{ Level = 'HINT'; Title = ('{0} time(s) names stopped resolving while the connection was up.' -f $Analysis.DnsIncidents); Actions = @('That points to the DNS server (router or provider), not to the link. Restart the router; try another DNS server.') })
    }
    if ($Live) {
        $lv = Get-NetLiveVerdict $Live
        if ($lv.Level -ne 'OK' -or $out.Count -eq 0) { $out.Add([pscustomobject]@{ Level = $lv.Level; Title = ('Right now: ' + $lv.Title); Actions = $lv.Actions }) }
        elseif (@($out | Where-Object Level -ne 'OK').Count) { $out.Add([pscustomobject]@{ Level = 'OK'; Title = ('Right now: ' + $lv.Title); Actions = @() }) }
    }
    if (@($Analysis.Outages | Where-Object Ongoing).Count -and !$Live) {
        $out.Add([pscustomobject]@{ Level = 'PROBLEM'; Title = 'The connection is down at this moment.'; Actions = @('Run again without -NoLive to see which layer fails.') })
    }
    if (!$out.Count) { $out.Add([pscustomobject]@{ Level = 'OK'; Title = 'Nothing found.'; Actions = @() }) }
    return $out.ToArray()
}

function Get-NetVerdict ($Diagnosis) {
    if (@($Diagnosis | Where-Object Level -eq 'PROBLEM').Count) { return 'PROBLEM' }
    if (@($Diagnosis | Where-Object Level -eq 'HINT').Count) { return 'ATTENTION' }
    return 'HEALTHY'
}

function Format-NetDuration ([int]$Seconds) {
    if ($Seconds -lt 120) { return '{0} s' -f $Seconds }
    if ($Seconds -lt 7200) { return '{0} min' -f [int][math]::Round($Seconds / 60) }
    return '{0:0.0} h' -f ($Seconds / 3600)
}

function Get-NetReportLines ($Diagnosis, $Verdict, $Analysis, $Live, [int]$Days) {
    # The report as { Text; Color } lines: printed in colour on screen, plain text in the log.
    $L = [Collections.Generic.List[object]]::new()
    $add = { param($t, $c = 'Gray') $L.Add([pscustomobject]@{ Text = $t; Color = $c }) }
    & $add ('NET DOCTOR {0}  -  why did the internet not work?' -f $script:Version) 'Cyan'
    & $add ('Run {0:yyyy-MM-dd HH:mm}, last {1} day(s)' -f (Get-Date), $Days) 'DarkGray'
    & $add ''
    & $add ('VERDICT  {0}' -f $Verdict) $(@{ HEALTHY = 'Green'; ATTENTION = 'Yellow'; PROBLEM = 'Red' }[$Verdict])
    $n = 0
    foreach ($d in $Diagnosis) {
        $n++
        & $add ''
        & $add ('{0}. [{1}] {2}' -f $n, $d.Level, $d.Title) @{ PROBLEM = 'Red'; HINT = 'Yellow'; OK = 'Green' }[$d.Level]
        foreach ($a in $d.Actions) { & $add ('     - {0}' -f $a) }
    }
    if ($Analysis.Outages.Count) {
        & $add ''
        & $add 'Outages (no network connected)' 'Cyan'
        foreach ($o in $Analysis.Outages) {
            $end = if ($o.Ongoing) { 'still down' } else { '{0:HH:mm:ss}' -f $o.To }
            $real = $o.Cause -notin 'PcOff', 'Asleep'
            & $add ('  {0:yyyy-MM-dd HH:mm:ss} - {1,-10} {2,8}  {3}' -f $o.From, $end, (Format-NetDuration $o.Seconds), $script:Causes[$o.Cause]) $(if ($real) { 'Yellow' } else { 'Gray' })
        }
        if ($Analysis.Blips) { & $add ('  plus {0} blip(s) shorter than {1} s' -f $Analysis.Blips, $script:MinOutageSeconds) 'DarkGray' }
    }
    if ($Analysis.DnsIncidentList.Count) {
        & $add ''
        & $add 'Names stopped resolving while the connection was up' 'Cyan'
        foreach ($i in $Analysis.DnsIncidentList) { & $add ('  {0:yyyy-MM-dd HH:mm} - {1:HH:mm}  {2} time-out(s)' -f $i.From, $i.To, $i.Count) 'Yellow' }
    }
    if ($Live) {
        & $add ''
        & $add 'Live test (this moment)' 'Cyan'
        $fmt = { param($v) if ($null -eq $v) { 'not tested' } elseif ($v) { 'ok' } else { 'FAILED' } }
        & $add ('  Adapter connected   {0}' -f (& $fmt $Live.AdapterUp))
        & $add ('  Usable address      {0}' -f (& $fmt $Live.HasAddress))
        & $add ('  Router answers      {0}' -f (& $fmt $Live.GatewayPing))
        & $add ('  Internet by address {0}' -f (& $fmt $Live.InternetPing))
        & $add ('  Names resolve       {0}' -f (& $fmt $Live.Dns))
        & $add ('  Windows web probe   {0}' -f (& $fmt $Live.Web))
    }
    return $L.ToArray()
}

function Invoke-NetDoctor {
    param($Days, $ReportDir, $Json, $PreflightOnly, $NoOpen = $false, $NoLive = $false, $NoLog = $false)
    $windows = Test-PCWatchWindows
    $state = @{ Done = $false }
    $checks = @(
        @{ State = [DoctorState]::Windows; Phase = 'Preflight'; Test = { $windows }.GetNewClosure() }
        @{ State = [DoctorState]::Analysed; Phase = 'Post'; Test = { $state.Done }.GetNewClosure() }
    )
    $only = $PreflightOnly -or $WhatIfPreference
    $analysis = $null
    $live = $null
    $diagnosis = @()
    $lines = @()
    $logPath = $null
    if ($windows -and !$only) {
        try {
            $until = Get-Date
            $since = $until.AddDays(-$Days)
            if (!$Json) { Write-Host '  [1/3] Reading the Windows event logs ...' -ForegroundColor Cyan }
            $ev = Read-NetEvents $since
            if (!$Json) { Write-Host '  [2/3] Finding the outages and their causes ...' -ForegroundColor Cyan }
            $ob = Get-NetOutages @($ev.Network) $until
            $sleep = @(Get-NetSleepIntervals @($ev.Sleep))
            $safe = [pscustomobject]@{ Boot = @($ev.Boot); Wlan = @($ev.Wlan); Dhcp = @($ev.Dhcp) }
            $outages = @($ob.Outages | ForEach-Object { [pscustomobject]@{ From = $_.From; To = $_.To; Ongoing = $_.Ongoing; Seconds = $_.Seconds; Cause = (Get-OutageCause $_ $safe $sleep) } })
            $dns = @(Get-DnsIncidents @($ev.Dns) $outages)
            $analysis = [pscustomobject]@{
                NetworkKnown = ($null -ne $ev.Network); AnyEvents = (@($ev.Network).Count -gt 0)
                Outages = $outages; OutageCount = $outages.Count; Blips = $ob.Blips
                DnsIncidents = $dns.Count; DnsIncidentList = $dns
            }
            if (!$NoLive) {
                if (!$Json) { Write-Host '  [3/3] Testing the connection right now ...' -ForegroundColor Cyan }
                $live = Get-NetLive
            }
            $diagnosis = @(Get-NetDiagnosis $analysis $live $Days)
            $state.Done = $true
        } catch {
            $diagnosis = @([pscustomobject]@{ Level = 'HINT'; Title = 'The run could not be completed.'; Actions = @('Run again; if it repeats, send the exit code and mask shown below.') })
        }
    }
    $ctx = New-PCWatchContext -StateType ([DoctorState]) -Checks $checks -Tasks @()
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback -WhatIf:$WhatIfPreference
    $verdict = Get-NetVerdict $diagnosis
    $exit = $ctx.ExitCode
    if (!$exit -and !$only -and $verdict -ne 'HEALTHY') { $exit = 40 }
    if ($state.Done) {
        # the report lines are also the console output, so they exist with and without a log file
        $lines = @(Get-NetReportLines $diagnosis $verdict $analysis $live $Days)
    }
    if ($state.Done -and !$NoLog) {
        try {
            if (!$ReportDir) { $ReportDir = Join-Path $env:LOCALAPPDATA 'NetDoctor' }
            if (!(Test-Path -LiteralPath $ReportDir)) { $null = New-Item -ItemType Directory -Path $ReportDir -ErrorAction Stop }
            $name = 'NetDoctor-{0}-{1}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 6))
            $logPath = Join-Path $ReportDir $name
            $stream = [IO.File]::Open($logPath, 'CreateNew', 'Write', 'None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes((($lines | ForEach-Object { $_.Text }) -join "`r`n") + "`r`n")
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        } catch { $logPath = $null }
    }
    if ($Json) {
        [ordered]@{
            Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx.State; Verdict = $verdict
            Diagnosis = @($diagnosis | ForEach-Object { [ordered]@{ Level = $_.Level; Title = $_.Title; Actions = $_.Actions } })
            Outages = $(if ($analysis) { @($analysis.Outages | ForEach-Object { [ordered]@{ From = $_.From.ToString('s'); To = $_.To.ToString('s'); Seconds = $_.Seconds; Ongoing = $_.Ongoing; Cause = $_.Cause; CauseText = $script:Causes[$_.Cause] } }) } else { @() })
            Live = $live; Log = $logPath
        } | ConvertTo-Json -Depth 8
    }
    elseif ($state.Done) {
        Write-Host ''
        foreach ($l in $lines) { Write-Host ('  ' + $l.Text) -ForegroundColor $l.Color }
        Write-Host ''
        if ($logPath) { Write-Host "  Log: $logPath" -ForegroundColor DarkGray; Open-ReportFolder $logPath $NoOpen }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, [long]$ctx.State) -ForegroundColor DarkGray
    } else {
        $what = if (!$windows) { 'This script needs Windows.' } else { 'Preflight passed.' }
        Write-Host "  $what" -ForegroundColor Yellow
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, [long]$ctx.State)
    }
    $script:DoctorExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-NetDoctor $Days $ReportDir $Json $PreflightOnly $NoOpen $NoLive $NoLog
    exit $script:DoctorExit
}
