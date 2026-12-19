#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Intensive, read-only scan of a Windows PC that lists every problem it can find.
.DESCRIPTION
    Runs a fixed list of scan modules and collects findings (PROBLEM or HINT) per category:

      Events     disk and file system errors, hardware errors (WHEA), bluescreens, unexpected
                 restarts, display driver resets, low memory, failing services, crashing programs
      Disks      health, wear, temperature, read/write errors, free space
      Integrity  Windows component store (DISM) and system files (SFC /verifyonly)  [slow, admin]
      Devices    devices with a driver or hardware error in the device manager
      Services   automatic services that are stopped after a failure
      Startup    slow boots, many start-up programs
      Resources  memory, page file, uptime
      Updates    last installed update, pending restart, update service
      Security   Defender, firewall, UAC, SMBv1, Secure Boot, activation
      Battery    wear of the battery (laptops)
      Net setup  per adapter: connection, self-assigned (169.254) address, DHCP, lease, gateway, DNS
                 servers (set by hand, answering), Wi-Fi signal, DHCP client errors
      Network    the NetDoctor analysis (outages, DNS, live test)

    Nothing is changed. A module that cannot run (no administrator rights, log switched off,
    no such hardware) is listed under "Not checked" instead of being counted as healthy. The
    result goes to a log file and the folder opens in the Explorer with the log selected. The
    log holds counts, device, service and program names and times; no user names, addresses
    or paths.
.PARAMETER Days
    How many days of event history to read (1-90). Default 14.
.PARAMETER Quick
    Skip the slow integrity scan (DISM /ScanHealth and SFC /verifyonly, 5 to 20 minutes).
.PARAMETER NoNetwork
    Skip the network module.
.PARAMETER ReportDir
    Folder for the log. Default: %LOCALAPPDATA%\DeepScan. A new file per run.
.PARAMETER NoOpen
    Do not open the folder of the new log in the Explorer.
.PARAMETER Json
    Print one JSON object instead of the screen.
.PARAMETER PreflightOnly
    Only check that this is Windows.
.PARAMETER NoRollback
    Kept for the common interface; DeepScan changes nothing.
.OUTPUTS
    Exit code 0 nothing found, 10 preflight, 40 problems or hints to review.
.EXAMPLE
    .\Invoke-DeepScan.ps1            # from an administrator window: everything
.EXAMPLE
    .\Invoke-DeepScan.ps1 -Quick -Days 30
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1,90)][int]$Days = 14,
    [string]$ReportDir, [switch]$Quick, [switch]$NoNetwork, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen
)
$script:Version = '1.2.0'
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum ScanState {
    None = 0
    Windows = 1
    Scanned = 2
}

$script:ProbeHost = 'dns.msftncsi.com'

# === Findings ===============================================================

function New-ScanFinding ([string]$Category, [string]$Level, [string]$Title, [string[]]$Actions = @()) {
    [pscustomobject]@{ Category = $Category; Level = $Level; Title = $Title; Actions = @($Actions) }
}

function Format-ScanTop ($Groups, [int]$Max = 5) {
    # "name (3), other (2)" from Group-Object output, biggest first.
    (@($Groups | Sort-Object Count -Descending | Select-Object -First $Max | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Count })) -join ', '
}

# === I/O: every system access goes through these, so Pester can mock them ====

function Read-ScanLog ([string]$Log, [datetime]$Since, [int[]]$Levels = @(1, 2, 3), [int]$Max = 20000) {
    # $null when the log cannot be read, @() when it holds no such event.
    $filter = @{ LogName = $Log; StartTime = $Since; Level = $Levels }
    try {
        $found = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        return $null
    }
    return @($found | ForEach-Object {
        [pscustomobject]@{ Id = [int]$_.Id; At = [datetime]$_.TimeCreated; Provider = [string]$_.ProviderName
            Data0 = $(if ($_.Properties.Count -gt 0) { [string]$_.Properties[0].Value } else { '' }) } })
}

function Read-ScanEvents ($Ctx) {
    $sys = Read-ScanLog 'System' $Ctx.Since
    $app = Read-ScanLog 'Application' $Ctx.Since
    if ($null -eq $sys -and $null -eq $app) { return $null }
    return [pscustomobject]@{ System = @($sys); Application = @($app) }
}

function Read-ScanDisks ($Ctx) {
    try {
        $disks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
            $rel = $null
            try { $rel = Get-StorageReliabilityCounter -PhysicalDisk $_ -ErrorAction Stop } catch { $rel = $null }
            [pscustomobject]@{ Name = [string]$_.FriendlyName; Health = [string]$_.HealthStatus; Operational = (@($_.OperationalStatus) -join ',')
                Wear = $(if ($rel) { $rel.Wear } else { $null }); Temperature = $(if ($rel) { $rel.Temperature } else { $null })
                ReadErrors = $(if ($rel) { $rel.ReadErrorsUncorrected } else { $null }); WriteErrors = $(if ($rel) { $rel.WriteErrorsUncorrected } else { $null }) } })
        $vols = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.Size -gt 0 } | ForEach-Object {
            [pscustomobject]@{ Letter = [string]$_.DriveLetter; SizeGB = [math]::Round($_.Size / 1GB, 1); FreeGB = [math]::Round($_.SizeRemaining / 1GB, 1) } })
        return [pscustomobject]@{ Disks = $disks; Volumes = $vols }
    } catch { return $null }
}

function Get-ScanFileLength ([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return [long](Get-Item -LiteralPath $Path).Length }
    return [long]0
}

function Read-ScanFileFrom ([string]$Path, [long]$Offset) {
    # Only what was appended since $Offset, read as a stream: CBS.log can be hundreds of MB and
    # Get-Content would take many minutes. After a log rotation (file shorter than before) the
    # whole new file is read. $null when it cannot be read.
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            if ($fs.Length -lt $Offset) { $Offset = 0 }
            $null = $fs.Seek($Offset, 'Begin')
            $sr = [IO.StreamReader]::new($fs)
            return $sr.ReadToEnd()
        } finally { $fs.Dispose() }
    } catch { return $null }
}

function Get-ScanSfcViolations ($Text) {
    # Damaged files SFC could not or did not verify, counted from the new CBS.log text. $null
    # when there is no text. The CBS log is never translated.
    if ($null -eq $Text) { return $null }
    return @([regex]::Matches([string]$Text, '(?m)\[SR\].*(Cannot repair member file|do not match)')).Count
}

function Write-ScanNote ([string]$Text) { if (!$script:ScanQuiet) { Write-Host $Text -ForegroundColor DarkGray } }

function Read-ScanIntegrity ($Ctx) {
    # Needs an administrator window. Image health from DISM, system files from SFC (verify
    # only) with the result read from the CBS log, which is never translated.
    if (!(Test-PCWatchAdmin)) { return $null }
    Write-ScanNote ('    DISM check ({0}) ...' -f $(if ($Ctx.Quick) { 'quick' } else { 'a few minutes' }))
    try {
        $health = if ($Ctx.Quick) { [string](Repair-WindowsImage -Online -CheckHealth -ErrorAction Stop).ImageHealthState }
                  else { [string](Repair-WindowsImage -Online -ScanHealth -ErrorAction Stop).ImageHealthState }
    } catch { $health = $null }
    $sfc = $null
    if (!$Ctx.Quick) {
        $cbs = Join-Path $env:SystemRoot 'Logs\CBS\CBS.log'
        Write-ScanNote '    SFC verify (5 to 20 minutes, no progress shown) ...'
        $before = Get-ScanFileLength $cbs
        & sfc.exe /verifyonly | Out-Null
        $sfc = Get-ScanSfcViolations (Read-ScanFileFrom $cbs $before)
    }
    if ($null -eq $health -and $null -eq $sfc) { return $null }
    return [pscustomobject]@{ ImageHealth = $health; SfcViolations = $sfc }
}

function Read-ScanDevices ($Ctx) {
    try {
        return [pscustomobject]@{ Bad = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.ConfigManagerErrorCode -ne 0 } |
            ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Code = [int]$_.ConfigManagerErrorCode } }) }
    } catch { return $null }
}

function Read-ScanServices ($Ctx) {
    try {
        return [pscustomobject]@{ Failed = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State='Stopped'" -ErrorAction Stop |
            Where-Object { $_.ExitCode -notin 0, 1077 } | ForEach-Object { [pscustomobject]@{ Name = [string]$_.DisplayName; ExitCode = [int]$_.ExitCode } }) }
    } catch { return $null }
}

function Read-ScanStartup ($Ctx) {
    $boots = @()
    try {
        $boots = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100; StartTime = $Ctx.Since } -MaxEvents 10 -ErrorAction Stop | ForEach-Object {
            $x = [xml]$_.ToXml()
            $d = @($x.Event.EventData.Data | Where-Object { $_.Name -eq 'BootTime' })
            if ($d.Count) { [int]([int64]$d[0].'#text' / 1000) } })
    } catch { $boots = @() }
    $count = $null
    try { $count = @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop).Count } catch { $count = $null }
    if (!$boots.Count -and $null -eq $count) { return $null }
    return [pscustomobject]@{ BootSeconds = @($boots); StartupPrograms = $count }
}

function Read-ScanResources ($Ctx) {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $pf = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue).Count
        return [pscustomobject]@{ TotalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); FreePercent = [int](100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)
            UptimeDays = [int]((Get-Date) - $os.LastBootUpTime).TotalDays; PageFiles = $pf }
    } catch { return $null }
}

function Read-ScanUpdates ($Ctx) {
    $last = $null
    try { $last = @(Get-HotFix -ErrorAction Stop | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn) } catch { $last = $null }
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    $svc = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
    if ($null -eq $last -and !$svc) { return $null }
    return [pscustomobject]@{ LastDays = $(if ($last -and $last.Count) { [int]((Get-Date) - [datetime]$last[0]).TotalDays } else { $null })
        RestartPending = [bool]$pending; UpdateServiceDisabled = [bool]($svc -and [string]$svc.StartType -eq 'Disabled') }
}

function Read-ScanSecurity ($Ctx) {
    $r = [ordered]@{ DefenderRealtime = $null; SignatureDays = $null; ScanDays = $null; FirewallOff = @(); Uac = $null; Smb1 = $null; SecureBoot = $null; Licensed = $null }
    try { $mp = Get-MpComputerStatus -ErrorAction Stop; $r.DefenderRealtime = [bool]$mp.RealTimeProtectionEnabled; $r.SignatureDays = [int]$mp.AntivirusSignatureAge
          if ($mp.QuickScanEndTime) { $r.ScanDays = [int]((Get-Date) - [datetime]$mp.QuickScanEndTime).TotalDays } } catch { Write-Verbose 'no Defender status' }
    try { $r.FirewallOff = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { !$_.Enabled } | ForEach-Object { [string]$_.Name }) } catch { $r.FirewallOff = $null }
    try { $r.Uac = ([int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA) -eq 1 } catch { Write-Verbose 'no UAC value' }
    try { $r.Smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { Write-Verbose 'no SMB config' }
    try { $r.SecureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { Write-Verbose 'no Secure Boot info' }
    try { $lic = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop)
          if ($lic.Count) { $r.Licensed = (@($lic | Where-Object LicenseStatus -eq 1).Count -gt 0) } } catch { Write-Verbose 'no licence info' }
    return [pscustomobject]$r
}

function Read-ScanBattery ($Ctx) {
    try {
        if (!@(Get-CimInstance Win32_Battery -ErrorAction Stop).Count) { return [pscustomobject]@{ NotApplicable = $true } }
        $design = (Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1).DesignedCapacity
        $full = (Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1).FullChargedCapacity
        if (!$design -or !$full) { return $null }
        return [pscustomobject]@{ HealthPercent = [int][math]::Min(100, 100 * $full / $design) }
    } catch { return $null }
}

function Test-ScanDnsServer ([string]$Server) {
    try { $null = Resolve-DnsName -Name $script:ProbeHost -Server $Server -DnsOnly -QuickTimeout -ErrorAction Stop; return $true } catch { return $false }
}

function Get-ScanWifiSignal {
    # Signal quality in percent of the connected Wi-Fi, from "netsh wlan show interfaces". The
    # labels depend on the Windows language, the "NN%" value does not. $null without Wi-Fi.
    try {
        $line = @((& netsh.exe wlan show interfaces 2>$null) | Where-Object { $_ -match '^\s*\S.*:\s*\d{1,3}\s*%\s*$' } | Select-Object -First 1)
        if ($line.Count -and $line[0] -match '(\d{1,3})\s*%') { return [int]$Matches[1] }
    } catch { return $null }
    return $null
}

function Read-ScanNetSetup ($Ctx) {
    # Addresses are only judged (self-assigned or not), never kept.
    try {
        $nics = @(Get-NetAdapter -Physical -ErrorAction Stop)
        $cfgs = @(Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction Stop)
    } catch { return $null }
    $signal = $null
    $adapters = @(foreach ($a in $nics) {
        $c = @($cfgs | Where-Object { $_.SettingID -eq [string]$a.InterfaceGuid }) | Select-Object -First 1
        $kind = if ([string]$a.PhysicalMediaType -like '*802.11*') { 'Wi-Fi' } elseif ([string]$a.PhysicalMediaType -like '*802.3*') { 'Ethernet' } else { 'Other' }
        $ips = @(if ($c) { @($c.IPAddress) | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } })
        $dns = @(if ($c -and $c.DNSServerSearchOrder) { @($c.DNSServerSearchOrder) })
        $static = $false
        $reg = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $a.InterfaceGuid) -ErrorAction SilentlyContinue
        if ($reg -and $reg.PSObject.Properties['NameServer'] -and $reg.NameServer) { $static = $true }
        $up = ([string]$a.Status -eq 'Up')
        $answering = 0
        if ($up) { foreach ($d in $dns) { if (Test-ScanDnsServer $d) { $answering++ } } }
        if ($up -and $kind -eq 'Wi-Fi' -and $null -eq $signal) { $signal = Get-ScanWifiSignal }
        [pscustomobject]@{
            Kind = $kind; Status = [string]$a.Status
            HasIPv4 = ($ips.Count -gt 0); Apipa = (@($ips | Where-Object { $_ -like '169.254.*' }).Count -gt 0)
            Usable = (@($ips | Where-Object { $_ -notlike '169.254.*' }).Count -gt 0)
            Gateways = $(if ($c -and $c.DefaultIPGateway) { @($c.DefaultIPGateway).Count } else { 0 })
            Dhcp = $(if ($c) { [bool]$c.DHCPEnabled } else { $true }); DhcpServer = $(if ($c) { [bool]$c.DHCPServer } else { $false })
            LeaseExpired = $(if ($c -and $c.DHCPEnabled -and $c.DHCPLeaseExpires) { ([datetime]$c.DHCPLeaseExpires -lt (Get-Date)) } else { $false })
            DnsServers = $dns.Count; DnsAnswering = $answering; StaticDns = $static
        }
    })
    return [pscustomobject]@{ Adapters = $adapters; WifiSignal = $signal; DhcpEvents = (Read-ScanDhcpEvents $Ctx.Since) }
}

function Read-ScanDhcpEvents ([datetime]$Since) {
    # Warnings and errors of the DHCP client; $null when the log cannot be read.
    $e = Read-ScanLog 'Microsoft-Windows-Dhcp-Client/Admin' $Since @(2, 3) 5000
    if ($null -eq $e) { return $null }
    return @($e)
}

function Read-ScanNetwork ($Ctx) {
    # Runs NetDoctor next to this script without its own log; DeepScan puts the details into its log.
    $nd = Join-Path $PSScriptRoot '../NetDoctor/Invoke-NetDoctor.ps1'
    if (!(Test-Path -LiteralPath $nd)) { return $null }
    try {
        $exe = if (Get-Command powershell.exe -ErrorAction SilentlyContinue) { 'powershell.exe' } else { 'pwsh' }
        $text = (& $exe -NoProfile -ExecutionPolicy Bypass -File $nd -Json -NoOpen -NoLog -Days ([Math]::Min(30, $Ctx.Days)) | Out-String)
        return ($text | ConvertFrom-Json)
    } catch { return $null }
}

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

# === Pure logic (no I/O): one analyser per module ===========================

function Get-ScanEventFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $sys = @($Raw.System)
    $app = @($Raw.Application)
    $d = $Ctx.Days
    $disk = @($sys | Where-Object { $_.Provider -in 'disk', 'Ntfs', 'stornvme', 'storahci', 'storport', 'volmgr' -and $_.Id -in 7, 11, 15, 51, 55, 129, 153 })
    if ($disk.Count) { $out.Add((New-ScanFinding 'Events' 'PROBLEM' ('{0} disk or file system error(s) in {1} days (bad blocks, controller resets, file system damage).' -f $disk.Count, $d) @('Back up the data now.', 'Check the disk health below and run chkdsk; replace the disk when it keeps happening.'))) }
    $whea = @($sys | Where-Object { $_.Provider -eq 'Microsoft-Windows-WHEA-Logger' })
    if ($whea.Count) { $out.Add((New-ScanFinding 'Events' 'PROBLEM' ('{0} hardware error(s) reported by the processor or mainboard (WHEA) in {1} days.' -f $whea.Count, $d) @('Typical causes: overheating, overclocking, failing RAM or CPU. Reset the BIOS to defaults and test the RAM.'))) }
    $bsod = @($sys | Where-Object { $_.Id -eq 1001 -and $_.Provider -like '*SystemErrorReporting*' })
    if ($bsod.Count) { $out.Add((New-ScanFinding 'Events' 'PROBLEM' ('{0} bluescreen(s) in {1} days.' -f $bsod.Count, $d) @('Update the drivers (graphics, chipset, network) and test the RAM; RebootWatch shows the stop codes.'))) }
    $power = @($sys | Where-Object { $_.Provider -eq 'Microsoft-Windows-Kernel-Power' -and $_.Id -eq 41 })
    if ($power.Count) { $out.Add((New-ScanFinding 'Events' $(if ($power.Count -ge 3) { 'PROBLEM' } else { 'HINT' }) ('The PC restarted without a clean shutdown {0} time(s) in {1} days (power loss, crash or reset button).' -f $power.Count, $d) @('Check the power supply and cable; with a bluescreen at the same time follow that finding.'))) }
    $gpu = @($sys | Where-Object { $_.Provider -eq 'Display' -and $_.Id -eq 4101 })
    if ($gpu.Count) { $out.Add((New-ScanFinding 'Events' 'HINT' ('The graphics driver stopped responding and recovered {0} time(s).' -f $gpu.Count) @('Update or reinstall the graphics driver; check the graphics card temperature.'))) }
    $mem = @($sys | Where-Object { $_.Provider -eq 'Microsoft-Windows-Resource-Exhaustion-Detector' -and $_.Id -eq 2004 })
    if ($mem.Count) { $out.Add((New-ScanFinding 'Events' 'HINT' ('Windows ran out of memory {0} time(s).' -f $mem.Count) @('Close memory-hungry programs, add RAM or enlarge the page file.'))) }
    $scm = @($sys | Where-Object { $_.Provider -eq 'Service Control Manager' -and $_.Id -in 7000, 7001, 7009, 7011, 7023, 7031, 7034 })
    if ($scm.Count) { $out.Add((New-ScanFinding 'Events' 'HINT' ('{0} service failure(s): {1}.' -f $scm.Count, (Format-ScanTop ($scm | Group-Object Data0))) @('A service that fails repeatedly belongs to a broken program or driver: repair or uninstall it.'))) }
    $crash = @($app | Where-Object { $_.Provider -in 'Application Error', 'Application Hang' -and $_.Id -in 1000, 1002 } | Group-Object Data0 | Where-Object Count -ge 3)
    if ($crash.Count) { $out.Add((New-ScanFinding 'Events' 'HINT' ('Programs that crashed or hung at least 3 times in {0} days: {1}.' -f $d, (Format-ScanTop $crash)) @('Update or reinstall them; run the integrity scan if many different programs crash.'))) }
    $known = @($disk + $whea + $bsod + $power + $gpu + $mem + $scm)
    $noisy = @($sys | Where-Object { $_ -notin $known } | Group-Object Provider | Where-Object Count -ge 50)
    if ($noisy.Count) { $out.Add((New-ScanFinding 'Events' 'HINT' ('Event sources with 50 or more warnings or errors: {0}.' -f (Format-ScanTop $noisy 3)) @('Look at the newest of these events in the Event Viewer (Windows Logs > System).'))) }
    return $out.ToArray()
}

function Get-ScanDiskFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    foreach ($k in @($Raw.Disks)) {
        if ($k.Health -ne 'Healthy' -or $k.Operational -notin 'OK', '') {
            $out.Add((New-ScanFinding 'Disks' 'PROBLEM' ('Disk "{0}" reports health {1} ({2}).' -f $k.Name, $k.Health, $k.Operational) @('Back up now and replace the disk.')))
        }
        if ($null -ne $k.Wear -and $k.Wear -ge 80) { $out.Add((New-ScanFinding 'Disks' 'PROBLEM' ('SSD "{0}" is worn out to {1}%.' -f $k.Name, $k.Wear) @('Plan to replace it.'))) }
        elseif ($null -ne $k.Wear -and $k.Wear -ge 50) { $out.Add((New-ScanFinding 'Disks' 'HINT' ('SSD "{0}" is worn to {1}%.' -f $k.Name, $k.Wear) @('Keep a current backup.'))) }
        if ($null -ne $k.Temperature -and $k.Temperature -ge 70) { $out.Add((New-ScanFinding 'Disks' 'HINT' ('Disk "{0}" runs hot ({1} C).' -f $k.Name, $k.Temperature) @('Improve the airflow.'))) }
        if ((([int]$k.ReadErrors) + ([int]$k.WriteErrors)) -gt 0) { $out.Add((New-ScanFinding 'Disks' 'HINT' ('Disk "{0}" counts {1} uncorrected read and {2} write error(s).' -f $k.Name, [int]$k.ReadErrors, [int]$k.WriteErrors) @('Back up and watch whether the number grows.'))) }
    }
    foreach ($v in @($Raw.Volumes)) {
        $pct = 100 * $v.FreeGB / $v.SizeGB
        if ($pct -lt 5 -or $v.FreeGB -lt 5) { $out.Add((New-ScanFinding 'Disks' 'PROBLEM' ('Drive {0}: is almost full ({1} GB of {2} GB free).' -f $v.Letter, $v.FreeGB, $v.SizeGB) @('Free space: Settings > System > Storage; DiskSpaceWatch shows what takes it.'))) }
        elseif ($pct -lt 10 -or $v.FreeGB -lt 15) { $out.Add((New-ScanFinding 'Disks' 'HINT' ('Drive {0}: is getting full ({1} GB of {2} GB free).' -f $v.Letter, $v.FreeGB, $v.SizeGB) @('Free some space before updates fail.'))) }
    }
    return $out.ToArray()
}

function Get-ScanIntegrityFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $fix = 'In an administrator window: DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow, then restart.'
    if ($Raw.ImageHealth -and $Raw.ImageHealth -ne 'Healthy') { $out.Add((New-ScanFinding 'Integrity' 'PROBLEM' ('The Windows component store is damaged ({0}).' -f $Raw.ImageHealth) @($fix))) }
    if ($null -ne $Raw.SfcViolations -and $Raw.SfcViolations -gt 0) { $out.Add((New-ScanFinding 'Integrity' 'PROBLEM' ('SFC found {0} damaged system file(s).' -f $Raw.SfcViolations) @($fix))) }
    return $out.ToArray()
}

function Get-ScanDeviceFindings ($Raw, $Ctx) {
    $bad = @($Raw.Bad)
    if (!$bad.Count) { return @() }
    $names = (@($bad | Select-Object -First 6 | ForEach-Object { '{0} (code {1})' -f $_.Name, $_.Code })) -join ', '
    return @(New-ScanFinding 'Devices' 'PROBLEM' ('{0} device(s) with a driver or hardware error: {1}.' -f $bad.Count, $names) @('Device manager: open the device, read the status, update or reinstall the driver.'))
}

function Get-ScanServiceFindings ($Raw, $Ctx) {
    $f = @($Raw.Failed)
    if (!$f.Count) { return @() }
    $names = (@($f | Select-Object -First 8 | ForEach-Object { $_.Name })) -join ', '
    return @(New-ScanFinding 'Services' 'HINT' ('{0} automatic service(s) stopped after an error: {1}.' -f $f.Count, $names) @('Start them in services.msc; if they stop again, repair or remove the program they belong to.'))
}

function Get-ScanStartupFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $boots = @($Raw.BootSeconds)
    if ($boots.Count) {
        $avg = [int](($boots | Measure-Object -Average).Average)
        if ($avg -ge 120) { $out.Add((New-ScanFinding 'Startup' 'HINT' ('Booting takes {0} s on average (last {1} boots).' -f $avg, $boots.Count) @('Cut start-up programs in Task Manager > Start-up; check the system disk health.'))) }
    }
    if ($null -ne $Raw.StartupPrograms -and $Raw.StartupPrograms -gt 25) { $out.Add((New-ScanFinding 'Startup' 'HINT' ('{0} programs start with Windows.' -f $Raw.StartupPrograms) @('Switch off what you do not need in Task Manager > Start-up.'))) }
    return $out.ToArray()
}

function Get-ScanResourceFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.TotalGB -lt 4) { $out.Add((New-ScanFinding 'Resources' 'HINT' ('Only {0} GB RAM: too little for current Windows.' -f $Raw.TotalGB) @('Add RAM if the board allows.'))) }
    if ($Raw.FreePercent -lt 10) { $out.Add((New-ScanFinding 'Resources' 'HINT' ('Only {0}% of the RAM is free right now.' -f $Raw.FreePercent) @('Close programs; look at Task Manager > Processes sorted by memory.'))) }
    if ($Raw.PageFiles -eq 0) { $out.Add((New-ScanFinding 'Resources' 'HINT' 'No page file is set up.' @('System settings > Advanced > Performance > Virtual memory: let Windows manage it.')) ) }
    if ($Raw.UptimeDays -ge 14) { $out.Add((New-ScanFinding 'Resources' 'HINT' ('The PC was not restarted for {0} days (Fast Startup keeps the kernel running).' -f $Raw.UptimeDays) @('Use Restart (not Shut down) once in a while so updates and driver fixes apply.'))) }
    return $out.ToArray()
}

function Get-ScanUpdateFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($null -ne $Raw.LastDays -and $Raw.LastDays -ge 60) { $out.Add((New-ScanFinding 'Updates' $(if ($Raw.LastDays -ge 120) { 'PROBLEM' } else { 'HINT' }) ('The last Windows update was installed {0} days ago.' -f $Raw.LastDays) @('Settings > Windows Update: check for updates; UpdateWatch shows why they fail.'))) }
    if ($Raw.RestartPending) { $out.Add((New-ScanFinding 'Updates' 'HINT' 'A restart is waiting to finish an update or installation.' @('Restart the PC.'))) }
    if ($Raw.UpdateServiceDisabled) { $out.Add((New-ScanFinding 'Updates' 'PROBLEM' 'The Windows Update service is disabled.' @('Set the service "wuauserv" back to Manual.'))) }
    return $out.ToArray()
}

function Get-ScanSecurityFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.DefenderRealtime -eq $false) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' 'Defender real-time protection is off.' @('Windows Security > Virus & threat protection: switch it on (unless another antivirus is installed).'))) }
    if ($null -ne $Raw.SignatureDays -and $Raw.SignatureDays -ge 7) { $out.Add((New-ScanFinding 'Security' 'HINT' ('The virus signatures are {0} days old.' -f $Raw.SignatureDays) @('Update them in Windows Security.'))) }
    if ($null -ne $Raw.ScanDays -and $Raw.ScanDays -ge 30) { $out.Add((New-ScanFinding 'Security' 'HINT' ('The last Defender quick scan ended {0} days ago.' -f $Raw.ScanDays) @('Run a scan.'))) }
    if ($Raw.FirewallOff -and @($Raw.FirewallOff).Count) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' ('The firewall is off for: {0}.' -f (@($Raw.FirewallOff) -join ', ')) @('Switch it on in Windows Security > Firewall.'))) }
    if ($Raw.Uac -eq $false) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' 'User Account Control (UAC) is switched off.' @('Switch it on in the user account settings.'))) }
    if ($Raw.Smb1 -eq $true) { $out.Add((New-ScanFinding 'Security' 'HINT' 'The outdated SMBv1 file sharing protocol is enabled.' @('Disable it: Windows Features > SMB 1.0/CIFS File Sharing Support.'))) }
    if ($Raw.SecureBoot -eq $false) { $out.Add((New-ScanFinding 'Security' 'HINT' 'Secure Boot is off.' @('Switch it on in the UEFI settings if the system allows it.'))) }
    if ($Raw.Licensed -eq $false) { $out.Add((New-ScanFinding 'Security' 'HINT' 'Windows is not activated.' @('Settings > System > Activation.'))) }
    return $out.ToArray()
}

function Get-ScanBatteryFindings ($Raw, $Ctx) {
    if ($Raw.HealthPercent -lt 60) { return @(New-ScanFinding 'Battery' $(if ($Raw.HealthPercent -lt 40) { 'PROBLEM' } else { 'HINT' }) ('The battery holds only {0}% of its original capacity.' -f $Raw.HealthPercent) @('Plan a battery replacement.')) }
    return @()
}

function Get-ScanNetSetupFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $adapters = @($Raw.Adapters)
    $up = @($adapters | Where-Object Status -eq 'Up')
    if ($adapters.Count -and !$up.Count) {
        $out.Add((New-ScanFinding 'Net setup' 'PROBLEM' ('No network adapter is connected ({0}).' -f ((@($adapters | ForEach-Object { '{0}: {1}' -f $_.Kind, $_.Status })) -join ', ')) @('Check the cable, the Wi-Fi switch and airplane mode; enable a disabled adapter in the network settings.')))
    }
    $anyUsable = [bool](@($up | Where-Object Usable).Count)
    foreach ($a in $up) {
        $w = '{0} adapter' -f $a.Kind
        if ($a.Apipa -and !$a.Usable) { $out.Add((New-ScanFinding 'Net setup' $(if ($anyUsable) { 'HINT' } else { 'PROBLEM' }) ('The {0} has only a self-assigned 169.254.x.x address: no DHCP server answered.' -f $w) @('Restart the router, then disconnect and reconnect the adapter (or run ipconfig /renew).'))) }
        elseif (!$a.HasIPv4) { $out.Add((New-ScanFinding 'Net setup' 'PROBLEM' ('The {0} is connected but has no IPv4 address.' -f $w) @('Restart the router and the adapter; check that DHCP is switched on.'))) }
        if ($a.Usable -and $a.Gateways -eq 0) { $out.Add((New-ScanFinding 'Net setup' 'PROBLEM' ('The {0} has an address but no default gateway: no way out of the local network.' -f $w) @('Set the router address as gateway, or switch the adapter to automatic (DHCP).'))) }
        if (!$a.Dhcp -and $a.Usable) { $out.Add((New-ScanFinding 'Net setup' 'HINT' ('The {0} uses an address set by hand (DHCP is off).' -f $w) @('Fine for a server; otherwise switch to "Obtain an IP address automatically".'))) }
        if ($a.Dhcp -and $a.LeaseExpired) { $out.Add((New-ScanFinding 'Net setup' 'PROBLEM' ('The DHCP lease of the {0} has expired and was not renewed.' -f $w) @('Run ipconfig /renew; if it fails the router or its DHCP service is not answering.'))) }
        if ($a.Usable -and $a.DnsServers -eq 0) { $out.Add((New-ScanFinding 'Net setup' 'PROBLEM' ('The {0} has no DNS server.' -f $w) @('Set DNS to automatic or enter the router address.'))) }
        elseif ($a.DnsServers -gt 0 -and $a.DnsAnswering -eq 0) { $out.Add((New-ScanFinding 'Net setup' 'PROBLEM' ('None of the {0} DNS server(s) of the {1} answers.' -f $a.DnsServers, $w) @('Restart the router; try another DNS server (for example the router address).'))) }
        elseif ($a.DnsServers -gt $a.DnsAnswering) { $out.Add((New-ScanFinding 'Net setup' 'HINT' ('{0} of {1} DNS servers of the {2} do not answer.' -f ($a.DnsServers - $a.DnsAnswering), $a.DnsServers, $w) @('Remove or replace the dead DNS server; it slows every lookup.'))) }
        if ($a.StaticDns) { $out.Add((New-ScanFinding 'Net setup' 'HINT' ('The {0} uses DNS servers set by hand.' -f $w) @('Check they are the ones you want (a leftover entry can redirect or break name lookups).'))) }
    }
    if ($null -ne $Raw.WifiSignal -and $Raw.WifiSignal -lt 40) { $out.Add((New-ScanFinding 'Net setup' 'HINT' ('The Wi-Fi signal is weak ({0}%).' -f $Raw.WifiSignal) @('Move closer to the router, change its channel or use a cable.'))) }
    $dhcp = @($Raw.DhcpEvents)
    if ($null -ne $Raw.DhcpEvents -and $dhcp.Count -ge 5) {
        $top = Format-ScanTop (@($dhcp | Group-Object Id) | ForEach-Object { [pscustomobject]@{ Name = ('ID ' + $_.Name); Count = $_.Count } }) 3
        $out.Add((New-ScanFinding 'Net setup' 'HINT' ('{0} DHCP client warning(s) or error(s) in {1} days: {2}.' -f $dhcp.Count, $Ctx.Days, $top) @('Look at them in the Event Viewer (Applications and Services Logs > Microsoft > Windows > Dhcp-Client); many point to a router that answers late or not at all.')))
    }
    return $out.ToArray()
}

function Get-ScanNetworkFindings ($Raw, $Ctx) {
    # NetDoctor's own findings, without its OK lines.
    return @(@($Raw.Diagnosis) | Where-Object { $_.Level -in 'PROBLEM', 'HINT' } | ForEach-Object { New-ScanFinding 'Network' $_.Level $_.Title @($_.Actions) })
}

function Format-ScanDuration ([int]$Seconds) {
    if ($Seconds -lt 120) { return '{0} s' -f $Seconds }
    if ($Seconds -lt 7200) { return '{0} min' -f [int][math]::Round($Seconds / 60) }
    return '{0:0.0} h' -f ($Seconds / 3600)
}

function Get-ScanNetworkDetails ($Raw, $Ctx) {
    # Plain lines for the log: the outage list and the live test of NetDoctor, also when nothing was found.
    $L = [Collections.Generic.List[string]]::new()
    $out = @($Raw.Outages)
    if ($out.Count) {
        $L.Add(('Outages (no network connected), last {0} day(s):' -f [Math]::Min(30, $Ctx.Days)))
        foreach ($o in $out) {
            $to = if ($o.Ongoing) { 'still down' } else { '{0:HH:mm:ss}' -f [datetime]$o.To }
            $L.Add(('  {0:yyyy-MM-dd HH:mm:ss} - {1,-10} {2,8}  {3}' -f [datetime]$o.From, $to, (Format-ScanDuration ([int]$o.Seconds)), $o.CauseText))
        }
    } else { $L.Add(('No outage in the last {0} day(s).' -f [Math]::Min(30, $Ctx.Days))) }
    if ($Raw.Live) {
        $fmt = { param($v) if ($null -eq $v) { 'not tested' } elseif ($v) { 'ok' } else { 'FAILED' } }
        $L.Add('Live test:')
        $L.Add(('  Adapter connected   {0}' -f (& $fmt $Raw.Live.AdapterUp)))
        $L.Add(('  Usable address      {0}' -f (& $fmt $Raw.Live.HasAddress)))
        $L.Add(('  Router answers      {0}' -f (& $fmt $Raw.Live.GatewayPing)))
        $L.Add(('  Internet by address {0}' -f (& $fmt $Raw.Live.InternetPing)))
        $L.Add(('  Names resolve       {0}' -f (& $fmt $Raw.Live.Dns)))
        $L.Add(('  Windows web probe   {0}' -f (& $fmt $Raw.Live.Web)))
    }
    return $L.ToArray()
}

function Get-ScanModules ($Ctx) {
    # Order: quick modules first. Admin = $true needs an administrator window.
    $m = @(
        @{ Name = 'Event logs';           Reader = 'Read-ScanEvents';    Analyser = 'Get-ScanEventFindings' }
        @{ Name = 'Disks';                Reader = 'Read-ScanDisks';     Analyser = 'Get-ScanDiskFindings' }
        @{ Name = 'Devices';              Reader = 'Read-ScanDevices';   Analyser = 'Get-ScanDeviceFindings' }
        @{ Name = 'Services';             Reader = 'Read-ScanServices';  Analyser = 'Get-ScanServiceFindings' }
        @{ Name = 'Startup';              Reader = 'Read-ScanStartup';   Analyser = 'Get-ScanStartupFindings' }
        @{ Name = 'Memory and uptime';    Reader = 'Read-ScanResources'; Analyser = 'Get-ScanResourceFindings' }
        @{ Name = 'Updates';              Reader = 'Read-ScanUpdates';   Analyser = 'Get-ScanUpdateFindings' }
        @{ Name = 'Security';             Reader = 'Read-ScanSecurity';  Analyser = 'Get-ScanSecurityFindings' }
        @{ Name = 'Battery';              Reader = 'Read-ScanBattery';   Analyser = 'Get-ScanBatteryFindings' }
    )
    if (!$Ctx.NoNetwork) { $m += @{ Name = 'Network setup'; Reader = 'Read-ScanNetSetup'; Analyser = 'Get-ScanNetSetupFindings' }
                           $m += @{ Name = 'Network'; Reader = 'Read-ScanNetwork'; Analyser = 'Get-ScanNetworkFindings'; Details = 'Get-ScanNetworkDetails' } }
    $m += @{ Name = $(if ($Ctx.Quick) { 'System integrity (quick)' } else { 'System integrity (slow)' }); Reader = 'Read-ScanIntegrity'; Analyser = 'Get-ScanIntegrityFindings' }
    return $m
}

function Invoke-ScanModules ($Ctx, [scriptblock]$Progress = {}) {
    # Every module is isolated: one that throws or cannot read its data lands in NotChecked.
    $findings = [Collections.Generic.List[object]]::new()
    $notChecked = [Collections.Generic.List[string]]::new()
    $notApplicable = [Collections.Generic.List[string]]::new()
    $details = [Collections.Generic.List[object]]::new()
    $modules = @(Get-ScanModules $Ctx)
    $i = 0
    foreach ($m in $modules) {
        $i++
        & $Progress $i $modules.Count $m.Name
        try {
            $raw = & $m.Reader $Ctx
            if ($null -eq $raw) { $notChecked.Add($m.Name); continue }
            if ($raw.PSObject.Properties['NotApplicable']) { $notApplicable.Add($m.Name); continue }   # e.g. no battery in a desktop
            foreach ($f in @(& $m.Analyser $raw $Ctx)) { $findings.Add($f) }
            if ($m.Details) { $details.Add([pscustomobject]@{ Name = $m.Name; Lines = @(& $m.Details $raw $Ctx) }) }
        } catch { $notChecked.Add($m.Name) }
    }
    return [pscustomobject]@{ Findings = $findings.ToArray(); NotChecked = $notChecked.ToArray(); NotApplicable = $notApplicable.ToArray(); Details = $details.ToArray(); Modules = $modules.Count }
}

function Get-ScanVerdict ($Findings) {
    if (@($Findings | Where-Object Level -eq 'PROBLEM').Count) { return 'PROBLEM' }
    if (@($Findings | Where-Object Level -eq 'HINT').Count) { return 'ATTENTION' }
    return 'HEALTHY'
}

function Get-ScanReportLines ($Result, $Verdict, [int]$Days, [bool]$Quick, [bool]$Admin) {
    $L = [Collections.Generic.List[object]]::new()
    $add = { param($t, $c = 'Gray') $L.Add([pscustomobject]@{ Text = $t; Color = $c }) }
    $f = @($Result.Findings)
    $p = @($f | Where-Object Level -eq 'PROBLEM').Count
    $h = @($f | Where-Object Level -eq 'HINT').Count
    & $add ('DEEP SCAN {0}  -  every problem this PC has' -f $script:Version) 'Cyan'
    & $add ('Run {0:yyyy-MM-dd HH:mm}, {1} day(s) of events, {2}, {3}' -f (Get-Date), $Days, $(if ($Quick) { 'quick' } else { 'full' }), $(if ($Admin) { 'administrator' } else { 'no administrator rights' })) 'DarkGray'
    & $add ''
    & $add ('VERDICT  {0}   ({1} problem(s), {2} hint(s))' -f $Verdict, $p, $h) $(@{ HEALTHY = 'Green'; ATTENTION = 'Yellow'; PROBLEM = 'Red' }[$Verdict])
    foreach ($level in 'PROBLEM', 'HINT') {
        $items = @($f | Where-Object Level -eq $level)
        if (!$items.Count) { continue }
        & $add ''
        & $add $(if ($level -eq 'PROBLEM') { 'Problems' } else { 'Hints' }) 'Cyan'
        $n = 0
        foreach ($x in $items) {
            $n++
            & $add ('  {0}. [{1}] {2}' -f $n, $x.Category, $x.Title) $(if ($level -eq 'PROBLEM') { 'Red' } else { 'Yellow' })
            foreach ($a in $x.Actions) { & $add ('       - {0}' -f $a) }
        }
    }
    if (!$f.Count) { & $add ''; & $add 'No problem found in the modules that ran.' 'Green' }
    if (@($Result.NotChecked).Count) {
        & $add ''
        & $add 'Not checked (no data, or administrator rights missing):' 'Yellow'
        foreach ($n in $Result.NotChecked) { & $add ('  - {0}' -f $n) }
        if (!$Admin) { & $add '  Use Start-DeepScan.cmd: it asks for administrator rights and gives the full picture.' }
    }
    foreach ($d in @($Result.Details)) {
        & $add ''
        & $add ('Details: {0}' -f $d.Name) 'Cyan'
        foreach ($line in @($d.Lines)) { & $add ('  {0}' -f $line) }
    }
    if (@($Result.NotApplicable).Count) { & $add ''; & $add ('Not applicable on this PC: {0}' -f (@($Result.NotApplicable) -join ', ')) 'DarkGray' }
    return $L.ToArray()
}

function Invoke-DeepScan {
    param($Days, $ReportDir, $Json, $PreflightOnly, $NoOpen = $false, $Quick = $false, $NoNetwork = $false)
    $script:ScanQuiet = [bool]$Json
    $windows = Test-PCWatchWindows
    $state = @{ Done = $false }
    $checks = @(
        @{ State = [ScanState]::Windows; Phase = 'Preflight'; Test = { $windows }.GetNewClosure() }
        @{ State = [ScanState]::Scanned; Phase = 'Post'; Test = { $state.Done }.GetNewClosure() }
    )
    $only = $PreflightOnly -or $WhatIfPreference
    $result = $null
    $lines = @()
    $logPath = $null
    $admin = $windows -and (Test-PCWatchAdmin)
    if ($windows -and !$only) {
        try {
            $ctx = [pscustomobject]@{ Days = $Days; Since = (Get-Date).AddDays(-$Days); Quick = [bool]$Quick; NoNetwork = [bool]$NoNetwork }
            $progress = { param($i, $n, $name) if (!$Json) { Write-Host ('  [{0}/{1}] {2} ...' -f $i, $n, $name) -ForegroundColor Cyan } }
            $result = Invoke-ScanModules $ctx $progress
            $state.Done = $true
        } catch { $result = $null }
    }
    $ctx2 = New-PCWatchContext -StateType ([ScanState]) -Checks $checks -Tasks @()
    $ctx2.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx2 -PreflightOnly:$only -NoRollback -WhatIf:$WhatIfPreference
    $verdict = if ($result) { Get-ScanVerdict $result.Findings } else { 'HEALTHY' }
    $exit = $ctx2.ExitCode
    if (!$exit -and !$only -and $verdict -ne 'HEALTHY') { $exit = 40 }
    if ($state.Done) {
        $lines = @(Get-ScanReportLines $result $verdict $Days ([bool]$Quick) $admin)
        try {
            if (!$ReportDir) { $ReportDir = Join-Path $env:LOCALAPPDATA 'DeepScan' }
            if (!(Test-Path -LiteralPath $ReportDir)) { $null = New-Item -ItemType Directory -Path $ReportDir -ErrorAction Stop }
            $logPath = Join-Path $ReportDir ('DeepScan-{0}-{1}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 6)))
            $stream = [IO.File]::Open($logPath, 'CreateNew', 'Write', 'None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes((($lines | ForEach-Object { $_.Text }) -join "`r`n") + "`r`n")
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        } catch { $logPath = $null }
    }
    if ($Json) {
        [ordered]@{ Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx2.State; Verdict = $verdict
            Findings = $(if ($result) { @($result.Findings | ForEach-Object { [ordered]@{ Category = $_.Category; Level = $_.Level; Title = $_.Title; Actions = $_.Actions } }) } else { @() })
            NotChecked = $(if ($result) { @($result.NotChecked) } else { @() }); NotApplicable = $(if ($result) { @($result.NotApplicable) } else { @() }); Log = $logPath } | ConvertTo-Json -Depth 6
    }
    elseif ($state.Done) {
        Write-Host ''
        foreach ($l in $lines) { Write-Host ('  ' + $l.Text) -ForegroundColor $l.Color }
        Write-Host ''
        if ($logPath) { Write-Host "  Log: $logPath" -ForegroundColor DarkGray; Open-ReportFolder $logPath $NoOpen }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, [long]$ctx2.State) -ForegroundColor DarkGray
    } else {
        $what = if (!$windows) { 'This script needs Windows.' } else { 'Preflight passed.' }
        Write-Host "  $what" -ForegroundColor Yellow
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, [long]$ctx2.State)
    }
    $script:ScanExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-DeepScan $Days $ReportDir $Json $PreflightOnly $NoOpen $Quick $NoNetwork
    exit $script:ScanExit
}
