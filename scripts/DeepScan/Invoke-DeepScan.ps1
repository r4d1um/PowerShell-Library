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
      Stability  Windows reliability index per day (1 to 10) and its low days
      CPU        throttling events (firmware or heat limit the processor), ACPI temperature
      Security   details: Defender detections and exclusions, RDP, guest, accounts without a password, shares
      Autostart  Run-key and Startup-folder entries that point to nothing or to Temp / Downloads
      File system  dirty bit, read-only chkdsk scan, TRIM, BitLocker, disk power-on hours
      Update failures  error codes of failed updates, blocking policies, pause, free space
      Persistence      scheduled tasks and services from Temp / Downloads, unquoted service paths, WMI consumers
      Hardening        failed sign-ins, many administrators, Defender tamper protection, PowerShell 2.0
      Boot slowdowns   programs that repeatedly slow the boot
      Recovery         Windows recovery environment, restore points
      Processes and ports  programs started from Temp, largest users, listening ports
      Power plan, Certificates
      Clock, Proxy and hosts, Defender scan, Hardware errors, Printing and backup, Disk temperature
      Smart cards      a card or USB token that Windows knows no driver for (reads the reader state only,
                       never the card), smart card service stopped although a reader is there
      Router (UPnP)    the router's own internet link status and online time (no login)
      Net quality      packet loss and latency to the router and the internet, DNS answer times
      Age        Windows build past its support end, old BIOS, old graphics/network drivers, unsigned drivers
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
$script:Version = '1.7.0'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum ScanState {
    None = 0
    Windows = 1
    Scanned = 2
}

$script:ProbeHost = 'dns.msftncsi.com'

# === Findings ===============================================================

function New-ScanFinding ([string]$Category, [string]$Level, [string]$Title, [string[]]$Actions = @()) {
    New-PCWatchFinding -Category $Category -Level $Level -Title $Title -Actions $Actions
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

function Read-ScanStability ($Ctx) {
    # Reliability Monitor: one stability index (1 to 10) per day, averaged. $null when Windows holds none.
    try {
        $m = @(Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction Stop | Where-Object { $_.TimeGenerated -ge $Ctx.Since })
    } catch { return $null }
    if (!$m.Count) { return $null }
    $days = @($m | Group-Object { ([datetime]$_.TimeGenerated).Date } | Sort-Object { [datetime]$_.Name } | ForEach-Object {
        [pscustomobject]@{ Day = [datetime]$_.Name; Index = [math]::Round((($_.Group | Measure-Object SystemStabilityIndex -Average).Average), 1) } })
    return [pscustomobject]@{ Days = $days }
}

function Read-ScanCpu ($Ctx) {
    $ev = Read-ScanLog 'System' $Ctx.Since @(1, 2, 3)
    $temp = $null
    try {
        $z = @(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop)
        if ($z.Count) { $temp = [int][math]::Round((($z | Measure-Object CurrentTemperature -Maximum).Maximum) / 10 - 273.15) }
    } catch { $temp = $null }
    if ($null -eq $ev -and $null -eq $temp) { return $null }
    return [pscustomobject]@{ Throttle = @(@($ev) | Where-Object { $_.Provider -eq 'Microsoft-Windows-Kernel-Processor-Power' -and $_.Id -eq 37 }).Count; TempC = $temp }
}

function Read-ScanSecurityDetails ($Ctx) {
    $r = [ordered]@{ Threats = $null; ThreatNames = @(); Exclusions = $null; RiskyExclusions = 0; RdpOn = $null; RdpNoNla = $null; GuestOn = $null; NoPassword = $null; Shares = $null }
    try {
        $r.Threats = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Ctx.Since }).Count
        if ($r.Threats) { $r.ThreatNames = @(Get-MpThreat -ErrorAction SilentlyContinue | Select-Object -First 5 -ExpandProperty ThreatName) }
        $mp = Get-MpPreference -ErrorAction Stop
        $ex = @(@($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension) | Where-Object { $_ })
        $r.Exclusions = $ex.Count
        $r.RiskyExclusions = @(@($mp.ExclusionPath) | Where-Object { $_ -and (Test-ScanRiskyPath ([string]$_)) }).Count
    } catch { Write-Verbose 'no Defender data' }
    try {
        $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        $r.RdpOn = ([int]$ts.fDenyTSConnections -eq 0)
        $wd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
        if ($wd -and $wd.PSObject.Properties['UserAuthentication']) { $r.RdpNoNla = ([int]$wd.UserAuthentication -eq 0) }
    } catch { Write-Verbose 'no RDP data' }
    try {
        $users = @(Get-LocalUser -ErrorAction Stop)
        $r.GuestOn = [bool](@($users | Where-Object { $_.SID.Value -like '*-501' -and $_.Enabled }).Count)
        $r.NoPassword = @($users | Where-Object { $_.Enabled -and $_.PasswordRequired -eq $false }).Count
    } catch { Write-Verbose 'no local users' }
    try { $r.Shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { !$_.Special } | ForEach-Object { [string]$_.Name }) } catch { Write-Verbose 'no shares' }
    if ($null -eq $r.Threats -and $null -eq $r.RdpOn -and $null -eq $r.NoPassword -and $null -eq $r.Shares) { return $null }
    return [pscustomobject]$r
}

function Read-ScanAutostart ($Ctx) {
    $entries = [Collections.Generic.List[object]]::new()
    $keys = @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Where = 'HKLM' }
              @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Where = 'HKLM' }
              @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Where = 'HKCU' })
    $read = $false
    foreach ($k in $keys) {
        $item = Get-ItemProperty -LiteralPath $k.Path -ErrorAction SilentlyContinue
        if (!$item) { continue }
        $read = $true
        foreach ($prop in $item.PSObject.Properties) {
            if ($prop.Name -like 'PS*' -or !($prop.Value -is [string])) { continue }
            $path = Get-ScanExePath ([string]$prop.Value)
            if (!$path) { continue }
            $entries.Add([pscustomobject]@{ Name = [string]$prop.Name; Where = $k.Where; Exists = (Test-Path -LiteralPath $path); Risky = (Test-ScanRiskyPath $path) })
        }
    }
    foreach ($dir in @([Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup'))) {
        if (!$dir -or !(Test-Path -LiteralPath $dir)) { continue }
        $read = $true
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe', '.bat', '.cmd', '.vbs', '.js', '.ps1' })) {
            $entries.Add([pscustomobject]@{ Name = [string]$f.Name; Where = 'Startup folder'; Exists = $true; Risky = $true })
        }
    }
    if (!$read) { return $null }
    return [pscustomobject]@{ Entries = $entries.ToArray() }
}

function Get-ScanTrimState ([string]$Text) {
    # "DisableDeleteNotify = 0" means TRIM is on. $null when the text has no such line.
    if ([string]$Text -match 'DisableDeleteNotify\s*=\s*(\d)') { return ([int]$Matches[1] -eq 0) }
    return $null
}

function Read-ScanFileSystem ($Ctx) {
    $admin = Test-PCWatchAdmin
    $vols = @()
    try {
        $vols = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | ForEach-Object {
            $l = [string]$_.DriveLetter
            $dirty = $null
            try { $dirty = [bool](Get-CimInstance Win32_Volume -Filter ("DriveLetter='{0}:'" -f $l) -ErrorAction Stop).DirtyBitSet } catch { $dirty = $null }
            $scan = $null
            if (!$Ctx.Quick -and $admin) { try { $scan = [string](Repair-Volume -DriveLetter $l -Scan -ErrorAction Stop) } catch { $scan = $null } }
            [pscustomobject]@{ Letter = $l; Dirty = $dirty; Scan = $scan } })
    } catch { return $null }
    $hasSsd = $false
    $hours = @()
    try {
        foreach ($d in @(Get-PhysicalDisk -ErrorAction Stop)) {
            if ([string]$d.MediaType -eq 'SSD') { $hasSsd = $true }
            $rel = $null
            try { $rel = Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop } catch { $rel = $null }
            if ($rel -and $rel.PowerOnHours) { $hours += [pscustomobject]@{ Name = [string]$d.FriendlyName; Hours = [int]$rel.PowerOnHours } }
        }
    } catch { Write-Verbose 'no disk counters' }
    $trim = $null
    try { $trim = Get-ScanTrimState ((& fsutil.exe behavior query DisableDeleteNotify 2>$null) | Out-String) } catch { $trim = $null }
    $bl = $null
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try { $bl = [string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus } catch { $bl = $null }
    }
    return [pscustomobject]@{ Volumes = $vols; HasSsd = $hasSsd; Trim = $trim; PowerOn = $hours; SystemDriveProtection = $bl; ScanRan = (!$Ctx.Quick -and $admin) }
}

function Read-ScanAge ($Ctx) {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $build = [int]$os.BuildNumber
        $business = ([string]$os.Caption -match 'Enterprise|Education')
    } catch { return $null }
    $bios = $null
    try { $bios = [int]((Get-Date) - [datetime](Get-CimInstance Win32_BIOS -ErrorAction Stop).ReleaseDate).TotalDays } catch { $bios = $null }
    $drivers = @()
    try {
        $drivers = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.DeviceName } | ForEach-Object {
            [pscustomobject]@{ Class = [string]$_.DeviceClass; Name = [string]$_.DeviceName; Provider = [string]$_.DriverProviderName
                AgeDays = $(if ($_.DriverDate) { [int]((Get-Date) - [datetime]$_.DriverDate).TotalDays } else { $null }); Signed = [bool]$_.IsSigned } })
    } catch { $drivers = @() }
    return [pscustomobject]@{ Build = $build; Business = $business; BiosAgeDays = $bios; Drivers = $drivers }
}

function Measure-ScanPing ([string]$Address, [int]$Count = 20, [int]$TimeoutMs = 1000) {
    $ping = [System.Net.NetworkInformation.Ping]::new()
    $ms = @()
    $lost = 0
    try {
        foreach ($i in 1..$Count) {
            try { $r = $ping.Send($Address, $TimeoutMs); if ($r.Status -eq 'Success') { $ms += [int]$r.RoundtripTime } else { $lost++ } } catch { $lost++ }
            Start-Sleep -Milliseconds 150
        }
    } finally { $ping.Dispose() }
    return [pscustomobject]@{ Sent = $Count; Lost = $lost
        AvgMs = $(if ($ms.Count) { [int](($ms | Measure-Object -Average).Average) } else { $null })
        MaxMs = $(if ($ms.Count) { [int](($ms | Measure-Object -Maximum).Maximum) } else { $null }) }
}

function Get-ScanGateway {
    try {
        $r = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1)
        if ($r.Count) { return [string]$r[0].NextHop }
    } catch { return $null }
    return $null
}

function Measure-ScanDnsTime ([string]$Server, [int]$Tries = 3) {
    $t = @()
    foreach ($i in 1..$Tries) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try { $null = Resolve-DnsName -Name $script:ProbeHost -Server $Server -DnsOnly -QuickTimeout -NoHostsFile -ErrorAction Stop; $t += [int]$sw.ElapsedMilliseconds } catch { Write-Verbose 'dns try failed' }
    }
    if (!$t.Count) { return $null }
    return [int](($t | Measure-Object -Average).Average)
}

function Read-ScanNetQuality ($Ctx) {
    # About 10 seconds: 20 pings to the router and to the internet, DNS answer times. Addresses are not kept.
    $gw = Get-ScanGateway
    if (!$gw) { return $null }
    $dns = @()
    try {
        $servers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique | Select-Object -First 3)
        $i = 0
        foreach ($s in $servers) { $i++; $dns += [pscustomobject]@{ Index = $i; Ms = (Measure-ScanDnsTime $s) } }
    } catch { $dns = @() }
    return [pscustomobject]@{ Gateway = (Measure-ScanPing $gw); Internet = (Measure-ScanPing '1.1.1.1'); Dns = $dns }
}

function Get-ScanUpnpStatus ([string]$Xml) {
    # The answer of the router's GetStatusInfo (UPnP IGD / FRITZ!Box TR-064): link status, last error, seconds online.
    if ($Xml -notmatch '<NewConnectionStatus>([^<]*)</NewConnectionStatus>') { return $null }
    $status = $Matches[1]
    $err = if ($Xml -match '<NewLastConnectionError>([^<]*)</NewLastConnectionError>') { $Matches[1] } else { '' }
    $up = if ($Xml -match '<NewUptime>(\d+)</NewUptime>') { [long]$Matches[1] } else { $null }
    return [pscustomobject]@{ Status = $status; LastError = $err; UptimeSeconds = $up }
}

function Read-ScanRouter ($Ctx) {
    # No login needed. A router without UPnP answers nothing: then this does not apply.
    $gw = Get-ScanGateway
    if (!$gw) { return $null }
    foreach ($svc in @(@{ Path = '/igdupnp/control/WANIPConn1'; Type = 'urn:schemas-upnp-org:service:WANIPConnection:1' }
                       @{ Path = '/igdupnp/control/WANPPPConn1'; Type = 'urn:schemas-upnp-org:service:WANPPPConnection:1' })) {
        $body = '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetStatusInfo xmlns:u="{0}"/></s:Body></s:Envelope>' -f $svc.Type
        $ProgressPreference = 'SilentlyContinue'
        try {
            $r = Invoke-WebRequest -Uri ('http://{0}:49000{1}' -f $gw, $svc.Path) -Method Post -Body $body -ContentType 'text/xml; charset="utf-8"' -Headers @{ SOAPAction = ('"{0}#GetStatusInfo"' -f $svc.Type) } -UseBasicParsing -TimeoutSec 4 -ErrorAction Stop
            $st = Get-ScanUpnpStatus ([string]$r.Content)
            if ($st) { return $st }
        } catch { continue }
    }
    return [pscustomobject]@{ NotApplicable = $true }
}

function Test-ScanUnquotedServicePath ([string]$Path) {
    # A service path with a space in the program part and no quotes: Windows may start a program planted in a parent folder.
    if ($Path -match '^\s*"') { return $false }
    if ($Path -match '(?i)^\s*([A-Za-z]:\\.+?\.exe)') { return ($Matches[1] -match '\s') }
    return $false
}

function Read-ScanPersistence ($Ctx) {
    $tasks = $null
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
            $t = $_
            foreach ($a in @($t.Actions)) {
                if ($a.PSObject.Properties['Execute'] -and $a.Execute) {
                    $p = Get-ScanExePath ([string]$a.Execute)
                    if ($p) { [pscustomobject]@{ Name = [string]$t.TaskName; Exists = (Test-Path -LiteralPath $p); Risky = (Test-ScanRiskyPath $p) } }
                }
            } })
    } catch { $tasks = $null }
    $svcs = $null
    try {
        $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName } | ForEach-Object {
            $p = Get-ScanExePath ([string]$_.PathName)
            [pscustomobject]@{ Name = [string]$_.DisplayName; Risky = [bool]($p -and (Test-ScanRiskyPath $p)); Unquoted = (Test-ScanUnquotedServicePath ([string]$_.PathName)) } })
    } catch { $svcs = $null }
    $wmi = 0
    try { $wmi = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop).Count + @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop).Count } catch { $wmi = 0 }
    if ($null -eq $tasks -and $null -eq $svcs) { return $null }
    return [pscustomobject]@{ Tasks = @($tasks); Services = @($svcs); WmiConsumers = $wmi }
}

function Read-ScanUpdateFailures ($Ctx) {
    $fail = @()
    try {
        $e = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 20, 25, 31; StartTime = $Ctx.Since } -MaxEvents 500 -ErrorAction Stop)
        $fail = @($e | ForEach-Object { $c = ''; if ([string]$_.Message -match '0x[0-9A-Fa-f]{8}') { $c = $Matches[0].ToLower() }; [pscustomobject]@{ At = [datetime]$_.TimeCreated; Code = $c } })
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { return $null } }
    $free = $null
    try { $free = [math]::Round(([IO.DriveInfo]$env:SystemDrive).AvailableFreeSpace / 1GB, 1) } catch { $free = $null }
    $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    $wsus = [bool]($pol -and $pol.PSObject.Properties['WUServer'] -and $pol.WUServer)
    $blocked = [bool]($pol -and (($pol.PSObject.Properties['DisableWindowsUpdateAccess'] -and $pol.DisableWindowsUpdateAccess -eq 1) -or ($pol.PSObject.Properties['NoAutoUpdate'] -and $pol.NoAutoUpdate -eq 1)))
    $pausedDays = $null
    $ux = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -ErrorAction SilentlyContinue
    if ($ux -and $ux.PSObject.Properties['PauseUpdatesExpiryTime'] -and $ux.PauseUpdatesExpiryTime) {
        try { $left = ([datetime]$ux.PauseUpdatesExpiryTime) - (Get-Date); if ($left.TotalDays -gt 0) { $pausedDays = [int]$left.TotalDays } } catch { $pausedDays = $null }
    }
    return [pscustomobject]@{ Failures = $fail; SystemFreeGB = $free; Wsus = $wsus; Blocked = $blocked; PausedDays = $pausedDays }
}

function Read-ScanHardening ($Ctx) {
    $r = [ordered]@{ FailedLogons = $null; Admins = $null; Tamper = $null; PsV2 = $null }
    try { $r.FailedLogons = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $Ctx.Since } -MaxEvents 5000 -ErrorAction Stop).Count }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $r.FailedLogons = 0 } }
    try { $r.Admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop).Count } catch { Write-Verbose 'no admin group' }
    try { $r.Tamper = [bool](Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected } catch { Write-Verbose 'no tamper info' }
    try { $r.PsV2 = ([string](Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop).State -eq 'Enabled') } catch { Write-Verbose 'no feature info' }
    if ($null -eq $r.FailedLogons -and $null -eq $r.Admins -and $null -eq $r.Tamper -and $null -eq $r.PsV2) { return $null }
    return [pscustomobject]$r
}

function Read-ScanBootSlow ($Ctx) {
    # Diagnostics-Performance event 101: a program slowed the boot down (degradation time in ms).
    try {
        $rows = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 101; StartTime = $Ctx.Since } -MaxEvents 300 -ErrorAction Stop | ForEach-Object {
            $d = @(([xml]$_.ToXml()).Event.EventData.Data)
            $n = @($d | Where-Object { $_.Name -eq 'Name' } | ForEach-Object { [string]$_.'#text' }) | Select-Object -First 1
            $t = @($d | Where-Object { $_.Name -eq 'DegradationTime' } | ForEach-Object { [long]$_.'#text' }) | Select-Object -First 1
            if ($n -and $t) { [pscustomobject]@{ Name = $n; Ms = $t } } })
        return [pscustomobject]@{ Rows = $rows }
    } catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return [pscustomobject]@{ Rows = @() } }; return $null }
}

function Read-ScanRecovery ($Ctx) {
    $re = $null
    try {
        $t = (& reagentc.exe /info 2>$null) | Out-String
        if ($t.Trim()) { $re = ($t -match '(?i)harddisk\d+\\partition\d+') }
    } catch { $re = $null }
    $count = $null
    $newest = $null
    try {
        $sc = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop)
        $count = $sc.Count
        if ($sc.Count) { $newest = [int]((Get-Date) - [datetime](($sc | Sort-Object InstallDate -Descending | Select-Object -First 1).InstallDate)).TotalDays }
    } catch { $count = $null }
    if ($null -eq $re -and $null -eq $count) { return $null }
    return [pscustomobject]@{ WinRe = $re; RestorePoints = $count; NewestDays = $newest }
}

function Read-ScanProcesses ($Ctx) {
    try { $procs = @(Get-Process -ErrorAction Stop) } catch { return $null }
    $mem = @($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ Name = [string]$_.ProcessName; MB = [int]($_.WorkingSet64 / 1MB) } })
    $cpu = @($procs | Where-Object { $_.CPU } | Sort-Object CPU -Descending | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ Name = [string]$_.ProcessName; Seconds = [int]$_.CPU } })
    $risky = @($procs | Where-Object { $_.Path -and (Test-ScanRiskyPath ([string]$_.Path)) } | ForEach-Object { [string]$_.ProcessName } | Select-Object -Unique)
    $listen = @()
    try {
        $byId = @{}
        foreach ($p in $procs) { $byId[[int]$p.Id] = [string]$p.ProcessName }
        $conns = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' })
        $listen = @($conns | Group-Object OwningProcess | ForEach-Object {
            [pscustomobject]@{ Name = $(if ($byId.ContainsKey([int]$_.Name)) { $byId[[int]$_.Name] } else { 'pid ' + $_.Name }); Ports = @($_.Group | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique | Select-Object -First 8) } })
    } catch { $listen = @() }
    return [pscustomobject]@{ TopMem = $mem; TopCpu = $cpu; Risky = $risky; Listeners = $listen }
}

function Read-ScanPower ($Ctx) {
    try {
        $t = (& powercfg.exe /getactivescheme 2>$null) | Out-String
        $plan = 'Other'
        if ($t -match '381b4222-f694-41f0-9685-ff5bb260df2e') { $plan = 'Balanced' }
        elseif ($t -match '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c') { $plan = 'HighPerformance' }
        elseif ($t -match 'a1841308-3541-4fab-bc81-f71556f20b4a') { $plan = 'PowerSaver' }
        elseif (!$t.Trim()) { return $null }
        return [pscustomobject]@{ Plan = $plan; HasBattery = [bool](@(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue).Count) }
    } catch { return $null }
}

function Read-ScanCerts ($Ctx) {
    try {
        $n = 0
        foreach ($store in 'Cert:\LocalMachine\My', 'Cert:\CurrentUser\My') {
            $n += @(Get-ChildItem -LiteralPath $store -ErrorAction Stop | Where-Object { $_.NotAfter -lt (Get-Date) }).Count
        }
        return [pscustomobject]@{ Expired = $n }
    } catch { return $null }
}

function Read-ScanTime ($Ctx) {
    $svc = $null
    try { $svc = Get-Service -Name W32Time -ErrorAction Stop } catch { return $null }
    $last = $null
    try {
        $t = (& w32tm.exe /query /status 2>$null) | Out-String
        foreach ($m in [regex]::Matches($t, '(\d{1,4}[./-]\d{1,2}[./-]\d{1,4}[ ,T]+\d{1,2}:\d{2}:\d{2})')) {
            $d = [datetime]::MinValue
            if ([datetime]::TryParse($m.Groups[1].Value, [Globalization.CultureInfo]::CurrentCulture, 'None', [ref]$d) -and $d -lt (Get-Date).AddMinutes(5)) { $last = $d }
        }
    } catch { $last = $null }
    return [pscustomobject]@{ Running = ([string]$svc.Status -eq 'Running'); Disabled = ([string]$svc.StartType -eq 'Disabled')
        LastSyncDays = $(if ($last) { [int]((Get-Date) - $last).TotalDays } else { $null }) }
}

function Get-ScanHostsEntries ([string[]]$Lines) {
    # Real entries of a hosts file: address and name, comments and localhost lines dropped.
    $out = @()
    foreach ($ln in @($Lines)) {
        $x = ([string]$ln -replace '#.*$', '').Trim()
        if (!$x) { continue }
        $p = @($x -split '\s+')
        if ($p.Count -lt 2) { continue }
        foreach ($name in $p[1..($p.Count - 1)]) { if ($name -notmatch '^(?i)localhost$|^(?i)broadcasthost$|^ip6-') { $out += [pscustomobject]@{ Name = $name } } }
    }
    return @($out)
}

function Read-ScanProxyHosts ($Ctx) {
    $proxy = $false
    $pac = $false
    $local = $false
    try {
        $k = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        $proxy = [bool]($k.PSObject.Properties['ProxyEnable'] -and $k.ProxyEnable -eq 1)
        $pac = [bool]($k.PSObject.Properties['AutoConfigURL'] -and $k.AutoConfigURL)
        $local = [bool]($proxy -and $k.PSObject.Properties['ProxyServer'] -and ([string]$k.ProxyServer -match '(?i)127\.0\.0\.1|localhost|\[::1\]'))
    } catch { Write-Verbose 'no proxy settings' }
    $entries = $null
    try { $entries = @(Get-ScanHostsEntries (Get-Content -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -ErrorAction Stop)) } catch { $entries = $null }
    $sus = @()
    if ($entries) { $sus = @($entries | Where-Object { $_.Name -match '(?i)microsoft|windows|update|defender|google|bank|paypal|amazon|avast|kaspersky|eset|malwarebytes' } | ForEach-Object { $_.Name } | Select-Object -Unique) }
    return [pscustomobject]@{ Proxy = $proxy; Pac = $pac; LocalProxy = $local; HostsCount = $(if ($null -ne $entries) { $entries.Count } else { $null }); Suspicious = $sus }
}

function Read-ScanDefenderScan ($Ctx) {
    try {
        $s = Get-MpComputerStatus -ErrorAction Stop
        if (-not $s.AMServiceEnabled) { return $null }
        $q = $s.QuickScanEndTime
        $f = $s.FullScanEndTime
        $newest = @($q, $f | Where-Object { $_ -and $_ -gt [datetime]'2001-01-01' } | Sort-Object -Descending | Select-Object -First 1)
        return [pscustomobject]@{ DaysSince = $(if ($newest.Count) { [int]((Get-Date) - $newest[0]).TotalDays } else { $null }); RealTime = [bool]$s.RealTimeProtectionEnabled }
    } catch { return $null }
}

function Read-ScanHwErrors ($Ctx) {
    $whea = 0
    $memFail = 0
    $memOk = 0
    $seen = $false
    try { $whea = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; Level = 1, 2, 3; StartTime = $Ctx.Since } -MaxEvents 500 -ErrorAction Stop).Count; $seen = $true }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $seen = $true } }
    try { $m = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-MemoryDiagnostics-Results'; StartTime = $Ctx.Since } -MaxEvents 50 -ErrorAction Stop)
          $memFail = @($m | Where-Object Id -eq 1201).Count; $memOk = @($m | Where-Object Id -eq 1101).Count; $seen = $true }
    catch { Write-Verbose 'no memory diagnostics events' }
    if (!$seen) { return $null }
    return [pscustomobject]@{ Whea = $whea; MemFail = $memFail; MemOk = $memOk }
}

function Read-ScanPrintBackup ($Ctx) {
    $sp = $null
    try { $sp = Get-Service -Name Spooler -ErrorAction Stop } catch { Write-Verbose 'no spooler' }
    $stuck = $null
    try {
        $dir = Join-Path $env:SystemRoot 'System32\spool\PRINTERS'
        $stuck = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction Stop | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) }).Count
    } catch { $stuck = $null }
    $fh = $null
    try { $fh = ([string](Get-Service -Name fhsvc -ErrorAction Stop).Status -eq 'Running') } catch { Write-Verbose 'no file history service' }
    $fail = 0
    try { $fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Backup'; Id = 5, 9, 17, 22, 49, 50, 52, 100, 517, 561; StartTime = $Ctx.Since } -MaxEvents 100 -ErrorAction Stop).Count }
    catch { Write-Verbose 'no backup failures' }
    if (!$sp -and $null -eq $stuck -and $null -eq $fh) { return $null }
    return [pscustomobject]@{ SpoolerStopped = [bool]($sp -and [string]$sp.Status -ne 'Running' -and [string]$sp.StartType -eq 'Automatic'); StuckJobs = $stuck; FileHistoryRunning = $fh; BackupFailures = $fail }
}

function Read-ScanDiskTemps ($Ctx) {
    try {
        $rows = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
            $d = $_
            $c = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            if ($c -and $c.PSObject.Properties['Temperature'] -and $null -ne $c.Temperature -and $c.Temperature -gt 0) {
                [pscustomobject]@{ Name = [string]$d.FriendlyName; Type = [string]$d.MediaType; Celsius = [int]$c.Temperature } } })
        if (!$rows.Count) { return $null }
        return [pscustomobject]@{ Disks = $rows }
    } catch { return $null }
}

# The smart card API (winscard.dll). It lists the readers and their state and asks Windows which cards it
# knows by that type (ATR). SCardConnect is never called: it would open the card, and a stick without a
# driver hangs exactly there. No PIN is involved.
$script:CardApiSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class ScanCardReader { public string Name; public bool CardPresent; public string Atr; public string LookupRc; public int KnownCards; }
public class ScanCardResult { public string EstablishRc; public string ListReadersRc; public List<ScanCardReader> Readers = new List<ScanCardReader>(); }
public static class ScanCardApi {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct READERSTATE {
        [MarshalAs(UnmanagedType.LPWStr)] public string Reader; public IntPtr User; public uint Current; public uint Event; public uint AtrLen;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 36)] public byte[] Atr;
    }
    [DllImport("winscard.dll")] static extern int SCardEstablishContext(uint scope, IntPtr r1, IntPtr r2, out IntPtr ctx);
    [DllImport("winscard.dll")] static extern int SCardReleaseContext(IntPtr ctx);
    [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardListReadersW(IntPtr ctx, string groups, char[] readers, ref uint len);
    [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardGetStatusChangeW(IntPtr ctx, uint timeout, [In, Out] READERSTATE[] states, uint count);
    [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardListCardsW(IntPtr ctx, byte[] atr, IntPtr guids, uint guidCount, char[] cards, ref uint len);
    static string Hex(int rc) { return "0x" + rc.ToString("X8"); }
    static string[] Split(char[] c, uint len) { return new string(c, 0, (int)len).Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries); }
    // How many card types of the Windows database match this ATR.
    static string Lookup(IntPtr ctx, byte[] cardAtr, out int known) {
        known = 0;
        byte[] atr = new byte[36]; Array.Copy(cardAtr, atr, Math.Min(cardAtr.Length, 36));
        uint len = 0;
        int rc = SCardListCardsW(ctx, atr, IntPtr.Zero, 0, null, ref len);
        if (rc == 0 && len > 0) { char[] buf = new char[len]; rc = SCardListCardsW(ctx, atr, IntPtr.Zero, 0, buf, ref len); if (rc == 0) known = Split(buf, len).Length; }
        return Hex(rc);
    }
    public static ScanCardResult Read() {
        ScanCardResult res = new ScanCardResult(); IntPtr ctx; res.ListReadersRc = "";
        int rc = SCardEstablishContext(2, IntPtr.Zero, IntPtr.Zero, out ctx);
        res.EstablishRc = Hex(rc);
        if (rc != 0) return res;
        try {
            uint len = 0; char[] buf = null;
            rc = SCardListReadersW(ctx, null, null, ref len);
            if (rc == 0) { buf = new char[len]; rc = SCardListReadersW(ctx, null, buf, ref len); }
            res.ListReadersRc = Hex(rc);
            if (rc != 0) return res;
            foreach (string name in Split(buf, len)) {
                ScanCardReader r = new ScanCardReader(); r.Name = name; r.Atr = ""; r.LookupRc = "";
                READERSTATE[] st = new READERSTATE[1]; st[0].Reader = name; st[0].Atr = new byte[36];
                if (SCardGetStatusChangeW(ctx, 0, st, 1) == 0) {
                    r.CardPresent = (st[0].Event & 0x20) != 0;
                    int n = (int)Math.Min(st[0].AtrLen, 36u);
                    if (r.CardPresent && n > 0) { byte[] atr = new byte[n]; Array.Copy(st[0].Atr, atr, n); r.Atr = BitConverter.ToString(atr).Replace("-", ""); int known; r.LookupRc = Lookup(ctx, atr, out known); r.KnownCards = known; }
                }
                res.Readers.Add(r);
            }
        } finally { SCardReleaseContext(ctx); }
        return res;
    }
}
'@

function Get-ScanCardApi ([int]$TimeoutSeconds = 30) {
    # In a process of its own with a time limit: a hanging smart card service must not hang DeepScan.
    $code = $script:CardApiSource
    $job = Start-Job -ScriptBlock { Add-Type -TypeDefinition $using:code; [ScanCardApi]::Read() | ConvertTo-Json -Depth 4 -Compress }
    try {
        if (!(Wait-Job -Job $job -Timeout $TimeoutSeconds)) { return $null }
        return ((Receive-Job -Job $job -ErrorAction Stop) -join '' | ConvertFrom-Json)
    } catch { return $null } finally { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
}

function Get-ScanCardTypes ([string]$Path = 'HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards') {
    # The database behind the lookup: every card type with its ATR and mask as hex. $null = not readable.
    $hex = { param($Bytes) (@($Bytes | Where-Object { $null -ne $_ }) | ForEach-Object { '{0:X2}' -f [int]$_ }) -join '' }
    try {
        return ,@(Get-ChildItem -LiteralPath $Path -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Atr = (& $hex $_.GetValue('ATR')); Mask = (& $hex $_.GetValue('ATRMask')) } } | Where-Object { $_.Atr })
    } catch { return $null }
}

function Test-ScanCardKnown ($Reader) {
    # The API's answer counts. When it reports an error instead of an empty list, the database is compared
    # directly; $null = not clear.
    if (!$Reader.CardPresent) { return $null }
    if ($Reader.LookupRc -eq '0x00000000') { return ([int]$Reader.KnownCards -gt 0) }
    if (!$Reader.Atr) { return $null }
    $types = Get-ScanCardTypes
    if ($null -eq $types) { return $null }
    return (@($types | Where-Object { Test-ScanAtrMatch $Reader.Atr $_.Atr $_.Mask }).Count -gt 0)
}

function Test-ScanAtrMatch ([string]$Atr, [string]$Pattern, [string]$Mask) {
    # Windows' rule: same length, and equal in every bit the mask sets (no mask: every bit).
    if (!$Atr -or $Atr.Length -ne $Pattern.Length) { return $false }
    for ($i = 0; $i -lt $Atr.Length; $i += 2) {
        $m = if ($Mask.Length -eq $Atr.Length) { [Convert]::ToInt32($Mask.Substring($i, 2), 16) } else { 255 }
        if (([Convert]::ToInt32($Atr.Substring($i, 2), 16) -band $m) -ne ([Convert]::ToInt32($Pattern.Substring($i, 2), 16) -band $m)) { return $false }
    }
    return $true
}

function Test-ScanCardReaderDevice {
    return @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SmartCardReader'" -ErrorAction Stop).Count -gt 0
}

function Test-ScanCardServiceRunning {
    return @(Get-CimInstance Win32_Service -Filter "Name='SCardSvr' AND State='Running'" -ErrorAction Stop).Count -gt 0
}

function Read-ScanSmartCards ($Ctx) {
    $api = Get-ScanCardApi
    if (!$api) { return $null }
    $none = [pscustomobject]@{ NotApplicable = $true }
    if ($api.EstablishRc -in '0x8010001D', '0x8010001E') {     # no service, service stopped
        # Windows starts the service with the first reader, so without one this is normal. In a remote
        # session the API can say the same although the service runs: then nothing is known.
        if (!(Test-ScanCardReaderDevice)) { return $none }
        if (Test-ScanCardServiceRunning) { return $null }
        return [pscustomobject]@{ ServiceDown = $true; Readers = @() }
    }
    if ($api.ListReadersRc -eq '0x8010002E') { return $none }  # no readers available
    if ($api.EstablishRc -ne '0x00000000' -or $api.ListReadersRc -ne '0x00000000') { return $null }
    $readers = @(@($api.Readers) | Where-Object { $_ } | ForEach-Object {
        # Reader names of some makers hold a serial number.
        [pscustomobject]@{ Name = ([string]$_.Name -replace '(?i)\b(?=[0-9a-f]*\d)[0-9a-f]{6,}\b', '<number>'); CardPresent = [bool]$_.CardPresent
            Known = (Test-ScanCardKnown $_) } })
    if (!$readers.Count) { return $none }
    return [pscustomobject]@{ ServiceDown = $false; Readers = $readers }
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
    $cpu = @($sys | Where-Object { $_.Provider -eq 'Microsoft-Windows-Kernel-Processor-Power' -and $_.Id -eq 37 })   # reported by the CPU module
    $known = @($disk + $whea + $bsod + $power + $gpu + $mem + $scm + $cpu)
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

function Get-ScanExePath ([string]$Value) {
    # The program a Run-key value starts: quoted path, or up to the first program extension.
    $v = [Environment]::ExpandEnvironmentVariables($Value.Trim())
    if (!$v) { return $null }
    $path = ($v -split '\s+')[0]
    if ($v.StartsWith('"')) { $e = $v.IndexOf('"', 1); if ($e -gt 1) { $path = $v.Substring(1, $e - 1) } }
    elseif ($path -match '[\\/]' -and $v -match '(?i)^(.+?\.(exe|bat|cmd|com|ps1|vbs|js))(\s|$)') { $path = $Matches[1] }
    # A bare command (cmd, rundll32 ...) has no file to look for: not judged.
    if ($path -notmatch '[\\/]') { return $null }
    return $path
}

function Test-ScanRiskyPath ([string]$Path) {
    # Folders legitimate software does not start from: Temp, Downloads, Public, a whole drive.
    return [bool]($Path -match '(?i)\\(Temp|Downloads)(\\|$)|\\Users\\Public(\\|$)|\\AppData\\Local\\Temp(\\|$)|^[A-Za-z]:\\?$')
}

# End of regular security updates per Windows build, Home and Pro editions (Microsoft lifecycle
# pages, checked 2026-12-19). Enterprise and Education run longer and are not judged. Add a line
# when a new build appears; an unknown build is never reported.
$script:BuildSupport = @{
    19045 = @{ Name = 'Windows 10 22H2'; End = '2025-10-14' }
    22621 = @{ Name = 'Windows 11 22H2'; End = '2024-10-08' }
    22631 = @{ Name = 'Windows 11 23H2'; End = '2025-11-11' }
    26100 = @{ Name = 'Windows 11 24H2'; End = '2026-10-13' }
    26200 = @{ Name = 'Windows 11 25H2'; End = '2027-10-13' }
}

function Get-ScanStabilityFindings ($Raw, $Ctx) {
    $days = @($Raw.Days)
    if (!$days.Count) { return @() }
    $avg = [math]::Round((($days | Measure-Object Index -Average).Average), 1)
    $low = @($days | Where-Object { $_.Index -lt 5 })
    $worst = ($days | Measure-Object Index -Minimum).Minimum
    if ($avg -lt 5) { return @(New-ScanFinding 'Stability' 'PROBLEM' ('The Windows reliability index averages {0} of 10 over {1} day(s) (below 5 means an unstable system).' -f $avg, $days.Count) @('Open Reliability Monitor (perfmon /rel) and look at the red crosses: they name the failing program or driver.')) }
    if ($low.Count) {
        $dates = (@($low | Select-Object -Last 5 | ForEach-Object { '{0:yyyy-MM-dd} ({1})' -f $_.Day, $_.Index })) -join ', '
        return @(New-ScanFinding 'Stability' 'HINT' ('{0} day(s) with a reliability index below 5 (worst {1}): {2}.' -f $low.Count, $worst, $dates) @('Look at those days in Reliability Monitor (perfmon /rel).'))
    }
    return @()
}

function Get-ScanCpuFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.Throttle -ge 5) { $out.Add((New-ScanFinding 'CPU' 'HINT' ('The processor was slowed down by firmware or heat {0} time(s) in {1} days (Kernel-Processor-Power event 37).' -f $Raw.Throttle, $Ctx.Days) @('Clean the cooler and fans, check the power plan and the BIOS power limits; on a laptop check the charger.'))) }
    if ($null -ne $Raw.TempC -and $Raw.TempC -ge 85) { $out.Add((New-ScanFinding 'CPU' 'PROBLEM' ('The ACPI thermal zone reads {0} C.' -f $Raw.TempC) @('Check fans and cooler right now.'))) }
    elseif ($null -ne $Raw.TempC -and $Raw.TempC -ge 75) { $out.Add((New-ScanFinding 'CPU' 'HINT' ('The ACPI thermal zone reads {0} C.' -f $Raw.TempC) @('Check airflow; run again at idle to compare.'))) }
    return $out.ToArray()
}

function Get-ScanSecurityDetailFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.Threats -gt 0) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' ('Defender detected {0} threat(s) in {1} days{2}.' -f $Raw.Threats, $Ctx.Days, $(if (@($Raw.ThreatNames).Count) { ': ' + (@($Raw.ThreatNames) -join ', ') } else { '' })) @('Windows Security > Protection history: check each is removed; run a full scan.'))) }
    if ($Raw.RiskyExclusions -gt 0) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' ('{0} Defender exclusion(s) cover Temp, Downloads or a whole drive.' -f $Raw.RiskyExclusions) @('Remove them unless you set them yourself: malware adds such exclusions to hide.'))) }
    elseif ($Raw.Exclusions -gt 0) { $out.Add((New-ScanFinding 'Security' 'HINT' ('Defender has {0} exclusion(s).' -f $Raw.Exclusions) @('Check in Windows Security > Virus protection settings > Exclusions that you know all of them.'))) }
    if ($Raw.RdpOn -and $Raw.RdpNoNla) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' 'Remote Desktop is on without network level authentication.' @('Switch it off, or require network level authentication in the Remote Desktop settings.'))) }
    elseif ($Raw.RdpOn) { $out.Add((New-ScanFinding 'Security' 'HINT' 'Remote Desktop is switched on.' @('Switch it off if you do not use it (Settings > System > Remote Desktop).'))) }
    if ($Raw.GuestOn) { $out.Add((New-ScanFinding 'Security' 'PROBLEM' 'The guest account is enabled.' @('Disable it: net user guest /active:no (use the account name of your Windows language).'))) }
    if ($Raw.NoPassword -gt 0) { $out.Add((New-ScanFinding 'Security' 'HINT' ('{0} enabled local account(s) need no password.' -f $Raw.NoPassword) @('Set a password, or disable the account.'))) }
    if ($Raw.Shares -and @($Raw.Shares).Count) { $out.Add((New-ScanFinding 'Security' 'HINT' ('{0} network share(s) are offered: {1}.' -f @($Raw.Shares).Count, (@($Raw.Shares | Select-Object -First 6) -join ', ')) @('Remove shares you no longer need (Computer Management > Shared Folders).'))) }
    return $out.ToArray()
}

function Get-ScanAutostartFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $risky = @($Raw.Entries | Where-Object { $_.Exists -and $_.Risky })
    $missing = @($Raw.Entries | Where-Object { !$_.Exists })
    if ($risky.Count) { $out.Add((New-ScanFinding 'Autostart' 'PROBLEM' ('{0} start-up entr(y/ies) start from Temp, Downloads, Public or a script in the Startup folder: {1}.' -f $risky.Count, (@($risky | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')) @('Typical for malware or a half-finished installation. Check the file and remove the entry if you do not know it (Task Manager > Start-up, or Autoruns).'))) }
    if ($missing.Count) { $out.Add((New-ScanFinding 'Autostart' 'HINT' ('{0} start-up entr(y/ies) point to a program that no longer exists: {1}.' -f $missing.Count, (@($missing | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')) @('Leftovers of uninstalled programs: delete the entry (Autoruns, or the Run key in the registry).'))) }
    return $out.ToArray()
}

function Get-ScanFileSystemFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    foreach ($v in @($Raw.Volumes)) {
        if ($v.Dirty -eq $true) { $out.Add((New-ScanFinding 'File system' 'PROBLEM' ('Drive {0}: is marked dirty (Windows found file system errors and will check it).' -f $v.Letter) @('Restart so Windows can run the check, or run chkdsk {0}: /f in an administrator window.' -f $v.Letter))) }
        if ($v.Scan -and $v.Scan -ne 'NoErrorsFound') { $out.Add((New-ScanFinding 'File system' 'PROBLEM' ('The read-only check of drive {0}: reports "{1}".' -f $v.Letter, $v.Scan) @('Run chkdsk {0}: /f in an administrator window and back up first.' -f $v.Letter))) }
    }
    if ($Raw.HasSsd -and $Raw.Trim -eq $false) { $out.Add((New-ScanFinding 'File system' 'HINT' 'TRIM is off although the PC has an SSD.' @('Switch it on: fsutil behavior set DisableDeleteNotify 0 (administrator window).'))) }
    foreach ($h in @($Raw.PowerOn | Where-Object { $_.Hours -ge 35000 })) {
        $out.Add((New-ScanFinding 'File system' 'HINT' ('Disk "{0}" has run {1} hours (about {2} years).' -f $h.Name, $h.Hours, [math]::Round($h.Hours / 8760, 1)) @('Keep a current backup and plan the replacement.')))
    }
    if ($Raw.SystemDriveProtection -eq 'Off') { $out.Add((New-ScanFinding 'File system' 'HINT' 'The system drive is not encrypted (BitLocker is off).' @('Switch BitLocker or device encryption on if the PC can be lost or stolen; keep the recovery key.'))) }
    return $out.ToArray()
}

function Get-ScanAgeFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $sup = $null
    if ($Raw.Build -in $script:BuildSupport.Keys) { $sup = $script:BuildSupport[[int]$Raw.Build] }
    if (!$Raw.Business) {
        if ($sup) {
            $end = [datetime]::ParseExact($sup.End, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $left = [int]($end - (Get-Date).Date).TotalDays
            if ($left -lt 0) { $out.Add((New-ScanFinding 'Age' 'PROBLEM' ('{0} (Home/Pro) no longer gets security updates since {1}.' -f $sup.Name, $sup.End) @('Upgrade to a newer Windows version (Settings > Windows Update).'))) }
            elseif ($left -le 90) { $out.Add((New-ScanFinding 'Age' 'HINT' ('{0} (Home/Pro) gets security updates only until {1} ({2} days).' -f $sup.Name, $sup.End, $left) @('Plan the upgrade to a newer Windows version.'))) }
        }
        elseif ($Raw.Build -lt 19045) { $out.Add((New-ScanFinding 'Age' 'PROBLEM' ('Windows build {0} is out of support.' -f $Raw.Build) @('Upgrade Windows.'))) }
    }
    if ($null -ne $Raw.BiosAgeDays -and $Raw.BiosAgeDays -ge 1460) { $out.Add((New-ScanFinding 'Age' 'HINT' ('The BIOS/UEFI is {0} years old.' -f [math]::Floor($Raw.BiosAgeDays / 365)) @('Look on the board or PC maker support page for a BIOS update (security and CPU fixes); read its notes first.'))) }
    $old = @(@($Raw.Drivers) | Where-Object { $_.AgeDays -ge 1095 -and $_.Provider -and $_.Provider -notlike 'Microsoft*' -and $_.Class -in 'DISPLAY', 'NET' })
    if ($old.Count) { $out.Add((New-ScanFinding 'Age' 'HINT' ('{0} graphics or network driver(s) are over 3 years old: {1}.' -f $old.Count, (@($old | Select-Object -First 4 | ForEach-Object { '{0} ({1}y)' -f $_.Name, [math]::Floor($_.AgeDays / 365) }) -join ', ')) @('Update them from the maker (Intel, AMD, NVIDIA, Realtek ...) or Windows Update > Optional updates.'))) }
    $unsigned = @(@($Raw.Drivers) | Where-Object { !$_.Signed })
    if ($unsigned.Count) { $out.Add((New-ScanFinding 'Age' 'HINT' ('{0} unsigned driver(s): {1}.' -f $unsigned.Count, (@($unsigned | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ')) @('Replace them with signed drivers from the maker; unsigned ones can crash or hide malware.'))) }
    return $out.ToArray()
}

$script:UpdateCodes = @{
    '0x80073712' = 'the component store is damaged: run DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow'
    '0x800f0922' = 'not enough room on the system or recovery partition, or a .NET / network problem: free space, retry'
    '0x80070005' = 'access denied: a security program or permissions block the update'
    '0x80070070' = 'the disk is full: free at least 20 GB'
    '0x800f081f' = 'source files missing: run DISM /Online /Cleanup-Image /RestoreHealth'
    '0x8024402c' = 'the update server cannot be reached: check network, proxy and DNS'
    '0x80072ee2' = 'the update server timed out: check network, proxy and DNS'
    '0x80072efe' = 'the connection to the update server broke off: check network and proxy'
    '0x80070057' = 'wrong parameter, often a damaged update cache: stop wuauserv and empty C:\Windows\SoftwareDistribution'
    '0x8007000d' = 'damaged update data: empty C:\Windows\SoftwareDistribution and retry'
}

function Get-ScanNetQualityFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $loss = { param($m) if ($m.Sent -gt 0) { [int][math]::Round(100 * $m.Lost / $m.Sent) } else { 0 } }
    $g = $Raw.Gateway
    $i = $Raw.Internet
    $gl = & $loss $g
    $il = & $loss $i
    if ($gl -ge 10) { $out.Add((New-ScanFinding 'Net quality' 'PROBLEM' ('{0}% of the pings to the router were lost: the link inside your home is bad.' -f $gl) @('Wi-Fi: move closer, change the channel, or use a cable. Check the cable and the router port.'))) }
    elseif ($gl -ge 2) { $out.Add((New-ScanFinding 'Net quality' 'HINT' ('{0}% of the pings to the router were lost.' -f $gl) @('Often a weak Wi-Fi signal or interference; try a cable to compare.'))) }
    if ($il -ge 10 -and $gl -lt 2) { $out.Add((New-ScanFinding 'Net quality' 'PROBLEM' ('{0}% of the pings to the internet were lost, but the router answers: the fault is behind the router.' -f $il) @('Restart router and modem; if it stays, report it to the provider with this log.'))) }
    elseif ($il -ge 2 -and $gl -lt 2) { $out.Add((New-ScanFinding 'Net quality' 'HINT' ('{0}% of the pings to the internet were lost while the router answers.' -f $il) @('A line or provider problem; measure again at another time of day.'))) }
    if ($null -ne $g.AvgMs -and $g.AvgMs -gt 20) { $out.Add((New-ScanFinding 'Net quality' 'HINT' ('The router answers slowly ({0} ms average, a LAN should stay below 5 ms).' -f $g.AvgMs) @('Weak Wi-Fi or a busy line: try a cable.'))) }
    if ($null -ne $i.AvgMs -and $i.AvgMs -gt 100) { $out.Add((New-ScanFinding 'Net quality' 'HINT' ('The internet answers slowly ({0} ms average).' -f $i.AvgMs) @('Check whether something uploads or downloads heavily; measure again later.'))) }
    $slow = @($Raw.Dns | Where-Object { $null -ne $_.Ms -and $_.Ms -gt 300 })
    if ($slow.Count) { $out.Add((New-ScanFinding 'Net quality' 'HINT' ('{0} DNS server(s) need over 300 ms to answer.' -f $slow.Count) @('Slow name lookups make every page feel slow: try another DNS server.'))) }
    return $out.ToArray()
}

function Get-ScanRouterFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.Status -and $Raw.Status -ne 'Connected') { $out.Add((New-ScanFinding 'Router' 'PROBLEM' ('The router reports its internet link as "{0}".' -f $Raw.Status) @('The fault is at the router or the provider: restart modem and router, look at the router status page.'))) }
    if ($Raw.LastError -and $Raw.LastError -notin 'ERROR_NONE', 'None') { $out.Add((New-ScanFinding 'Router' 'HINT' ('The router logged a connection error: {0}.' -f $Raw.LastError) @('Search the router event log for the same time.'))) }
    if ($Raw.Status -eq 'Connected' -and $null -ne $Raw.UptimeSeconds -and $Raw.UptimeSeconds -lt 7200) { $out.Add((New-ScanFinding 'Router' 'HINT' ('The router connected to the internet only {0} ago: it reconnected recently (restart, forced disconnect or provider).' -f (Format-ScanDuration ([int]$Raw.UptimeSeconds))) @('If it happens daily, switch off the forced reconnect in the router; if it happens often, ask the provider.'))) }
    return $out.ToArray()
}

function Get-ScanRouterDetails ($Raw, $Ctx) {
    $up = if ($null -ne $Raw.UptimeSeconds) { 'online for {0}' -f (Format-ScanDuration ([int]$Raw.UptimeSeconds)) } else { 'online time unknown' }
    return @('Internet link of the router: {0}, {1}.' -f $Raw.Status, $up)
}

function Get-ScanPersistenceFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $rt = @($Raw.Tasks | Where-Object { $_.Exists -and $_.Risky })
    $rs = @($Raw.Services | Where-Object Risky)
    if ($rt.Count) { $out.Add((New-ScanFinding 'Persistence' 'PROBLEM' ('{0} scheduled task(s) start a program from Temp, Downloads or Public: {1}.' -f $rt.Count, (@($rt | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')) @('Check the file and delete the task if you do not know it (Task Scheduler).'))) }
    if ($rs.Count) { $out.Add((New-ScanFinding 'Persistence' 'PROBLEM' ('{0} service(s) run a program from Temp, Downloads or Public: {1}.' -f $rs.Count, (@($rs | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')) @('Check the file; remove the service if it is not yours (sc delete <name>).'))) }
    if ($Raw.WmiConsumers -gt 0) { $out.Add((New-ScanFinding 'Persistence' 'PROBLEM' ('{0} WMI event consumer(s) run commands or scripts (a hiding place for malware).' -f $Raw.WmiConsumers) @('Unless a management tool of yours set them, remove them and scan the PC.'))) }
    $unq = @($Raw.Services | Where-Object Unquoted)
    if ($unq.Count) { $out.Add((New-ScanFinding 'Persistence' 'HINT' ('{0} service(s) have an unquoted path with a space: {1}.' -f $unq.Count, (@($unq | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')) @('Quote the path in the service registry key (ImagePath), so Windows cannot start a planted program.'))) }
    $gone = @($Raw.Tasks | Where-Object { !$_.Exists })
    if ($gone.Count) { $out.Add((New-ScanFinding 'Persistence' 'HINT' ('{0} scheduled task(s) point to a program that no longer exists: {1}.' -f $gone.Count, (@($gone | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')) @('Leftovers of uninstalled programs: delete the tasks.'))) }
    return $out.ToArray()
}

function Get-ScanUpdateFailureFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    $f = @($Raw.Failures)
    if ($f.Count) {
        $top = @($f | Group-Object Code | Sort-Object Count -Descending | Select-Object -First 3)
        $acts = @($top | Where-Object { $_.Name -and $script:UpdateCodes.ContainsKey($_.Name) } | ForEach-Object { '{0}: {1}' -f $_.Name, $script:UpdateCodes[$_.Name] })
        $codes = (@($top | ForEach-Object { '{0} ({1})' -f $(if ($_.Name) { $_.Name } else { 'no code' }), $_.Count })) -join ', '
        $out.Add((New-ScanFinding 'Update failures' $(if ($f.Count -ge 3) { 'PROBLEM' } else { 'HINT' }) ('{0} Windows update installation(s) or download(s) failed in {1} days: {2}.' -f $f.Count, $Ctx.Days, $codes) $(if ($acts.Count) { $acts } else { @('Look up the error code at Microsoft; UpdateWatch shows more.') })))
    }
    if ($Raw.Blocked) { $out.Add((New-ScanFinding 'Update failures' 'PROBLEM' 'A policy blocks Windows Update (no access or no automatic updates).' @('Remove the policy under HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate if it was not set on purpose.')) ) }
    if ($Raw.Wsus) { $out.Add((New-ScanFinding 'Update failures' 'HINT' 'Updates come from an own WSUS server (policy), not from Microsoft.' @('If that server is gone, remove the WUServer policy.'))) }
    if ($null -ne $Raw.PausedDays) { $out.Add((New-ScanFinding 'Update failures' 'HINT' ('Windows Update is paused for {0} more day(s).' -f $Raw.PausedDays) @('Resume it in Settings > Windows Update.'))) }
    if ($null -ne $Raw.SystemFreeGB -and $Raw.SystemFreeGB -lt 10) { $out.Add((New-ScanFinding 'Update failures' 'HINT' ('Only {0} GB free on the system drive: feature updates need about 20 GB.' -f $Raw.SystemFreeGB) @('Free space first.'))) }
    return $out.ToArray()
}

function Get-ScanHardeningFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.FailedLogons -ge 100) { $out.Add((New-ScanFinding 'Hardening' 'PROBLEM' ('{0} failed sign-ins in {1} days (someone is guessing passwords).' -f $Raw.FailedLogons, $Ctx.Days) @('Switch off Remote Desktop and file sharing to the internet; use long passwords; check the router for open ports.'))) }
    elseif ($Raw.FailedLogons -ge 20) { $out.Add((New-ScanFinding 'Hardening' 'HINT' ('{0} failed sign-ins in {1} days.' -f $Raw.FailedLogons, $Ctx.Days) @('Look at the Security log (event 4625) for the source and time.'))) }
    if ($Raw.Admins -gt 2) { $out.Add((New-ScanFinding 'Hardening' 'HINT' ('{0} accounts are administrators.' -f $Raw.Admins) @('Keep only the accounts that need it; use a standard account for daily work.'))) }
    if ($Raw.Tamper -eq $false) { $out.Add((New-ScanFinding 'Hardening' 'HINT' 'Defender tamper protection is off.' @('Switch it on in Windows Security > Virus protection settings.'))) }
    if ($Raw.PsV2 -eq $true) { $out.Add((New-ScanFinding 'Hardening' 'HINT' 'The outdated PowerShell 2.0 is still enabled.' @('Disable it in Windows Features (it bypasses modern logging).'))) }
    return $out.ToArray()
}

function Get-ScanBootSlowFindings ($Raw, $Ctx) {
    $slow = @(@($Raw.Rows) | Group-Object Name | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Count = $_.Count; Sec = [int](($_.Group | Measure-Object Ms -Average).Average / 1000) } } | Where-Object { $_.Count -ge 2 -and $_.Sec -ge 10 } | Sort-Object Sec -Descending)
    if (!$slow.Count) { return @() }
    $names = (@($slow | Select-Object -First 5 | ForEach-Object { '{0} (+{1} s)' -f $_.Name, $_.Sec })) -join ', '
    return @(New-ScanFinding 'Boot' 'HINT' ('Programs that slow the boot by 10 s or more, repeatedly: {0}.' -f $names) @('Switch them off in Task Manager > Start-up or delay them.'))
}

function Get-ScanRecoveryFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.WinRe -eq $false) { $out.Add((New-ScanFinding 'Recovery' 'HINT' 'The Windows recovery environment is off: "Reset this PC" and startup repair will not work.' @('Run reagentc /enable in an administrator window.'))) }
    if ($null -ne $Raw.RestorePoints -and $Raw.RestorePoints -eq 0) { $out.Add((New-ScanFinding 'Recovery' 'HINT' 'No restore point exists (system protection is off or never ran).' @('Switch on system protection for C: (System Protection settings) and create a restore point.'))) }
    elseif ($null -ne $Raw.NewestDays -and $Raw.NewestDays -ge 60) { $out.Add((New-ScanFinding 'Recovery' 'HINT' ('The newest restore point is {0} days old.' -f $Raw.NewestDays) @('Create a fresh restore point before bigger changes.'))) }
    return $out.ToArray()
}

function Get-ScanProcessFindings ($Raw, $Ctx) {
    if (@($Raw.Risky).Count) { return @(New-ScanFinding 'Processes' 'PROBLEM' ('{0} running program(s) were started from Temp, Downloads or Public: {1}.' -f @($Raw.Risky).Count, (@($Raw.Risky | Select-Object -First 6) -join ', ')) @('Check what they are (Task Manager > open file location); installers may run there for a moment, other programs should not.')) }
    return @()
}

function Get-ScanProcessDetails ($Raw, $Ctx) {
    $L = [Collections.Generic.List[string]]::new()
    $L.Add('Largest RAM users: ' + ((@($Raw.TopMem | ForEach-Object { '{0} ({1} MB)' -f $_.Name, $_.MB })) -join ', '))
    $L.Add('Most CPU time since start: ' + ((@($Raw.TopCpu | ForEach-Object { '{0} ({1} s)' -f $_.Name, $_.Seconds })) -join ', '))
    foreach ($lst in @($Raw.Listeners | Sort-Object Name | Select-Object -First 12)) { $L.Add(('Listening on the network: {0} (port {1})' -f $lst.Name, (@($lst.Ports) -join ', '))) }
    return $L.ToArray()
}

function Get-ScanPowerFindings ($Raw, $Ctx) {
    if ($Raw.Plan -eq 'PowerSaver' -and !$Raw.HasBattery) { return @(New-ScanFinding 'Power' 'HINT' 'The power plan is "Power saver" on a PC without a battery: the processor is held back.' @('Switch to "Balanced" (powercfg /setactive SCHEME_BALANCED).')) }
    return @()
}

function Get-ScanCertFindings ($Raw, $Ctx) {
    if ($Raw.Expired -gt 0) { return @(New-ScanFinding 'Certificates' 'HINT' ('{0} expired certificate(s) in the personal and computer stores.' -f $Raw.Expired) @('Remove the ones you no longer use (certmgr.msc, certlm.msc); an expired one can break VPN, Wi-Fi or mail login.')) }
    return @()
}

function Get-ScanTimeFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.Disabled) { $out.Add((New-ScanFinding 'Clock' 'HINT' 'The Windows Time service is disabled: the clock is never corrected.' @('Set its start type to Automatic and start it (services.msc, "Windows Time").'))) }
    elseif (!$Raw.Running) { $out.Add((New-ScanFinding 'Clock' 'HINT' 'The Windows Time service is not running.' @('Start it (services.msc, "Windows Time"); a wrong clock breaks sign-ins and certificates.'))) }
    if ($null -ne $Raw.LastSyncDays -and $Raw.LastSyncDays -gt 7) { $out.Add((New-ScanFinding 'Clock' 'HINT' ('The clock was last synchronised {0} days ago.' -f $Raw.LastSyncDays) @('Run w32tm /resync in an administrator window; check that time.windows.com is reachable.'))) }
    return $out.ToArray()
}

function Get-ScanProxyHostsFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.LocalProxy) { $out.Add((New-ScanFinding 'Proxy and hosts' 'PROBLEM' 'All web traffic goes through a proxy on this PC itself (127.0.0.1).' @('Fine for a tool you installed on purpose; otherwise malware does this. Switch it off in Settings > Network > Proxy and scan the PC.'))) }
    elseif ($Raw.Proxy) { $out.Add((New-ScanFinding 'Proxy and hosts' 'HINT' 'A manual proxy server is set for the user.' @('If you did not set it, switch it off in Settings > Network > Proxy; a dead proxy breaks the internet.'))) }
    if ($Raw.Pac) { $out.Add((New-ScanFinding 'Proxy and hosts' 'HINT' 'A proxy auto-config script is set for the user.' @('Check Settings > Network > Proxy > "Use setup script".'))) }
    if (@($Raw.Suspicious).Count) { $out.Add((New-ScanFinding 'Proxy and hosts' 'PROBLEM' ('The hosts file redirects names of Windows, security or well-known sites: {0}.' -f (@($Raw.Suspicious | Select-Object -First 6) -join ', ')) @('Open C:\Windows\System32\drivers\etc\hosts as administrator and remove entries you did not make.'))) }
    elseif ($Raw.HostsCount -gt 20) { $out.Add((New-ScanFinding 'Proxy and hosts' 'HINT' ('The hosts file has {0} entries.' -f $Raw.HostsCount) @('Fine for a blocklist you installed; otherwise look through the file.'))) }
    return $out.ToArray()
}

function Get-ScanDefenderScanFindings ($Raw, $Ctx) {
    if ($null -eq $Raw.DaysSince) { return @(New-ScanFinding 'Defender scan' 'HINT' 'Defender has never finished a scan.' @('Run a quick scan in Windows Security.')) }
    if ($Raw.DaysSince -gt 30) { return @(New-ScanFinding 'Defender scan' 'HINT' ('The last Defender scan finished {0} days ago.' -f $Raw.DaysSince) @('Run a quick scan in Windows Security; scheduled scans may be off.')) }
    return @()
}

function Get-ScanHwErrorFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.MemFail -gt 0) { $out.Add((New-ScanFinding 'Hardware errors' 'PROBLEM' ('The Windows memory test found errors ({0} time(s)).' -f $Raw.MemFail) @('Test the RAM modules one by one, reseat them or replace the faulty one.'))) }
    if ($Raw.Whea -ge 5) { $out.Add((New-ScanFinding 'Hardware errors' 'PROBLEM' ('{0} hardware errors were reported by Windows (WHEA: memory, processor or bus) in {1} days.' -f $Raw.Whea, $Ctx.Days) @('Look at the System log (source WHEA-Logger) for the part; check temperatures, reseat RAM, update BIOS.'))) }
    elseif ($Raw.Whea -gt 0) { $out.Add((New-ScanFinding 'Hardware errors' 'HINT' ('{0} hardware error(s) were reported by Windows (WHEA) in {1} days.' -f $Raw.Whea, $Ctx.Days) @('A single corrected error is common; if it repeats, look at the System log (source WHEA-Logger).'))) }
    return $out.ToArray()
}

function Get-ScanPrintBackupFindings ($Raw, $Ctx) {
    $out = [Collections.Generic.List[object]]::new()
    if ($Raw.SpoolerStopped) { $out.Add((New-ScanFinding 'Printing and backup' 'HINT' 'The print spooler is set to start automatically but is stopped.' @('Start it (services.msc, "Print Spooler"); look at the System log for why it stopped.'))) }
    if ($Raw.StuckJobs -gt 0) { $out.Add((New-ScanFinding 'Printing and backup' 'HINT' ('{0} print job(s) have been stuck in the queue for over a day.' -f $Raw.StuckJobs) @('Stop the spooler, empty C:\Windows\System32\spool\PRINTERS, start it again.'))) }
    if ($Raw.BackupFailures -gt 0) { $out.Add((New-ScanFinding 'Printing and backup' 'PROBLEM' ('Windows Backup reported {0} failure(s) in {1} days.' -f $Raw.BackupFailures, $Ctx.Days) @('Open Backup and Restore and read the error; check the target drive.'))) }
    return $out.ToArray()
}

function Get-ScanPrintBackupDetails ($Raw, $Ctx) {
    $fh = if ($null -eq $Raw.FileHistoryRunning) { 'not available' } elseif ($Raw.FileHistoryRunning) { 'service running' } else { 'service stopped (ignore it if you use another backup tool)' }
    return @('File History: {0}.' -f $fh)
}

function Get-ScanDiskTempFindings ($Raw, $Ctx) {
    $hot = @($Raw.Disks | Where-Object { $_.Celsius -ge $(if ($_.Type -eq 'HDD') { 55 } else { 70 }) })
    if (!$hot.Count) { return @() }
    return @(New-ScanFinding 'Disk temperature' 'HINT' ('{0} drive(s) run hot: {1}.' -f $hot.Count, ((@($hot | ForEach-Object { '{0} ({1} C)' -f $_.Name, $_.Celsius })) -join ', ')) @('Check airflow and dust; a hot SSD throttles, a hot hard disk wears out sooner.'))
}

function Get-ScanSmartCardFindings ($Raw, $Ctx) {
    # Fixed ids: the title may hold a reader's name. HINT, not PROBLEM: a card with software of its own
    # can work although Windows does not know it. Known = $null (could not be looked up) is no finding.
    if ($Raw.ServiceDown) {
        return @(New-PCWatchFinding -Category 'Smart cards' -Level 'HINT' -Id 'smart-cards.service' -Title 'The Windows smart card service is not running although a card reader is connected.' `
            -Actions @('services.msc: open "Smart Card", set the startup type to Automatic and start it.'))
    }
    $unknown = @($Raw.Readers | Where-Object { $_.CardPresent -and $_.Known -eq $false })
    $elster = @($unknown | Where-Object { $_.Name -match 'StarSign' })
    $other = @($unknown | Where-Object { $_.Name -notmatch 'StarSign' })
    $out = @()
    if ($elster.Count) {
        $out += New-PCWatchFinding -Category 'Smart cards' -Level 'HINT' -Id 'smart-cards.elster-unregistered' -Title 'The ELSTER security stick (StarSign) is plugged in, but Windows knows no driver for it. The login to Mein ELSTER can hang.' `
            -Actions @('Quit the ElsterAuthenticator.', 'Download "Konfigurationswerte" for the StarSign Crypto USB Token S from https://www.sicherheitsstick.de/technik.html, unpack it and run the program in it.', 'Restart Windows, then log in again.')
    }
    if ($other.Count) {
        $out += New-PCWatchFinding -Category 'Smart cards' -Level 'HINT' -Id 'smart-cards.unregistered' -Title ('Windows knows no driver for the card in: {0}.' -f ((@($other | ForEach-Object { $_.Name })) -join ', ')) `
            -Actions @('If the card does not work: install the driver or software of its maker. If it works, ignore this.')
    }
    return $out
}

function Get-ScanSmartCardDetails ($Raw, $Ctx) {
    # No ATR and no serial numbers.
    if ($Raw.ServiceDown) { return @('Smart card service: not running, so the readers could not be asked.') }
    return @($Raw.Readers | ForEach-Object {
        '{0}: {1}' -f $_.Name, $(if (!$_.CardPresent) { 'no card' } elseif ($null -eq $_.Known) { 'card present, not clear whether Windows knows it' } elseif ($_.Known) { 'card present, known to Windows' } else { 'card present, NOT known to Windows' }) })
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
        @{ Name = 'Stability index';      Reader = 'Read-ScanStability'; Analyser = 'Get-ScanStabilityFindings' }
        @{ Name = 'CPU throttling';       Reader = 'Read-ScanCpu';       Analyser = 'Get-ScanCpuFindings' }
        @{ Name = 'Security details';     Reader = 'Read-ScanSecurityDetails'; Analyser = 'Get-ScanSecurityDetailFindings' }
        @{ Name = 'Autostart entries';    Reader = 'Read-ScanAutostart'; Analyser = 'Get-ScanAutostartFindings' }
        @{ Name = 'Age and support';      Reader = 'Read-ScanAge';       Analyser = 'Get-ScanAgeFindings' }
        @{ Name = 'File system';          Reader = 'Read-ScanFileSystem'; Analyser = 'Get-ScanFileSystemFindings' }
        @{ Name = 'Update failures';      Reader = 'Read-ScanUpdateFailures'; Analyser = 'Get-ScanUpdateFailureFindings' }
        @{ Name = 'Persistence';          Reader = 'Read-ScanPersistence'; Analyser = 'Get-ScanPersistenceFindings' }
        @{ Name = 'Hardening';            Reader = 'Read-ScanHardening'; Analyser = 'Get-ScanHardeningFindings' }
        @{ Name = 'Boot slowdowns';       Reader = 'Read-ScanBootSlow';  Analyser = 'Get-ScanBootSlowFindings' }
        @{ Name = 'Recovery';             Reader = 'Read-ScanRecovery';  Analyser = 'Get-ScanRecoveryFindings' }
        @{ Name = 'Processes and ports';  Reader = 'Read-ScanProcesses'; Analyser = 'Get-ScanProcessFindings'; Details = 'Get-ScanProcessDetails' }
        @{ Name = 'Power plan';           Reader = 'Read-ScanPower';     Analyser = 'Get-ScanPowerFindings' }
        @{ Name = 'Certificates';         Reader = 'Read-ScanCerts';     Analyser = 'Get-ScanCertFindings' }
        @{ Name = 'Clock';                Reader = 'Read-ScanTime';      Analyser = 'Get-ScanTimeFindings' }
        @{ Name = 'Proxy and hosts';      Reader = 'Read-ScanProxyHosts'; Analyser = 'Get-ScanProxyHostsFindings' }
        @{ Name = 'Defender scan';        Reader = 'Read-ScanDefenderScan'; Analyser = 'Get-ScanDefenderScanFindings' }
        @{ Name = 'Hardware errors';      Reader = 'Read-ScanHwErrors';  Analyser = 'Get-ScanHwErrorFindings' }
        @{ Name = 'Printing and backup';  Reader = 'Read-ScanPrintBackup'; Analyser = 'Get-ScanPrintBackupFindings'; Details = 'Get-ScanPrintBackupDetails' }
        @{ Name = 'Disk temperature';     Reader = 'Read-ScanDiskTemps'; Analyser = 'Get-ScanDiskTempFindings' }
        @{ Name = 'Smart cards';          Reader = 'Read-ScanSmartCards'; Analyser = 'Get-ScanSmartCardFindings'; Details = 'Get-ScanSmartCardDetails' }
    )
    if (!$Ctx.NoNetwork) { $m += @{ Name = 'Router (UPnP)'; Reader = 'Read-ScanRouter'; Analyser = 'Get-ScanRouterFindings'; Details = 'Get-ScanRouterDetails' }
                           if (!$Ctx.Quick) { $m += @{ Name = 'Network quality'; Reader = 'Read-ScanNetQuality'; Analyser = 'Get-ScanNetQualityFindings' } }
                           $m += @{ Name = 'Network setup'; Reader = 'Read-ScanNetSetup'; Analyser = 'Get-ScanNetSetupFindings' }
                           $m += @{ Name = 'Network'; Reader = 'Read-ScanNetwork'; Analyser = 'Get-ScanNetworkFindings'; Details = 'Get-ScanNetworkDetails' } }
    $m += @{ Name = $(if ($Ctx.Quick) { 'System integrity (quick)' } else { 'System integrity (slow)' }); Reader = 'Read-ScanIntegrity'; Analyser = 'Get-ScanIntegrityFindings' }
    return $m
}

function Invoke-ScanModules ($Ctx, [scriptblock]$Progress = {}) {
    # Every module is isolated: one that throws or cannot read its data lands in NotChecked.
    $registry = New-PCWatchCollectorRegistry
    foreach ($m in @(Get-ScanModules $Ctx)) {
        $c = @{ Name = $m.Name; Reader = $m.Reader; Analyser = $m.Analyser }
        if ($m['Details']) { $c.Details = $m['Details'] }   # hashtable: a missing key is $null, a property read would throw under strict mode
        Register-PCWatchCollector -Registry $registry @c
    }
    # The modules are function names; they are called from here, where the functions live.
    $invoker = { param($Name, $First, $Second) if ($PSBoundParameters.ContainsKey('Second')) { & $Name $First $Second } else { & $Name $First } }
    return Invoke-PCWatchCollectors -Registry $registry -Ctx $Ctx -Progress $Progress -Invoker $invoker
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
        [ordered]@{ Version = $script:Version; Schema = 1; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx2.State; Verdict = $verdict
            Findings = $(if ($result) { @($result.Findings | ForEach-Object { [ordered]@{ Id = $_.Id; Category = $_.Category; Level = $_.Level; Title = $_.Title; Actions = $_.Actions; Source = $_.Source } }) } else { @() })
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
