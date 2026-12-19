# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-DeepScan.ps1')
    $script:Ctx = [pscustomobject]@{ Days = 14; Since = (Get-Date).AddDays(-14); Quick = $true; NoNetwork = $true }
    function New-Evt ($Provider, $Id, $Data0 = '', $Count = 1) { 1..$Count | ForEach-Object { [pscustomobject]@{ Id = $Id; At = Get-Date; Provider = $Provider; Data0 = $Data0 } } }
    function New-Raw ($Sys = @(), $App = @()) { [pscustomobject]@{ System = @($Sys); Application = @($App) } }
}

Describe 'DeepScan events' {
    It 'finds nothing in a quiet log' { @(Get-ScanEventFindings (New-Raw) $Ctx).Count | Should -Be 0 }
    It 'treats disk errors, WHEA and bluescreens as problems' {
        $f = @(Get-ScanEventFindings (New-Raw -Sys @((New-Evt 'disk' 153), (New-Evt 'Microsoft-Windows-WHEA-Logger' 18), (New-Evt 'Microsoft-Windows-WER-SystemErrorReporting' 1001))) $Ctx)
        @($f | Where-Object Level -eq 'PROBLEM').Count | Should -Be 3
    }
    It 'unexpected restarts: hint once, problem from three' {
        (Get-ScanEventFindings (New-Raw -Sys (New-Evt 'Microsoft-Windows-Kernel-Power' 41)) $Ctx)[0].Level | Should -Be 'HINT'
        (Get-ScanEventFindings (New-Raw -Sys (New-Evt 'Microsoft-Windows-Kernel-Power' 41 '' 3)) $Ctx)[0].Level | Should -Be 'PROBLEM'
    }
    It 'names failing services and repeatedly crashing programs' {
        $f = @(Get-ScanEventFindings (New-Raw -Sys (New-Evt 'Service Control Manager' 7031 'Print Spooler' 2) -App (New-Evt 'Application Error' 1000 'app.exe' 3)) $Ctx)
        ($f | Where-Object Title -like '*Print Spooler (2)*') | Should -Not -BeNullOrEmpty
        ($f | Where-Object Title -like '*app.exe (3)*') | Should -Not -BeNullOrEmpty
    }
    It 'ignores programs that crashed only twice' {
        @(Get-ScanEventFindings (New-Raw -App (New-Evt 'Application Error' 1000 'a.exe' 2)) $Ctx).Count | Should -Be 0
    }
}

Describe 'DeepScan analysers' {
    It 'disks: unhealthy, worn, hot and full' {
        $raw = [pscustomobject]@{
            Disks = @([pscustomobject]@{ Name = 'D1'; Health = 'Warning'; Operational = 'OK'; Wear = 85; Temperature = 72; ReadErrors = 2; WriteErrors = 0 })
            Volumes = @([pscustomobject]@{ Letter = 'C'; SizeGB = 500; FreeGB = 10 }, [pscustomobject]@{ Letter = 'D'; SizeGB = 500; FreeGB = 200 }) }
        $f = @(Get-ScanDiskFindings $raw $Ctx)
        @($f | Where-Object Level -eq 'PROBLEM').Count | Should -Be 3   # health, wear, C: almost full (2 percent... 10 GB)
    }
    It 'disks: a healthy system is quiet' {
        $raw = [pscustomobject]@{ Disks = @([pscustomobject]@{ Name = 'D1'; Health = 'Healthy'; Operational = 'OK'; Wear = 5; Temperature = 40; ReadErrors = 0; WriteErrors = 0 })
            Volumes = @([pscustomobject]@{ Letter = 'C'; SizeGB = 500; FreeGB = 300 }) }
        @(Get-ScanDiskFindings $raw $Ctx).Count | Should -Be 0
    }
    It 'integrity: damaged store and files' {
        @(Get-ScanIntegrityFindings ([pscustomobject]@{ ImageHealth = 'Repairable'; SfcViolations = 4 }) $Ctx).Count | Should -Be 2
        @(Get-ScanIntegrityFindings ([pscustomobject]@{ ImageHealth = 'Healthy'; SfcViolations = 0 }) $Ctx).Count | Should -Be 0
    }
    It 'devices and services' {
        (Get-ScanDeviceFindings ([pscustomobject]@{ Bad = @([pscustomobject]@{ Name = 'Foo'; Code = 43 }) }) $Ctx)[0].Title | Should -BeLike '*Foo (code 43)*'
        @(Get-ScanDeviceFindings ([pscustomobject]@{ Bad = @() }) $Ctx).Count | Should -Be 0
        (Get-ScanServiceFindings ([pscustomobject]@{ Failed = @([pscustomobject]@{ Name = 'Svc'; ExitCode = 1 }) }) $Ctx)[0].Level | Should -Be 'HINT'
    }
    It 'startup, resources, updates, battery' {
        @(Get-ScanStartupFindings ([pscustomobject]@{ BootSeconds = @(150, 130); StartupPrograms = 30 }) $Ctx).Count | Should -Be 2
        @(Get-ScanResourceFindings ([pscustomobject]@{ TotalGB = 3; FreePercent = 5; UptimeDays = 20; PageFiles = 0 }) $Ctx).Count | Should -Be 4
        $u = @(Get-ScanUpdateFindings ([pscustomobject]@{ LastDays = 130; RestartPending = $true; UpdateServiceDisabled = $true }) $Ctx)
        @($u | Where-Object Level -eq 'PROBLEM').Count | Should -Be 2
        (Get-ScanBatteryFindings ([pscustomobject]@{ HealthPercent = 35 }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        @(Get-ScanBatteryFindings ([pscustomobject]@{ HealthPercent = 90 }) $Ctx).Count | Should -Be 0
    }
    It 'security: only known-bad values count, unknown ($null) is silent' {
        $quiet = [pscustomobject]@{ DefenderRealtime = $null; SignatureDays = $null; ScanDays = $null; FirewallOff = $null; Uac = $null; Smb1 = $null; SecureBoot = $null; Licensed = $null }
        @(Get-ScanSecurityFindings $quiet $Ctx).Count | Should -Be 0
        $bad = [pscustomobject]@{ DefenderRealtime = $false; SignatureDays = 10; ScanDays = 40; FirewallOff = @('Public'); Uac = $false; Smb1 = $true; SecureBoot = $false; Licensed = $false }
        @(Get-ScanSecurityFindings $bad $Ctx).Count | Should -Be 8
    }
    It 'network: passes NetDoctor findings on and drops its OK lines' {
        $raw = [pscustomobject]@{ Diagnosis = @([pscustomobject]@{ Level = 'OK'; Title = 'fine'; Actions = @() }, [pscustomobject]@{ Level = 'PROBLEM'; Title = 'down'; Actions = @('x') }) }
        $f = @(Get-ScanNetworkFindings $raw $Ctx)
        $f.Count | Should -Be 1
        $f[0].Category | Should -Be 'Network'
    }
}

Describe 'DeepScan network setup' {
    BeforeAll {
        function New-Nic ($Kind = 'Ethernet', $Status = 'Up', $Usable = $true, $Apipa = $false, $Gw = 1, $Dhcp = $true, $Lease = $false, $Dns = 2, $Ans = 2, $Static = $false) {
            [pscustomobject]@{ Kind = $Kind; Status = $Status; HasIPv4 = ($Usable -or $Apipa); Apipa = $Apipa; Usable = $Usable; Gateways = $Gw; Dhcp = $Dhcp; DhcpServer = $true
                LeaseExpired = $Lease; DnsServers = $Dns; DnsAnswering = $Ans; StaticDns = $Static }
        }
        function New-NetRaw ($Nics, $Signal = $null, $Dhcp = @()) { [pscustomobject]@{ Adapters = @($Nics); WifiSignal = $Signal; DhcpEvents = $Dhcp } }
    }
    It 'a healthy adapter is quiet' { @(Get-ScanNetSetupFindings (New-NetRaw (New-Nic)) $Ctx).Count | Should -Be 0 }
    It 'a self-assigned 169.254 address is a problem, a hint when another adapter works' {
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Usable $false -Apipa $true)) $Ctx)[0].Level | Should -Be 'PROBLEM'
        (Get-ScanNetSetupFindings (New-NetRaw @((New-Nic -Usable $false -Apipa $true), (New-Nic 'Wi-Fi'))) $Ctx)[0].Level | Should -Be 'HINT'
    }
    It 'reports no adapter up, missing gateway, expired lease, static address' {
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Status 'Disconnected')) $Ctx)[0].Title | Should -BeLike 'No network adapter is connected*'
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Gw 0)) $Ctx)[0].Title | Should -BeLike '*no default gateway*'
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Lease $true)) $Ctx)[0].Title | Should -BeLike '*lease*expired*'
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Dhcp $false)) $Ctx)[0].Level | Should -Be 'HINT'
    }
    It 'judges the DNS servers: none, none answering, some answering, set by hand' {
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Dns 0 -Ans 0)) $Ctx)[0].Title | Should -BeLike '*no DNS server*'
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Dns 2 -Ans 0)) $Ctx)[0].Level | Should -Be 'PROBLEM'
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Dns 2 -Ans 1)) $Ctx)[0].Level | Should -Be 'HINT'
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic -Static $true)) $Ctx)[0].Title | Should -BeLike '*set by hand*'
    }
    It 'weak Wi-Fi signal and many DHCP client events' {
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic 'Wi-Fi') 25) $Ctx)[0].Title | Should -BeLike '*signal is weak (25%)*'
        @(Get-ScanNetSetupFindings (New-NetRaw (New-Nic 'Wi-Fi') 80) $Ctx).Count | Should -Be 0
        $ev = @(1..6 | ForEach-Object { [pscustomobject]@{ Id = 1002; At = Get-Date; Provider = 'x'; Data0 = '' } })
        (Get-ScanNetSetupFindings (New-NetRaw (New-Nic) $null $ev) $Ctx)[0].Title | Should -BeLike '*6 DHCP client*ID 1002 (6)*'
        @(Get-ScanNetSetupFindings (New-NetRaw (New-Nic) $null @($ev[0])) $Ctx).Count | Should -Be 0
    }
    It 'is part of the plan and dropped with -NoNetwork' {
        @(Get-ScanModules ([pscustomobject]@{ Quick = $true; NoNetwork = $false }) | ForEach-Object { $_.Name }) | Should -Contain 'Network setup'
        @(Get-ScanModules $Ctx | ForEach-Object { $_.Name }) | Should -Not -Contain 'Network setup'
    }
}

Describe 'DeepScan network details' {
    BeforeAll {
        $script:NetRaw = [pscustomobject]@{
            Diagnosis = @([pscustomobject]@{ Level = 'OK'; Title = 'fine'; Actions = @() })
            Outages = @([pscustomobject]@{ From = '2026-01-10T03:00:00'; To = '2026-01-10T03:20:00'; Seconds = 1200; Ongoing = $false; Cause = 'WifiDropped'; CauseText = 'Wi-Fi connection dropped' })
            Live = [pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $true; InternetPing = $true; Dns = $false; Web = $null } }
    }
    It 'lists outages with cause and the live test' {
        $t = (Get-ScanNetworkDetails $NetRaw $Ctx) -join "`n"
        $t | Should -Match '2026-01-10 03:00:00 - 03:20:00\s+20 min\s+Wi-Fi connection dropped'
        $t | Should -Match 'Names resolve\s+FAILED'
        $t | Should -Match 'Windows web probe\s+not tested'
    }
    It 'says so when there was no outage' {
        $raw = [pscustomobject]@{ Diagnosis = @(); Outages = @(); Live = $null }
        (Get-ScanNetworkDetails $raw $Ctx) -join "`n" | Should -Match 'No outage in the last 14 day'
    }
    It 'the runner keeps the details and the log shows them even without a finding' {
        Mock Get-ScanModules { @(@{ Name = 'Network'; Reader = 'Read-ScanNetwork'; Analyser = 'Get-ScanNetworkFindings'; Details = 'Get-ScanNetworkDetails' }) }
        Mock Read-ScanNetwork { [pscustomobject]@{ Diagnosis = @([pscustomobject]@{ Level = 'OK'; Title = 'fine'; Actions = @() }); Outages = @(); Live = $null } }
        $r = Invoke-ScanModules $Ctx
        $r.Findings.Count | Should -Be 0
        $text = (@(Get-ScanReportLines $r 'HEALTHY' 14 $true $true) | ForEach-Object { $_.Text }) -join "`n"
        $text | Should -Match 'Details: Network'
        $text | Should -Match 'No outage'
    }
}

Describe 'DeepScan CBS log' {
    It 'reads only what was appended and counts damaged files' {
        $f = Join-Path $TestDrive 'CBS.log'
        Set-Content -LiteralPath $f -Value "old [SR] Cannot repair member file [x]`nold line" -NoNewline
        $len = Get-ScanFileLength $f
        Add-Content -LiteralPath $f -Value "`n[SR] Cannot repair member file [a]`n[SR] Hashes for file member b do not match`nplain line"
        Get-ScanSfcViolations (Read-ScanFileFrom $f $len) | Should -Be 2
        Get-ScanSfcViolations (Read-ScanFileFrom $f (Get-ScanFileLength $f)) | Should -Be 0
    }
    It 'reads the whole file after a rotation and returns null for a missing file' {
        $f = Join-Path $TestDrive 'CBS2.log'
        Set-Content -LiteralPath $f -Value '[SR] Cannot repair member file [a]'
        Get-ScanSfcViolations (Read-ScanFileFrom $f 99999) | Should -Be 1
        Read-ScanFileFrom (Join-Path $TestDrive 'none.log') 0 | Should -BeNullOrEmpty
        Get-ScanSfcViolations $null | Should -BeNullOrEmpty
    }
}

Describe 'DeepScan runner' {
    It 'lists a module without data or with an error under NotChecked and goes on' {
        Mock Get-ScanModules { @(
            @{ Name = 'A'; Reader = 'Read-ScanDevices'; Analyser = 'Get-ScanDeviceFindings' }
            @{ Name = 'B'; Reader = 'Read-ScanServices'; Analyser = 'Get-ScanServiceFindings' }
            @{ Name = 'C'; Reader = 'Read-ScanBattery'; Analyser = 'Get-ScanBatteryFindings' }) }
        Mock Read-ScanDevices { $null }
        Mock Read-ScanServices { throw 'boom' }
        Mock Read-ScanBattery { [pscustomobject]@{ HealthPercent = 30 } }
        $r = Invoke-ScanModules $Ctx
        $r.NotChecked | Should -Be @('A', 'B')
        $r.Findings.Count | Should -Be 1
    }
    It 'a module that does not apply (no battery) is neither a finding nor Not checked' {
        Mock Get-ScanModules { @(@{ Name = 'Battery'; Reader = 'Read-ScanBattery'; Analyser = 'Get-ScanBatteryFindings' }) }
        Mock Read-ScanBattery { [pscustomobject]@{ NotApplicable = $true } }
        $r = Invoke-ScanModules $Ctx
        $r.NotChecked.Count | Should -Be 0
        $r.Findings.Count | Should -Be 0
        $r.NotApplicable | Should -Be @('Battery')
        (@(Get-ScanReportLines $r 'HEALTHY' 14 $true $true) | ForEach-Object { $_.Text }) -join "`n" | Should -Match 'Not applicable on this PC: Battery'
    }
    It 'builds a plan for every category and drops the network module with -NoNetwork' {
        $names = @(Get-ScanModules $Ctx | ForEach-Object { $_.Name })
        $names | Should -Not -Contain 'Network'
        @(Get-ScanModules ([pscustomobject]@{ Quick = $false; NoNetwork = $false }) | ForEach-Object { $_.Name }) | Should -Contain 'Network'
    }
    It 'verdict: PROBLEM beats HINT beats HEALTHY' {
        Get-ScanVerdict @() | Should -Be 'HEALTHY'
        Get-ScanVerdict @([pscustomobject]@{ Level = 'HINT' }) | Should -Be 'ATTENTION'
        Get-ScanVerdict @([pscustomobject]@{ Level = 'HINT' }, [pscustomobject]@{ Level = 'PROBLEM' }) | Should -Be 'PROBLEM'
    }
}

Describe 'DeepScan run' {
    It 'writes the log with problems and the not-checked list, then opens the folder' {
        Mock Test-PCWatchWindows { $true }
        Mock Test-PCWatchAdmin { $false }
        Mock Get-ScanModules { @(
            @{ Name = 'Battery'; Reader = 'Read-ScanBattery'; Analyser = 'Get-ScanBatteryFindings' }
            @{ Name = 'Devices'; Reader = 'Read-ScanDevices'; Analyser = 'Get-ScanDeviceFindings' }) }
        Mock Read-ScanBattery { [pscustomobject]@{ HealthPercent = 30 } }
        Mock Read-ScanDevices { $null }
        Mock Open-ReportFolder { $script:Opened = $Path }
        $script:Opened = $null
        Invoke-DeepScan 14 $TestDrive $false $false
        $log = @(Get-ChildItem -LiteralPath $TestDrive -Filter 'DeepScan-*.log')
        $log.Count | Should -Be 1
        $text = Get-Content -LiteralPath $log[0].FullName -Raw
        $text | Should -Match 'VERDICT  PROBLEM'
        $text | Should -Match 'Not checked'
        $text | Should -Match 'Devices'
        $script:Opened | Should -Be $log[0].FullName
        $script:ScanExit | Should -Be 40
    }
    It 'writes nothing with -PreflightOnly and stops off Windows' {
        Mock Test-PCWatchWindows { $true }
        $dir = Join-Path $TestDrive 'pre'
        Invoke-DeepScan 14 $dir $false $true
        Test-Path -LiteralPath $dir | Should -BeFalse
        $script:ScanExit | Should -Be 0
        Mock Test-PCWatchWindows { $false }
        Invoke-DeepScan 14 $dir $false $false
        $script:ScanExit | Should -Be 10
    }
}
