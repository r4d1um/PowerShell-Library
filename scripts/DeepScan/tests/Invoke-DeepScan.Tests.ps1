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

Describe 'DeepScan stability, CPU, security details' {
    It 'stability: low average is a problem, single low days a hint, good days quiet' {
        $d = { param($v) @($v | ForEach-Object -Begin { $i = 0 } -Process { $i++; [pscustomobject]@{ Day = ([datetime]'2026-01-01').AddDays($i); Index = $_ } }) }
        (Get-ScanStabilityFindings ([pscustomobject]@{ Days = (& $d 3, 4, 4.5) }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        $h = @(Get-ScanStabilityFindings ([pscustomobject]@{ Days = (& $d 9, 9, 9, 4) }) $Ctx)
        $h[0].Level | Should -Be 'HINT'
        $h[0].Title | Should -BeLike '*1 day(s)*worst 4*'
        @(Get-ScanStabilityFindings ([pscustomobject]@{ Days = (& $d 9, 8.5, 10) }) $Ctx).Count | Should -Be 0
    }
    It 'cpu: throttling events and temperature' {
        (Get-ScanCpuFindings ([pscustomobject]@{ Throttle = 168; TempC = $null }) $Ctx)[0].Title | Should -BeLike '*168 time(s)*'
        @(Get-ScanCpuFindings ([pscustomobject]@{ Throttle = 2; TempC = 40 }) $Ctx).Count | Should -Be 0
        (Get-ScanCpuFindings ([pscustomobject]@{ Throttle = 0; TempC = 90 }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        (Get-ScanCpuFindings ([pscustomobject]@{ Throttle = 0; TempC = 78 }) $Ctx)[0].Level | Should -Be 'HINT'
    }
    It 'events: the throttling warning is left to the CPU module' {
        $r = @(Get-ScanEventFindings (New-Raw -Sys (New-Evt 'Microsoft-Windows-Kernel-Processor-Power' 37 '' 60)) $Ctx)
        $r.Count | Should -Be 0
    }
    It 'security details: threats, risky exclusions, RDP, guest, passwords, shares' {
        $quiet = [pscustomobject]@{ Threats = 0; ThreatNames = @(); Exclusions = 0; RiskyExclusions = 0; RdpOn = $false; RdpNoNla = $false; GuestOn = $false; NoPassword = 0; Shares = @() }
        @(Get-ScanSecurityDetailFindings $quiet $Ctx).Count | Should -Be 0
        $bad = [pscustomobject]@{ Threats = 2; ThreatNames = @('Evil.A'); Exclusions = 3; RiskyExclusions = 1; RdpOn = $true; RdpNoNla = $true; GuestOn = $true; NoPassword = 1; Shares = @('Data') }
        $f = @(Get-ScanSecurityDetailFindings $bad $Ctx)
        @($f | Where-Object Level -eq 'PROBLEM').Count | Should -Be 4
        ($f | Where-Object Title -like '*Evil.A*') | Should -Not -BeNullOrEmpty
        $unknown = [pscustomobject]@{ Threats = $null; ThreatNames = @(); Exclusions = $null; RiskyExclusions = 0; RdpOn = $null; RdpNoNla = $null; GuestOn = $null; NoPassword = $null; Shares = $null }
        @(Get-ScanSecurityDetailFindings $unknown $Ctx).Count | Should -Be 0
    }
}

Describe 'DeepScan autostart, file system, age' {
    It 'finds the program of a Run value' {
        Get-ScanExePath '"C:\Program Files\App\app.exe" /silent' | Should -Be 'C:\Program Files\App\app.exe'
        Get-ScanExePath 'C:\Tools\x.exe -a -b' | Should -Be 'C:\Tools\x.exe'
        Get-ScanExePath 'cmd /c start C:\y\z.bat' | Should -BeNullOrEmpty
        Get-ScanExePath 'rundll32.exe x.dll,Run' | Should -BeNullOrEmpty
    }
    It 'knows risky folders' {
        Test-ScanRiskyPath 'C:\Users\a\AppData\Local\Temp\x.exe' | Should -BeTrue
        Test-ScanRiskyPath 'C:\Users\a\Downloads\x.exe' | Should -BeTrue
        Test-ScanRiskyPath 'D:\' | Should -BeTrue
        Test-ScanRiskyPath 'C:\Program Files\App\app.exe' | Should -BeFalse
        Test-ScanRiskyPath 'C:\Users\a\AppData\Local\Programs\Teams\t.exe' | Should -BeFalse
    }
    It 'autostart: risky is a problem, missing a hint' {
        $raw = [pscustomobject]@{ Entries = @(
            [pscustomobject]@{ Name = 'Good'; Where = 'HKLM'; Exists = $true; Risky = $false }
            [pscustomobject]@{ Name = 'Gone'; Where = 'HKCU'; Exists = $false; Risky = $false }
            [pscustomobject]@{ Name = 'Sketchy'; Where = 'HKCU'; Exists = $true; Risky = $true }) }
        $f = @(Get-ScanAutostartFindings $raw $Ctx)
        ($f | Where-Object Level -eq 'PROBLEM').Title | Should -BeLike '*Sketchy*'
        ($f | Where-Object Level -eq 'HINT').Title | Should -BeLike '*Gone*'
        @(Get-ScanAutostartFindings ([pscustomobject]@{ Entries = @($raw.Entries[0]) }) $Ctx).Count | Should -Be 0
    }
    It 'reads the TRIM state' {
        Get-ScanTrimState 'NTFS DisableDeleteNotify = 0 (Disabled)' | Should -BeTrue
        Get-ScanTrimState 'DisableDeleteNotify = 1' | Should -BeFalse
        Get-ScanTrimState 'nothing' | Should -BeNullOrEmpty
    }
    It 'file system: dirty bit, scan result, TRIM off, old disk, BitLocker off' {
        $raw = [pscustomobject]@{ Volumes = @([pscustomobject]@{ Letter = 'C'; Dirty = $true; Scan = 'NoErrorsFound' }, [pscustomobject]@{ Letter = 'D'; Dirty = $false; Scan = 'ErrorsFound' })
            HasSsd = $true; Trim = $false; PowerOn = @([pscustomobject]@{ Name = 'Old'; Hours = 52000 }); SystemDriveProtection = 'Off'; ScanRan = $true }
        $f = @(Get-ScanFileSystemFindings $raw $Ctx)
        @($f | Where-Object Level -eq 'PROBLEM').Count | Should -Be 2
        @($f | Where-Object Level -eq 'HINT').Count | Should -Be 3
        $ok = [pscustomobject]@{ Volumes = @([pscustomobject]@{ Letter = 'C'; Dirty = $false; Scan = 'NoErrorsFound' }); HasSsd = $true; Trim = $true; PowerOn = @(); SystemDriveProtection = 'On'; ScanRan = $true }
        @(Get-ScanFileSystemFindings $ok $Ctx).Count | Should -Be 0
    }
    It 'age: support end by build, edition, BIOS, drivers' {
        $b = { param($build, $business = $false) [pscustomobject]@{ Build = $build; Business = $business; BiosAgeDays = 100; Drivers = @() } }
        (Get-ScanAgeFindings (& $b 26100) $Ctx)[0].Title | Should -BeLike '*Windows 11 24H2*no longer gets security updates*'
        @(Get-ScanAgeFindings (& $b 26100 $true) $Ctx).Count | Should -Be 0
        @(Get-ScanAgeFindings (& $b 99999) $Ctx).Count | Should -Be 0
        (Get-ScanAgeFindings (& $b 19000) $Ctx)[0].Level | Should -Be 'PROBLEM'
        $raw = [pscustomobject]@{ Build = 99999; Business = $false; BiosAgeDays = 2000
            Drivers = @([pscustomobject]@{ Class = 'DISPLAY'; Name = 'GPU'; Provider = 'NVIDIA'; AgeDays = 1500; Signed = $true }
                        [pscustomobject]@{ Class = 'SYSTEM'; Name = 'Inbox'; Provider = 'Microsoft'; AgeDays = 6000; Signed = $true }
                        [pscustomobject]@{ Class = 'USB'; Name = 'Odd'; Provider = 'Acme'; AgeDays = 10; Signed = $false }) }
        $f = @(Get-ScanAgeFindings $raw $Ctx)
        ($f | Where-Object Title -like '*BIOS*') | Should -Not -BeNullOrEmpty
        ($f | Where-Object Title -like '*over 3 years old: GPU*') | Should -Not -BeNullOrEmpty
        ($f | Where-Object Title -like '*unsigned*Odd*') | Should -Not -BeNullOrEmpty
        ($f | Where-Object Title -like '*Inbox*') | Should -BeNullOrEmpty
    }
    It 'the plan holds the new modules' {
        $names = @(Get-ScanModules ([pscustomobject]@{ Quick = $false; NoNetwork = $true }) | ForEach-Object { $_.Name })
        foreach ($n in 'Stability index', 'CPU throttling', 'Security details', 'Autostart entries', 'Age and support', 'File system') { $names | Should -Contain $n }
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

Describe 'DeepScan network quality and router' {
    BeforeAll {
        function New-Ping ($Lost = 0, $Avg = 2, $Sent = 20) { [pscustomobject]@{ Sent = $Sent; Lost = $Lost; AvgMs = $Avg; MaxMs = $Avg + 3 } }
    }
    It 'quality: a clean line is quiet' {
        @(Get-ScanNetQualityFindings ([pscustomobject]@{ Gateway = (New-Ping); Internet = (New-Ping 0 25); Dns = @([pscustomobject]@{ Index = 1; Ms = 20 }) }) $Ctx).Count | Should -Be 0
    }
    It 'quality: tells a bad link at home from a fault behind the router' {
        $lan = @(Get-ScanNetQualityFindings ([pscustomobject]@{ Gateway = (New-Ping 4); Internet = (New-Ping 4); Dns = @() }) $Ctx)
        $lan[0].Level | Should -Be 'PROBLEM'
        $lan[0].Title | Should -BeLike '*inside your home*'
        $isp = @(Get-ScanNetQualityFindings ([pscustomobject]@{ Gateway = (New-Ping 0); Internet = (New-Ping 5); Dns = @() }) $Ctx)
        $isp[0].Title | Should -BeLike '*behind the router*'
    }
    It 'quality: slow router, slow internet, slow DNS' {
        $f = @(Get-ScanNetQualityFindings ([pscustomobject]@{ Gateway = (New-Ping 0 40); Internet = (New-Ping 0 150); Dns = @([pscustomobject]@{ Index = 1; Ms = 500 }, [pscustomobject]@{ Index = 2; Ms = $null }) }) $Ctx)
        $f.Count | Should -Be 3
    }
    It 'reads the router answer' {
        $xml = '<s:Envelope><s:Body><u:GetStatusInfoResponse><NewConnectionStatus>Connected</NewConnectionStatus><NewLastConnectionError>ERROR_NONE</NewLastConnectionError><NewUptime>5400</NewUptime></u:GetStatusInfoResponse></s:Body></s:Envelope>'
        $r = Get-ScanUpnpStatus $xml
        $r.Status | Should -Be 'Connected'
        $r.UptimeSeconds | Should -Be 5400
        Get-ScanUpnpStatus '<html>no</html>' | Should -BeNullOrEmpty
    }
    It 'router: not connected, last error, recent reconnect' {
        (Get-ScanRouterFindings ([pscustomobject]@{ Status = 'Disconnected'; LastError = 'ERROR_NONE'; UptimeSeconds = 0 }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        (Get-ScanRouterFindings ([pscustomobject]@{ Status = 'Connected'; LastError = 'ERROR_ISP_TIME_OUT'; UptimeSeconds = 90000 }) $Ctx)[0].Title | Should -BeLike '*ERROR_ISP_TIME_OUT*'
        (Get-ScanRouterFindings ([pscustomobject]@{ Status = 'Connected'; LastError = 'ERROR_NONE'; UptimeSeconds = 600 }) $Ctx)[0].Title | Should -BeLike '*reconnected recently*'
        @(Get-ScanRouterFindings ([pscustomobject]@{ Status = 'Connected'; LastError = 'ERROR_NONE'; UptimeSeconds = 90000 }) $Ctx).Count | Should -Be 0
    }
    It 'router: the log gets the link line, and a router without UPnP is not applicable' {
        @(Get-ScanRouterDetails ([pscustomobject]@{ Status = 'Connected'; LastError = ''; UptimeSeconds = 7200 }) $Ctx)[0] | Should -BeLike '*Connected*online for 2.0 h*'
        Mock Get-ScanModules { @(@{ Name = 'Router (UPnP)'; Reader = 'Read-ScanRouter'; Analyser = 'Get-ScanRouterFindings'; Details = 'Get-ScanRouterDetails' }) }
        Mock Read-ScanRouter { [pscustomobject]@{ NotApplicable = $true } }
        $r = Invoke-ScanModules $Ctx
        $r.NotApplicable | Should -Be @('Router (UPnP)')
        $r.NotChecked.Count | Should -Be 0
    }
    It 'findings carry a stable id and the module they came from' {
        Mock Get-ScanModules { @(@{ Name = 'Battery'; Reader = 'Read-ScanBattery'; Analyser = 'Get-ScanBatteryFindings' }) }
        Mock Read-ScanBattery { [pscustomobject]@{ WearPercent = 60; Name = 'x' } }
        Mock Get-ScanBatteryFindings { New-ScanFinding 'Battery' 'HINT' 'The battery has lost 60% of its capacity.' @('Plan a replacement.') }
        $f = (Invoke-ScanModules $Ctx).Findings[0]
        $f.Source | Should -Be 'Battery'
        $f.Id | Should -Be (Get-PCWatchFindingId 'Battery' 'The battery has lost 9% of its capacity.')
        $f.Schema | Should -Be 1
    }
    It 'plan: network modules follow -NoNetwork and -Quick' {
        $all = @(Get-ScanModules ([pscustomobject]@{ Quick = $false; NoNetwork = $false }) | ForEach-Object { $_.Name })
        $all | Should -Contain 'Router (UPnP)'
        $all | Should -Contain 'Network quality'
        $quick = @(Get-ScanModules ([pscustomobject]@{ Quick = $true; NoNetwork = $false }) | ForEach-Object { $_.Name })
        $quick | Should -Contain 'Router (UPnP)'
        $quick | Should -Not -Contain 'Network quality'
        @(Get-ScanModules ([pscustomobject]@{ Quick = $false; NoNetwork = $true }) | ForEach-Object { $_.Name }) | Should -Not -Contain 'Router (UPnP)'
    }
}

Describe 'DeepScan persistence, updates, hardening' {
    It 'finds unquoted service paths' {
        Test-ScanUnquotedServicePath 'C:\Program Files\App\svc.exe -k run' | Should -BeTrue
        Test-ScanUnquotedServicePath '"C:\Program Files\App\svc.exe" -k run' | Should -BeFalse
        Test-ScanUnquotedServicePath 'C:\Tools\svc.exe -k "a b"' | Should -BeFalse
    }
    It 'persistence: risky tasks and services and WMI are problems, missing and unquoted hints' {
        $raw = [pscustomobject]@{
            Tasks = @([pscustomobject]@{ Name = 'Bad'; Exists = $true; Risky = $true }, [pscustomobject]@{ Name = 'Old'; Exists = $false; Risky = $false }, [pscustomobject]@{ Name = 'Fine'; Exists = $true; Risky = $false })
            Services = @([pscustomobject]@{ Name = 'Svc1'; Risky = $true; Unquoted = $false }, [pscustomobject]@{ Name = 'Svc2'; Risky = $false; Unquoted = $true })
            WmiConsumers = 1 }
        $f = @(Get-ScanPersistenceFindings $raw $Ctx)
        @($f | Where-Object Level -eq 'PROBLEM').Count | Should -Be 3
        @($f | Where-Object Level -eq 'HINT').Count | Should -Be 2
        @(Get-ScanPersistenceFindings ([pscustomobject]@{ Tasks = @(); Services = @(); WmiConsumers = 0 }) $Ctx).Count | Should -Be 0
    }
    It 'update failures: names the code and what to do' {
        $raw = [pscustomobject]@{ Failures = @(1..3 | ForEach-Object { [pscustomobject]@{ At = Get-Date; Code = '0x80073712' } }); SystemFreeGB = 5; Wsus = $true; Blocked = $true; PausedDays = 12 }
        $f = @(Get-ScanUpdateFailureFindings $raw $Ctx)
        $f[0].Level | Should -Be 'PROBLEM'
        $f[0].Actions[0] | Should -BeLike '*RestoreHealth*'
        $f.Count | Should -Be 5
        @(Get-ScanUpdateFailureFindings ([pscustomobject]@{ Failures = @(); SystemFreeGB = 100; Wsus = $false; Blocked = $false; PausedDays = $null }) $Ctx).Count | Should -Be 0
    }
    It 'hardening: failed sign-ins, admins, tamper protection, PowerShell 2' {
        @(Get-ScanHardeningFindings ([pscustomobject]@{ FailedLogons = 5; Admins = 1; Tamper = $true; PsV2 = $false }) $Ctx).Count | Should -Be 0
        (Get-ScanHardeningFindings ([pscustomobject]@{ FailedLogons = 150; Admins = $null; Tamper = $null; PsV2 = $null }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        (Get-ScanHardeningFindings ([pscustomobject]@{ FailedLogons = 30; Admins = $null; Tamper = $null; PsV2 = $null }) $Ctx)[0].Level | Should -Be 'HINT'
        @(Get-ScanHardeningFindings ([pscustomobject]@{ FailedLogons = $null; Admins = 4; Tamper = $false; PsV2 = $true }) $Ctx).Count | Should -Be 3
    }
}

Describe 'DeepScan boot, recovery, processes, power, certificates' {
    It 'boot slowdowns need repeated 10 s or more' {
        $rows = @(1..2 | ForEach-Object { [pscustomobject]@{ Name = 'slow.exe'; Ms = 20000 } }) + @([pscustomobject]@{ Name = 'once.exe'; Ms = 30000 }) + @(1..3 | ForEach-Object { [pscustomobject]@{ Name = 'quick.exe'; Ms = 2000 } })
        $f = @(Get-ScanBootSlowFindings ([pscustomobject]@{ Rows = $rows }) $Ctx)
        $f.Count | Should -Be 1
        $f[0].Title | Should -BeLike '*slow.exe (+20 s)*'
        $f[0].Title | Should -Not -BeLike '*once.exe*'
        @(Get-ScanBootSlowFindings ([pscustomobject]@{ Rows = @() }) $Ctx).Count | Should -Be 0
    }
    It 'recovery: WinRE off, no restore point, old restore point' {
        @(Get-ScanRecoveryFindings ([pscustomobject]@{ WinRe = $false; RestorePoints = 0; NewestDays = $null }) $Ctx).Count | Should -Be 2
        (Get-ScanRecoveryFindings ([pscustomobject]@{ WinRe = $true; RestorePoints = 3; NewestDays = 90 }) $Ctx)[0].Title | Should -BeLike '*90 days*'
        @(Get-ScanRecoveryFindings ([pscustomobject]@{ WinRe = $null; RestorePoints = $null; NewestDays = $null }) $Ctx).Count | Should -Be 0
    }
    It 'processes: risky ones are a problem, the details list users and listeners' {
        $raw = [pscustomobject]@{ TopMem = @([pscustomobject]@{ Name = 'chrome'; MB = 900 }); TopCpu = @([pscustomobject]@{ Name = 'sys'; Seconds = 50 }); Risky = @('dropper')
            Listeners = @([pscustomobject]@{ Name = 'svchost'; Ports = @(135, 445) }) }
        (Get-ScanProcessFindings $raw $Ctx)[0].Title | Should -BeLike '*dropper*'
        $d = (Get-ScanProcessDetails $raw $Ctx) -join "`n"
        $d | Should -Match 'chrome \(900 MB\)'
        $d | Should -Match 'svchost \(port 135, 445\)'
        @(Get-ScanProcessFindings ([pscustomobject]@{ TopMem = @(); TopCpu = @(); Risky = @(); Listeners = @() }) $Ctx).Count | Should -Be 0
    }
    It 'power plan and certificates' {
        @(Get-ScanPowerFindings ([pscustomobject]@{ Plan = 'PowerSaver'; HasBattery = $false }) $Ctx).Count | Should -Be 1
        @(Get-ScanPowerFindings ([pscustomobject]@{ Plan = 'PowerSaver'; HasBattery = $true }) $Ctx).Count | Should -Be 0
        @(Get-ScanPowerFindings ([pscustomobject]@{ Plan = 'Balanced'; HasBattery = $false }) $Ctx).Count | Should -Be 0
        @(Get-ScanCertFindings ([pscustomobject]@{ Expired = 2 }) $Ctx).Count | Should -Be 1
        @(Get-ScanCertFindings ([pscustomobject]@{ Expired = 0 }) $Ctx).Count | Should -Be 0
    }
    It 'the plan holds the new local modules' {
        $names = @(Get-ScanModules ([pscustomobject]@{ Quick = $false; NoNetwork = $true }) | ForEach-Object { $_.Name })
        foreach ($n in 'Update failures', 'Persistence', 'Hardening', 'Boot slowdowns', 'Recovery', 'Processes and ports', 'Power plan', 'Certificates') { $names | Should -Contain $n }
    }
}

Describe 'DeepScan clock, proxy, hardware, backup, temperatures' {
    It 'clock: stopped, disabled and stale sync' {
        @(Get-ScanTimeFindings ([pscustomobject]@{ Running = $true; Disabled = $false; LastSyncDays = 1 }) $Ctx).Count | Should -Be 0
        (Get-ScanTimeFindings ([pscustomobject]@{ Running = $false; Disabled = $true; LastSyncDays = $null }) $Ctx)[0].Title | Should -BeLike '*disabled*'
        (Get-ScanTimeFindings ([pscustomobject]@{ Running = $false; Disabled = $false; LastSyncDays = $null }) $Ctx)[0].Title | Should -BeLike '*not running*'
        (Get-ScanTimeFindings ([pscustomobject]@{ Running = $true; Disabled = $false; LastSyncDays = 30 }) $Ctx)[0].Title | Should -BeLike '*30 days*'
    }
    It 'hosts file: comments and localhost are not entries' {
        $e = @(Get-ScanHostsEntries @('# comment', '127.0.0.1 localhost', '::1 localhost', '', '0.0.0.0 ads.example.com tracker.example.com # block', '10.0.0.5 nas'))
        @($e | ForEach-Object Name) | Should -Be @('ads.example.com', 'tracker.example.com', 'nas')
        @(Get-ScanHostsEntries @()).Count | Should -Be 0
    }
    It 'proxy and hosts: local proxy and redirected Windows names are problems' {
        $f = @(Get-ScanProxyHostsFindings ([pscustomobject]@{ Proxy = $true; Pac = $true; LocalProxy = $true; HostsCount = 3; Suspicious = @('update.microsoft.com') }) $Ctx)
        @($f | Where-Object Level -eq 'PROBLEM').Count | Should -Be 2
        @($f).Count | Should -Be 3
        (Get-ScanProxyHostsFindings ([pscustomobject]@{ Proxy = $true; Pac = $false; LocalProxy = $false; HostsCount = 0; Suspicious = @() }) $Ctx)[0].Level | Should -Be 'HINT'
        @(Get-ScanProxyHostsFindings ([pscustomobject]@{ Proxy = $false; Pac = $false; LocalProxy = $false; HostsCount = 2; Suspicious = @() }) $Ctx).Count | Should -Be 0
        (Get-ScanProxyHostsFindings ([pscustomobject]@{ Proxy = $false; Pac = $false; LocalProxy = $false; HostsCount = 40; Suspicious = @() }) $Ctx)[0].Title | Should -BeLike '*40 entries*'
    }
    It 'defender scan: never, old, recent' {
        (Get-ScanDefenderScanFindings ([pscustomobject]@{ DaysSince = $null; RealTime = $true }) $Ctx)[0].Title | Should -BeLike '*never*'
        (Get-ScanDefenderScanFindings ([pscustomobject]@{ DaysSince = 45; RealTime = $true }) $Ctx)[0].Title | Should -BeLike '*45 days*'
        @(Get-ScanDefenderScanFindings ([pscustomobject]@{ DaysSince = 3; RealTime = $true }) $Ctx).Count | Should -Be 0
    }
    It 'hardware errors: memory test failure and WHEA counts' {
        (Get-ScanHwErrorFindings ([pscustomobject]@{ Whea = 0; MemFail = 1; MemOk = 0 }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        (Get-ScanHwErrorFindings ([pscustomobject]@{ Whea = 2; MemFail = 0; MemOk = 1 }) $Ctx)[0].Level | Should -Be 'HINT'
        (Get-ScanHwErrorFindings ([pscustomobject]@{ Whea = 9; MemFail = 0; MemOk = 0 }) $Ctx)[0].Level | Should -Be 'PROBLEM'
        @(Get-ScanHwErrorFindings ([pscustomobject]@{ Whea = 0; MemFail = 0; MemOk = 2 }) $Ctx).Count | Should -Be 0
    }
    It 'printing and backup: spooler, stuck jobs, failed backups, details line' {
        $raw = [pscustomobject]@{ SpoolerStopped = $true; StuckJobs = 2; FileHistoryRunning = $false; BackupFailures = 3 }
        @(Get-ScanPrintBackupFindings $raw $Ctx).Count | Should -Be 3
        @(Get-ScanPrintBackupFindings ([pscustomobject]@{ SpoolerStopped = $false; StuckJobs = 0; FileHistoryRunning = $true; BackupFailures = 0 }) $Ctx).Count | Should -Be 0
        @(Get-ScanPrintBackupDetails $raw $Ctx)[0] | Should -BeLike '*service stopped*'
    }
    It 'disk temperature: other limits for hard disks and SSDs' {
        @(Get-ScanDiskTempFindings ([pscustomobject]@{ Disks = @([pscustomobject]@{ Name = 'a'; Type = 'SSD'; Celsius = 60 }, [pscustomobject]@{ Name = 'b'; Type = 'HDD'; Celsius = 40 }) }) $Ctx).Count | Should -Be 0
        (Get-ScanDiskTempFindings ([pscustomobject]@{ Disks = @([pscustomobject]@{ Name = 'a'; Type = 'SSD'; Celsius = 75 }, [pscustomobject]@{ Name = 'b'; Type = 'HDD'; Celsius = 56 }) }) $Ctx)[0].Title | Should -BeLike '*2 drive(s)*'
    }
    It 'the plan holds the six new modules' {
        $names = @(Get-ScanModules ([pscustomobject]@{ Quick = $false; NoNetwork = $true }) | ForEach-Object { $_.Name })
        foreach ($n in 'Clock', 'Proxy and hosts', 'Defender scan', 'Hardware errors', 'Printing and backup', 'Disk temperature') { $names | Should -Contain $n }
    }
}

Describe 'DeepScan smart cards' {
    BeforeAll {
        $script:CardList = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/readers-healthy.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        function New-Cards ($Readers, $Down = $false) { [pscustomobject]@{ ServiceDown = $Down; Readers = @($Readers) } }
        function New-Reader ($Name, $Present = $true, $Known = $null) { [pscustomobject]@{ Name = $Name; CardPresent = $Present; Known = $Known } }
        function New-Api ($Readers = @(), $Establish = '0x00000000', $List = '0x00000000') { [pscustomobject]@{ EstablishRc = $Establish; ListReadersRc = $List; Readers = @($Readers) } }
        function New-ApiReader ($Name, $Present, $Rc, $Cards) { [pscustomobject]@{ Name = $Name; CardPresent = $Present; LookupRc = $Rc; KnownCards = $Cards } }
        $script:OnlyCards = @(@{ Name = 'Smart cards'; Reader = 'Read-ScanSmartCards'; Analyser = 'Get-ScanSmartCardFindings'; Details = 'Get-ScanSmartCardDetails' })
    }
    It 'a healthy PC with several readers is quiet, an unclear card too' {
        $CardList.Count | Should -Be 6
        @(Get-ScanSmartCardFindings (New-Cards $CardList) $Ctx).Count | Should -Be 0
        @(Get-ScanSmartCardFindings (New-Cards (New-Reader 'Reader 0')) $Ctx).Count | Should -Be 0
    }
    It 'names the solution for an unknown ELSTER stick, once, next to other known cards' {
        $list = @($CardList | ForEach-Object { New-Reader $_.Name $_.CardPresent $(if ($_.Name -match 'StarSign') { $false } else { $_.Known }) })
        $f = @(Get-ScanSmartCardFindings (New-Cards $list) $Ctx)
        $f.Count | Should -Be 1
        $f[0].Level | Should -Be 'HINT'
        $f[0].Id | Should -Be 'smart-cards.elster-unregistered'
        ($f[0].Actions -join ' ') | Should -Match 'sicherheitsstick\.de'
    }
    It 'reports another unknown card without the ELSTER text, with an id that does not depend on the name' {
        $a = @(Get-ScanSmartCardFindings (New-Cards (New-Reader 'Reader A' $true $false)) $Ctx)
        $b = @(Get-ScanSmartCardFindings (New-Cards (New-Reader 'Reader B' $true $false)) $Ctx)
        $a.Count | Should -Be 1
        ($a[0].Title + $a[0].Actions) | Should -Not -Match 'ELSTER|sicherheitsstick'
        $a[0].Id | Should -Be $b[0].Id
    }
    It 'reports a stopped service' { (Get-ScanSmartCardFindings (New-Cards @() $true) $Ctx)[0].Id | Should -Be 'smart-cards.service' }
    It 'lists every reader in the log' {
        $d = @(Get-ScanSmartCardDetails (New-Cards @((New-Reader 'R1' $false), (New-Reader 'R2'), (New-Reader 'R3' $true $true), (New-Reader 'R4' $true $false))) $Ctx)
        $d | Should -Be @('R1: no card', 'R2: card present, not clear whether Windows knows it', 'R3: card present, known to Windows', 'R4: card present, NOT known to Windows')
    }
    It 'turns the answer of the API into readers and masks serial numbers' {
        Mock Get-ScanCardApi { New-Api @((New-ApiReader 'R (0512345678) 0' $true '0x00000000' 0), (New-ApiReader 'S 1' $true '0x00000000' 1), (New-ApiReader 'T' $false '' 0), (New-ApiReader 'U' $true '0x80100001' 0)) }
        $r = Read-ScanSmartCards $Ctx
        $r.ServiceDown | Should -BeFalse
        $r.Readers[0].Name | Should -Be 'R (<number>) 0'
        $r.Readers[0].Known | Should -BeFalse
        $r.Readers[1].Known | Should -BeTrue
        $r.Readers[2].Known | Should -BeNullOrEmpty
        $null -eq $r.Readers[3].Known | Should -BeTrue
    }
    It 'without a reader the module does not apply (<Case>)' -ForEach @(
        @{ Case = 'API says so'; Establish = '0x00000000'; List = '0x8010002E' }, @{ Case = 'service not started'; Establish = '0x8010001D'; List = '' }
    ) {
        Mock Get-ScanModules { $script:OnlyCards }
        Mock Get-ScanCardApi { New-Api @() $Establish $List }
        Mock Test-ScanCardReaderDevice { $false }
        $r = Invoke-ScanModules $Ctx
        $r.NotApplicable | Should -Be @('Smart cards')
        $r.NotChecked.Count | Should -Be 0
    }
    It 'service stopped with a reader is a finding, a running service that does not answer is not checked' {
        Mock Get-ScanModules { $script:OnlyCards }
        Mock Get-ScanCardApi { New-Api @() '0x8010001D' '' }
        Mock Test-ScanCardReaderDevice { $true }
        Mock Test-ScanCardServiceRunning { $false }
        (Invoke-ScanModules $Ctx).Findings.Count | Should -Be 1
        Mock Test-ScanCardServiceRunning { $true }
        (Invoke-ScanModules $Ctx).NotChecked | Should -Be @('Smart cards')
    }
    It 'an API that cannot be used is not checked' {
        Mock Get-ScanModules { $script:OnlyCards }
        Mock Get-ScanCardApi { $null }
        (Invoke-ScanModules $Ctx).NotChecked | Should -Be @('Smart cards')
    }
    It 'is part of every plan, also -Quick and -NoNetwork' { @(Get-ScanModules $Ctx | ForEach-Object { $_.Name }) | Should -Contain 'Smart cards' }
    It 'never opens a card' { $script:CardApiSource | Should -Not -Match 'SCardConnect|SCardTransmit|SCardStatus' }
}

Describe 'DeepScan smart cards on the real Windows (read-only)' -Skip:($env:OS -ne 'Windows_NT') {
    It 'gets an answer from the API and a usable result' {
        $api = Get-ScanCardApi
        $api | Should -Not -BeNullOrEmpty
        $api.EstablishRc | Should -Match '^0x[0-9A-F]{8}$'
        Write-Host ('  API: {0} / {1}' -f $api.EstablishRc, $api.ListReadersRc)
        { Read-ScanSmartCards $Ctx } | Should -Not -Throw
    }
}

# Needs the smart card service, which Windows only runs while a reader is connected, and a card type to look up.
# Both change the system, so this runs on the throwaway machines of GitHub Actions only.
Describe 'DeepScan smart card lookup on a CI machine' -Skip:($env:OS -ne 'Windows_NT' -or $env:GITHUB_ACTIONS -ne 'true') {
    BeforeAll {
        Add-Type -TypeDefinition $script:CardApiSource
        $script:Key = 'HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\DeepScan test card'
        $null = New-Item -Path $script:Key -Force
        $null = New-ItemProperty -LiteralPath $script:Key -Name 'ATR' -PropertyType Binary -Value ([byte[]](0x3B, 0x02, 0x56, 0x78))
        $null = New-ItemProperty -LiteralPath $script:Key -Name 'ATRMask' -PropertyType Binary -Value ([byte[]](0xFF, 0xFF, 0xFF, 0xFF))
        $null = New-ItemProperty -LiteralPath $script:Key -Name 'Crypto Provider' -Value 'DeepScan test provider'
        Set-Service -Name SCardSvr -StartupType Manual
        Start-Service -Name SCardSvr
    }
    AfterAll { Remove-Item -LiteralPath $script:Key -Force; Stop-Service -Name SCardSvr -Force -ErrorAction SilentlyContinue }
    It 'Windows answers "success" and no card for a type it does not know, and finds a registered one' {
        $n = -1
        $rc = [ScanCardApi]::Lookup([IntPtr]::Zero, [byte[]](0x3B, 0x02, 0x12, 0x34), [ref]$n)
        Write-Host "  unknown card: $rc, $n match(es)"
        $rc | Should -Be '0x00000000'
        $n | Should -Be 0
        $rc = [ScanCardApi]::Lookup([IntPtr]::Zero, [byte[]](0x3B, 0x02, 0x56, 0x78), [ref]$n)
        Write-Host "  registered card: $rc, $n match(es)"
        $rc | Should -Be '0x00000000'
        $n | Should -Be 1
    }
    It 'with the service running and no reader the module does not apply' {
        $api = Get-ScanCardApi
        Write-Host ('  API: {0} / {1}' -f $api.EstablishRc, $api.ListReadersRc)
        (Read-ScanSmartCards $Ctx).NotApplicable | Should -BeTrue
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
