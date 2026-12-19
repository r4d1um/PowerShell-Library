# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-NetDoctor.ps1')
    $script:Base = [datetime]'2026-01-10T00:00:00'
    function New-Ev ($Id, $Minutes) { [pscustomobject]@{ Id = $Id; At = $script:Base.AddMinutes($Minutes) } }
    function New-Events ($Boot = @(), $Wlan = @(), $Dhcp = @()) { [pscustomobject]@{ Boot = @($Boot); Wlan = @($Wlan); Dhcp = @($Dhcp) } }
    function New-Outage ($Cause, $Minutes = 5, $Hour = 3, $Ongoing = $false) {
        $from = $script:Base.Date.AddHours($Hour)
        [pscustomobject]@{ From = $from; To = $from.AddMinutes($Minutes); Seconds = $Minutes * 60; Ongoing = $Ongoing; Cause = $Cause }
    }
    function New-Analysis ($Outages = @(), $Dns = 0, $Known = $true, $Any = $true) {
        [pscustomobject]@{ NetworkKnown = $Known; AnyEvents = $Any; Outages = @($Outages); OutageCount = @($Outages).Count; Blips = 0; DnsIncidents = $Dns; DnsIncidentList = @() }
    }
    $script:LiveOk = [pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $true; InternetPing = $true; Dns = $true; Web = $true }
}

Describe 'NetDoctor outages' {
    It 'pairs disconnect and connect into an outage and drops blips' {
        $ev = @((New-Ev 10001 10), (New-Ev 10000 20), (New-Ev 10001 100), (New-Ev 10000 100.2))
        $r = Get-NetOutages $ev $script:Base.AddHours(5)
        $r.Outages.Count | Should -Be 1
        $r.Outages[0].Seconds | Should -Be 600
        $r.Blips | Should -Be 1
    }
    It 'keeps an outage open until now when no connect follows' {
        $r = Get-NetOutages @((New-Ev 10001 10)) $script:Base.AddMinutes(70)
        $r.Outages[0].Ongoing | Should -BeTrue
        $r.Outages[0].Seconds | Should -Be 3600
    }
    It 'needs every connected network gone before an outage starts' {
        $ev = @((New-Ev 10000 0), (New-Ev 10000 1), (New-Ev 10001 10), (New-Ev 10001 30), (New-Ev 10000 40))
        $r = Get-NetOutages $ev $script:Base.AddHours(2)
        $r.Outages.Count | Should -Be 1
        $r.Outages[0].Seconds | Should -Be 600
    }
    It 'ignores a first connect event (state before the window unknown)' {
        (Get-NetOutages @((New-Ev 10000 5)) $script:Base.AddHours(1)).Outages.Count | Should -Be 0
    }
}

Describe 'NetDoctor causes' {
    BeforeAll { $script:O = [pscustomobject]@{ From = $script:Base.AddMinutes(100); To = $script:Base.AddMinutes(110) } }
    It 'blames a restart first' { Get-OutageCause $O (New-Events -Boot @(New-Ev 12 111)) @() | Should -Be 'PcOff' }
    It 'blames sleep' {
        $s = @(Get-NetSleepIntervals @((New-Ev 42 95), (New-Ev 107 105)))
        Get-OutageCause $O (New-Events) $s | Should -Be 'Asleep'
    }
    It 'blames a Wi-Fi drop, then DHCP, else a lost link' {
        Get-OutageCause $O (New-Events -Wlan @(New-Ev 8003 99)) @() | Should -Be 'WifiDropped'
        Get-OutageCause $O (New-Events -Dhcp @(New-Ev 1002 105)) @() | Should -Be 'Dhcp'
        Get-OutageCause $O (New-Events -Wlan @(New-Ev 8003 500)) @() | Should -Be 'LinkLost'
    }
}

Describe 'NetDoctor DNS incidents' {
    It 'finds a cluster of time-outs outside any outage' {
        $d = @(0, 1, 3, 4 | ForEach-Object { New-Ev 1014 (200 + $_) })
        $r = @(Get-DnsIncidents $d @())
        $r.Count | Should -Be 1
        $r[0].Count | Should -Be 4
    }
    It 'ignores small clusters and those explained by an outage' {
        @(Get-DnsIncidents @((New-Ev 1014 1), (New-Ev 1014 2)) @()).Count | Should -Be 0
        $o = @([pscustomobject]@{ From = $script:Base.AddMinutes(0); To = $script:Base.AddMinutes(10) })
        @(Get-DnsIncidents @((New-Ev 1014 11), (New-Ev 1014 12), (New-Ev 1014 13)) $o).Count | Should -Be 0
    }
    It 'splits clusters by gap' {
        $d = @(0, 1, 2, 100, 101, 102 | ForEach-Object { New-Ev 1014 $_ })
        @(Get-DnsIncidents $d @()).Count | Should -Be 2
    }
}

Describe 'NetDoctor live verdict' {
    It 'names the innermost failing layer' {
        (Get-NetLiveVerdict ([pscustomobject]@{ AdapterUp = $false; HasAddress = $false })).Layer | Should -Be 'Adapter'
        (Get-NetLiveVerdict ([pscustomobject]@{ AdapterUp = $true; HasAddress = $false })).Layer | Should -Be 'Address'
        (Get-NetLiveVerdict ([pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $false })).Layer | Should -Be 'Router'
        (Get-NetLiveVerdict ([pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $true; InternetPing = $false })).Layer | Should -Be 'Internet'
        (Get-NetLiveVerdict ([pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $true; InternetPing = $true; Dns = $false })).Layer | Should -Be 'Dns'
        (Get-NetLiveVerdict ([pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $true; InternetPing = $true; Dns = $true; Web = $false })).Layer | Should -Be 'Web'
        (Get-NetLiveVerdict $LiveOk).Level | Should -Be 'OK'
    }
}

Describe 'NetDoctor diagnosis' {
    It 'is healthy when only sleep and restarts cut the connection' {
        $d = @(Get-NetDiagnosis (New-Analysis @((New-Outage 'Asleep'), (New-Outage 'PcOff' 5 4))) $LiveOk)
        Get-NetVerdict $d | Should -Be 'HEALTHY'
    }
    It 'reports repeated Wi-Fi drops as a problem with actions' {
        $d = @(Get-NetDiagnosis (New-Analysis @((New-Outage 'WifiDropped' 5 1), (New-Outage 'WifiDropped' 5 2))) $LiveOk)
        Get-NetVerdict $d | Should -Be 'PROBLEM'
        ($d | Where-Object Title -like '*Wi-Fi*').Actions.Count | Should -BeGreaterThan 0
    }
    It 'spots outages that repeat in the same hour' {
        $d = @(Get-NetDiagnosis (New-Analysis @((New-Outage 'LinkLost' 5 3), (New-Outage 'LinkLost' 5 3), (New-Outage 'LinkLost' 5 3))) $LiveOk)
        ($d | Where-Object Title -like '*began around 03:00*') | Should -Not -BeNullOrEmpty
    }
    It 'warns when the log is unreadable or empty' {
        (Get-NetDiagnosis (New-Analysis @() 0 $false) $null)[0].Level | Should -Be 'HINT'
        (Get-NetDiagnosis (New-Analysis @() 0 $true $false) $null)[0].Level | Should -Be 'HINT'
    }
    It 'turns the verdict to PROBLEM when the connection is down now' {
        $live = [pscustomobject]@{ AdapterUp = $true; HasAddress = $true; GatewayPing = $true; InternetPing = $false; Dns = $false; Web = $null }
        Get-NetVerdict (Get-NetDiagnosis (New-Analysis @((New-Outage 'Asleep'))) $live) | Should -Be 'PROBLEM'
    }
}

Describe 'NetDoctor run' {
    It 'writes the log with outage times and no addresses, and opens the folder' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-NetEvents { [pscustomobject]@{ Network = @((New-Ev 10001 10), (New-Ev 10000 40)); Wlan = @(New-Ev 8003 9); Dhcp = @(); Dns = @(); Sleep = @(); Boot = @() } }
        Mock Get-NetLive { $script:LiveOk }
        Mock Open-ReportFolder { $script:Opened = $Path }
        $script:Opened = $null
        Invoke-NetDoctor 3 $TestDrive $false $false
        $log = @(Get-ChildItem -LiteralPath $TestDrive -Filter 'NetDoctor-*.log')
        $log.Count | Should -Be 1
        $text = Get-Content -LiteralPath $log[0].FullName -Raw
        $text | Should -Match 'Wi-Fi connection dropped'
        $text | Should -Not -Match '\d+\.\d+\.\d+\.\d+'
        $script:Opened | Should -Be $log[0].FullName
        $script:DoctorExit | Should -Be 40
    }
    It 'with -NoLog writes no file, opens nothing and puts CauseText into the JSON' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-NetEvents { [pscustomobject]@{ Network = @((New-Ev 10001 10), (New-Ev 10000 40)); Wlan = @(New-Ev 8003 9); Dhcp = @(); Dns = @(); Sleep = @(); Boot = @() } }
        Mock Get-NetLive { $script:LiveOk }
        Mock Open-ReportFolder { throw 'must not open' }
        $dir = Join-Path $TestDrive 'nolog'
        $json = (Invoke-NetDoctor 3 $dir $true $false $false $false $true | Out-String) | ConvertFrom-Json
        Test-Path -LiteralPath $dir | Should -BeFalse
        $json.Outages[0].CauseText | Should -Be 'Wi-Fi connection dropped'
        $json.Log | Should -BeNullOrEmpty
    }
    It 'with -NoLog and no -Json the console still shows the diagnosis, and no file or Explorer call happens' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-NetEvents { [pscustomobject]@{ Network = @((New-Ev 10001 10), (New-Ev 10000 40)); Wlan = @(New-Ev 8003 9); Dhcp = @(); Dns = @(); Sleep = @(); Boot = @() } }
        Mock Get-NetLive { $script:LiveOk }
        Mock Open-ReportFolder { throw 'must not open' }
        $dir = Join-Path $TestDrive 'nolog-text'
        $text = (Invoke-NetDoctor 3 $dir $false $false $false $false $true 6>&1 | Out-String)
        $text | Should -Match 'NET DOCTOR'
        $text | Should -Match 'Wi-Fi connection dropped'
        $text | Should -Match 'Live test'
        $text | Should -Not -Match 'Log:'
        Test-Path -LiteralPath $dir | Should -BeFalse
        Should -Invoke Open-ReportFolder -Times 0 -Exactly
        $script:DoctorExit | Should -Be 40
    }
    It 'with -Json -NoLog the output is one valid JSON object with Log null' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-NetEvents { [pscustomobject]@{ Network = @((New-Ev 10001 10), (New-Ev 10000 40)); Wlan = @(New-Ev 8003 9); Dhcp = @(); Dns = @(); Sleep = @(); Boot = @() } }
        Mock Get-NetLive { $script:LiveOk }
        $out = (Invoke-NetDoctor 3 (Join-Path $TestDrive 'nolog-json') $true $false $false $false $true 6>&1 | Out-String)
        $parsed = $out | ConvertFrom-Json
        $parsed.Log | Should -BeNullOrEmpty
        $parsed.PSObject.Properties.Name | Should -Contain 'Log'
        $parsed.Diagnosis.Count | Should -BeGreaterThan 0
    }
    It 'writes nothing with -PreflightOnly' {
        Mock Test-PCWatchWindows { $true }
        $dir = Join-Path $TestDrive 'pre'
        Invoke-NetDoctor 3 $dir $false $true
        Test-Path -LiteralPath $dir | Should -BeFalse
        $script:DoctorExit | Should -Be 0
    }
    It 'stops with exit 10 off Windows' {
        Mock Test-PCWatchWindows { $false }
        Invoke-NetDoctor 3 $TestDrive $false $false
        $script:DoctorExit | Should -Be 10
    }
}
