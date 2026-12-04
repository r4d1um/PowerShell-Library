# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-NetWatch.ps1.
# Nothing here touches a real network adapter, router, DNS server or registry: adapters come
# from tests/fixtures/adapters-*.json, the hosts file from tests/fixtures/hosts-*, and ping, DNS,
# the internet test page and the proxy settings from a fake PC (hashtable). DHCP renewal and
# clearing the DNS cache change that fake PC. Windows/admin checks, event log writing and
# notification are mocked in PCWatch.Core.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-NetWatch.ps1"

    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:Ok       = 'Microsoft Connect Test'
    $script:OkDns    = @('131.107.255.255')

    # Adapters as Get-NetAdapterInfo returns them. Windows PowerShell 5.1's ConvertFrom-Json
    # writes a whole array as ONE object to the pipeline, so it is assigned first and enumerated
    # with foreach, never piped on directly.
    function Read-AdapterFixture ([string]$File) {
        $parsed = Get-Content -LiteralPath (Join-Path $script:Fixtures $File) -Raw | ConvertFrom-Json
        @(foreach ($a in @($parsed)) {
            [pscustomobject]@{
                Name        = [string]$a.name
                Description = [string]$a.description
                Guid        = [string]$a.guid
                Kind        = [string]$a.kind
                Status      = [string]$a.status
                Dhcp        = [bool]$a.dhcp
                IPv4        = [string[]]@($a.ipv4)
                Gateways    = [string[]]@($a.gateways)
                StaticDns   = [string[]]@($a.staticDns)
            }
        })
    }

    function Read-HostsFixture ([string]$File) { @(Get-Content -LiteralPath (Join-Path $script:Fixtures $File)) }

    function New-FakeAdapter ([string]$Name = 'Ethernet', [string]$Status = 'Up', [string[]]$IPv4 = @('192.0.2.23'),
                              [string[]]$Gateways = @('192.0.2.1'), [bool]$Dhcp = $true, [string[]]$StaticDns = @()) {
        [pscustomobject]@{ Name = $Name; Description = ''; Guid = "{fake-$Name}"; Kind = 'Ethernet'; Status = $Status
                           Dhcp = $Dhcp; IPv4 = $IPv4; Gateways = $Gateways; StaticDns = $StaticDns }
    }

    function New-Context ([switch]$NoRepair, [string[]]$AllowedDns = @()) {
        $ctx = New-ScriptContext -Repair (-not $NoRepair) -AllowedDns $AllowedDns
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'Adapters' {
    It 'a connected adapter with an address and a router gives no findings' {
        @(Get-AdapterFindings (Read-AdapterFixture 'adapters-healthy.json')).Count | Should -Be 0
    }
    It 'no adapter connected: one finding, plus every disabled adapter' {
        @(Get-AdapterFindings (Read-AdapterFixture 'adapters-offline.json')) | Should -Be @(
            'no network connection - no adapter is connected, check the cable or Wi-Fi',
            'network adapter Wi-Fi (Example Wireless-AC Adapter) is disabled')
    }
    It 'no adapter at all' {
        @(Get-AdapterFindings @()) | Should -Be @('no network adapter found')
    }
    It 'only a 169.254.x.x address: no answer from DHCP' {
        @(Get-AdapterFindings (Read-AdapterFixture 'adapters-apipa.json')) |
            Should -Be @('Ethernet: no address from the router (DHCP) - restart the router or check the cable')
    }
    It 'a fixed address that is not usable, and an address without a router' {
        @(Get-AdapterFindings @(New-FakeAdapter -IPv4 @() -Dhcp $false)) | Should -Be @('Ethernet: no usable IPv4 address')
        @(Get-AdapterFindings @(New-FakeAdapter -Gateways @())) | Should -Be @('Ethernet: no default gateway, the router can not be reached')
    }
    It 'renews only connected DHCP adapters without a usable address' {
        @(Select-DhcpRenewals (Read-AdapterFixture 'adapters-apipa.json') | ForEach-Object { $_.Name }) | Should -Be @('Ethernet')
        @(Select-DhcpRenewals (Read-AdapterFixture 'adapters-healthy.json')).Count | Should -Be 0
        @(Select-DhcpRenewals (Read-AdapterFixture 'adapters-offline.json')).Count | Should -Be 0
        @(Select-DhcpRenewals @(New-FakeAdapter -IPv4 @() -Dhcp $false)).Count     | Should -Be 0
    }
    It 'maps the media type to Ethernet, Wi-Fi or Other' {
        ConvertTo-AdapterKind '802.3'         | Should -Be 'Ethernet'
        ConvertTo-AdapterKind 'Native 802.11' | Should -Be 'Wi-Fi'
        ConvertTo-AdapterKind 'Unspecified'   | Should -Be 'Other'
    }
}

Describe 'DNS servers set by hand' {
    It 'reports them unless every one is allowed' {
        $a = Read-AdapterFixture 'adapters-dns-by-hand.json'
        @(Get-StaticDnsFindings $a) |
            Should -Be @('Ethernet: DNS servers set by hand (198.51.100.53, 198.51.100.54) - check they are wanted')
        @(Get-StaticDnsFindings $a @('198.51.100.53')).Count                  | Should -Be 1
        @(Get-StaticDnsFindings $a @('198.51.100.53,198.51.100.54')).Count    | Should -Be 0
        @(Get-StaticDnsFindings $a @('198.51.100.53', '198.51.100.54')).Count | Should -Be 0
    }
    It 'DNS from DHCP and disconnected adapters give no findings' {
        @(Get-StaticDnsFindings (Read-AdapterFixture 'adapters-healthy.json')).Count | Should -Be 0
        @(Get-StaticDnsFindings @(New-FakeAdapter -Status 'Disconnected' -StaticDns @('198.51.100.53'))).Count | Should -Be 0
    }
    It 'splits address lists on commas, semicolons and spaces' {
        @(ConvertTo-AddressList @('198.51.100.53, 198.51.100.54', '198.51.100.55;198.51.100.56 198.51.100.57', '')) |
            Should -Be @('198.51.100.53', '198.51.100.54', '198.51.100.55', '198.51.100.56', '198.51.100.57')
        @(ConvertTo-AddressList @()).Count | Should -Be 0
    }
}

Describe 'Connection probes' {
    It 'tells a working, a missing and a wrong DNS answer apart' {
        Get-DnsResult $script:OkDns                         | Should -Be 'ok'
        Get-DnsResult @('203.0.113.9', '131.107.255.255')   | Should -Be 'ok'
        Get-DnsResult @()                                   | Should -Be 'fail'
        Get-DnsResult @('203.0.113.9')                      | Should -Be 'wrong'
    }
    It 'tells a working, a missing and a replaced test page apart' {
        Get-WebResult "Microsoft Connect Test`r`n"              | Should -Be 'ok'
        Get-WebResult $null                                     | Should -Be 'fail'
        Get-WebResult '<html><title>Guest Wi-Fi login</title>'  | Should -Be 'wrong'
    }
    It 'all working gives no findings, a router that ignores ping neither' {
        @(Get-ConnectivityFindings @('192.0.2.1') $true 'ok' 'ok').Count  | Should -Be 0
        @(Get-ConnectivityFindings @('192.0.2.1') $false 'ok' 'ok').Count | Should -Be 0
    }
    It 'no internet: names the first thing on the way that fails' {
        @(Get-ConnectivityFindings @('192.0.2.1') $false 'fail' 'fail') |
            Should -Be @('no internet - the router (192.0.2.1) does not answer, check the cable or Wi-Fi and restart the router')
        @(Get-ConnectivityFindings @('192.0.2.1') $true 'fail' 'fail') |
            Should -Be @('no internet - name resolution (DNS) does not work, restart the router or check DNS servers set by hand')
        @(Get-ConnectivityFindings @('192.0.2.1') $true 'ok' 'fail') |
            Should -Be @("no internet - the router answers but the internet does not, check the router's internet connection")
        @(Get-ConnectivityFindings @() $null 'ok' 'fail') |
            Should -Be @("no internet - the router answers but the internet does not, check the router's internet connection")
    }
    It 'a login page and a redirected DNS are reported on their own' {
        @(Get-ConnectivityFindings @('192.0.2.1') $true 'wrong' 'wrong') | Should -Be @(
            'the internet test page returns something else - a login page (hotel, guest Wi-Fi) or a proxy is in the way',
            'DNS gives a wrong address for dns.msftncsi.com - name resolution may be redirected (router or DNS settings changed?)')
    }
}

Describe 'Hosts file and proxy' {
    It 'the hosts file Windows ships has no entries' {
        @(Get-HostsEntries (Read-HostsFixture 'hosts-clean')).Count | Should -Be 0
    }
    It 'reports every redirected name, ignoring localhost and comments' {
        @(Get-HostsFindings (Get-HostsEntries (Read-HostsFixture 'hosts-redirected'))) | Should -Be @(
            'hosts file sends bank.example.com to 203.0.113.7',
            'hosts file sends www.bank.example.com to 203.0.113.7',
            'hosts file sends updates.example.net to 0.0.0.0')
    }
    It 'reports a proxy and a proxy script, not a switched-off proxy' {
        $s = @(
            [pscustomobject]@{ User = 'LAB-PC\ops';   ProxyEnable = 1; ProxyServer = '203.0.113.8:8080'; AutoConfigUrl = '' }
            [pscustomobject]@{ User = 'LAB-PC\guest'; ProxyEnable = 0; ProxyServer = '203.0.113.8:8080'; AutoConfigUrl = 'http://203.0.113.8/proxy.pac' }
            [pscustomobject]@{ User = 'LAB-PC\kid';   ProxyEnable = 0; ProxyServer = '';                 AutoConfigUrl = '' }
        )
        @(Get-ProxyFindings $s) | Should -Be @(
            'user LAB-PC\ops: proxy 203.0.113.8:8080 is set (Internet Options)',
            'user LAB-PC\guest: proxy script http://203.0.113.8/proxy.pac is set (Internet Options)')
        @(Get-ProxyFindings @()).Count | Should -Be 0
    }
}

Describe 'Small helpers' {
    It 'stores the monitor settings in the task arguments, optional ones only when given' {
        Get-TaskArguments 30 '' | Should -Be @('-KeepDays', 30)
        Get-TaskArguments 30 'https://notify.example.invalid/t' $true @('198.51.100.53', '198.51.100.54') | Should -Be @(
            '-KeepDays', 30, '-NoRepair', '-AllowedDnsServers', '198.51.100.53,198.51.100.54', '-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'the DNS list survives the scheduled task command line as one value' {
        ConvertTo-PCWatchArgumentString (Get-TaskArguments 30 '' $false @('198.51.100.53', '198.51.100.54')) |
            Should -Be '-KeepDays 30 -AllowedDnsServers "198.51.100.53,198.51.100.54"'
    }
    It 'keeps at most 25 findings plus a count of the rest' {
        $r = @(Limit-Findings @(1..30 | ForEach-Object { "finding $_" }))
        $r.Count | Should -Be 26
        $r[-1]   | Should -Be '... and 5 more (see the log)'
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'NetWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'NetWatch' } | Should -Not -Throw
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake PC
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake PC)' {
    BeforeEach {
        $script:sys = @{
            Adapters   = Read-AdapterFixture 'adapters-healthy.json'
            PingOk     = $true
            Dns        = $script:OkDns
            Web        = $script:Ok
            Hosts      = 'hosts-clean'
            Proxies    = @()
            RenewFixes = $false        # does a DHCP renewal give the adapter an address?
            ClearFixes = $false        # does clearing the DNS cache make DNS work?
        }
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Test-NetCmdlets       { $true }
        Mock Get-NetAdapterInfo    { $script:sys.Adapters }
        Mock Test-Ping             { $script:sys.PingOk }
        Mock Resolve-HostAddresses { $script:sys.Dns }
        Mock Get-WebProbeContent   { $script:sys.Web }
        Mock Get-HostsFileLines    { Read-HostsFixture $script:sys.Hosts }
        Mock Get-UserProxySettings { $script:sys.Proxies }
        Mock Invoke-DhcpRenew {
            if ($script:sys.RenewFixes) { $script:sys.Adapters = Read-AdapterFixture 'adapters-healthy.json' }
            $true
        }
        Mock Clear-DnsCache { if ($script:sys.ClearFixes) { $script:sys.Dns = $script:OkDns } }
    }

    It 'a healthy PC: all green, mask 0x3F, nothing repaired, no findings' {
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        [long]$ctx.State    | Should -Be 0x3F
        $ctx.Repairs.Count  | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Invoke-DhcpRenew -Times 0 -Exactly
        Should -Invoke Clear-DnsCache   -Times 0 -Exactly
    }

    It 'no DHCP answer, renewal helps: repaired, no findings' {
        $script:sys.Adapters   = Read-AdapterFixture 'adapters-apipa.json'
        $script:sys.RenewFixes = $true
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        @($ctx.Repairs)     | Should -Be @('renewed the DHCP lease of Ethernet, address now 192.0.2.23')
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Invoke-DhcpRenew -Times 1 -Exactly -ParameterFilter { $Guid -eq '{00000000-0000-0000-0000-0000000000E1}' }
    }

    It 'no DHCP answer, renewal does not help: no repair, the finding stays, nothing probed' {
        $script:sys.Adapters = Read-AdapterFixture 'adapters-apipa.json'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('Ethernet: no address from the router (DHCP) - restart the router or check the cable')
        Should -Invoke Invoke-DhcpRenew      -Times 1 -Exactly
        Should -Invoke Test-Ping             -Times 0 -Exactly
        Should -Invoke Get-WebProbeContent   -Times 0 -Exactly
        Should -Invoke Clear-DnsCache        -Times 0 -Exactly
    }

    It 'DNS fails, clearing the cache helps: repaired, no findings' {
        $script:sys.Dns        = @()
        $script:sys.ClearFixes = $true
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        @($ctx.Repairs)     | Should -Be @('cleared the DNS cache - name resolution works again (was: failed)')
        $ctx.Findings.Count | Should -Be 0
    }

    It 'the internet is down behind the router: DNS cache cleared in vain, one finding' {
        $script:sys.Dns = @()
        $script:sys.Web = $null
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('no internet - name resolution (DNS) does not work, restart the router or check DNS servers set by hand')
        Should -Invoke Clear-DnsCache -Times 1 -Exactly
    }

    It 'unplugged and Wi-Fi off: two findings, no repair tried, nothing probed' {
        $script:sys.Adapters = Read-AdapterFixture 'adapters-offline.json'
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'no network connection - no adapter is connected, check the cable or Wi-Fi',
            'network adapter Wi-Fi (Example Wireless-AC Adapter) is disabled')
        Should -Invoke Invoke-DhcpRenew      -Times 0 -Exactly
        Should -Invoke Resolve-HostAddresses -Times 0 -Exactly
    }

    It 'a redirected PC: DNS by hand, wrong DNS answer, login page, hosts file, proxy (exit 0)' {
        $script:sys.Adapters = Read-AdapterFixture 'adapters-dns-by-hand.json'
        $script:sys.Dns      = @('203.0.113.9')
        $script:sys.Web      = '<html><title>Sign in</title></html>'
        $script:sys.Hosts    = 'hosts-redirected'
        $script:sys.Proxies  = @([pscustomobject]@{ User = 'LAB-PC\ops'; ProxyEnable = 1; ProxyServer = '203.0.113.8:8080'; AutoConfigUrl = '' })
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @(
            'Ethernet: DNS servers set by hand (198.51.100.53, 198.51.100.54) - check they are wanted',
            'the internet test page returns something else - a login page (hotel, guest Wi-Fi) or a proxy is in the way',
            'DNS gives a wrong address for dns.msftncsi.com - name resolution may be redirected (router or DNS settings changed?)',
            'hosts file sends bank.example.com to 203.0.113.7',
            'hosts file sends www.bank.example.com to 203.0.113.7',
            'hosts file sends updates.example.net to 0.0.0.0',
            'user LAB-PC\ops: proxy 203.0.113.8:8080 is set (Internet Options)')
        Should -Invoke Clear-DnsCache -Times 1 -Exactly       # a wrong answer is worth one clear too
    }

    It 'allowed DNS servers set by hand are no finding' {
        $script:sys.Adapters = Read-AdapterFixture 'adapters-dns-by-hand.json'
        $ctx  = New-Context -AllowedDns @('198.51.100.53,198.51.100.54')
        $null = Invoke-PCWatchRun $ctx
        $ctx.Findings.Count | Should -Be 0
    }

    It 'with -NoRepair nothing is changed and the problems stay findings (exit 0)' {
        $script:sys.Adapters   = Read-AdapterFixture 'adapters-apipa.json'
        $script:sys.RenewFixes = $true
        $ctx  = New-Context -NoRepair
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('Ethernet: no address from the router (DHCP) - restart the router or check the cable')
        Should -Invoke Invoke-DhcpRenew -Times 0 -Exactly
        Should -Invoke Clear-DnsCache   -Times 0 -Exactly
    }

    It 'a failing repair is no failed run: the findings show the problem (exit 0)' {
        $script:sys.Adapters = Read-AdapterFixture 'adapters-apipa.json'
        Mock Invoke-DhcpRenew { throw 'RPC server unavailable' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        [long]$ctx.State | Should -Be 0x3F
        @($ctx.Findings) | Should -Be @('Ethernet: no address from the router (DHCP) - restart the router or check the cable')
    }

    It 'a source that can not be read is a finding, the others are still checked (exit 0)' {
        Mock Get-NetAdapterInfo    { throw 'CIM not available' }
        Mock Get-HostsFileLines    { throw 'access denied' }
        Mock Get-UserProxySettings { throw 'registry not readable' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @(
            'could not read the network adapters: CIM not available',
            'could not read the hosts file: access denied',
            'could not read the proxy settings: registry not readable')
        # without the adapters the connection is still probed (no router to ask)
        Should -Invoke Get-WebProbeContent -Times 1 -Exactly
        Should -Invoke Test-Ping           -Times 0 -Exactly
    }

    It 'without the network cmdlets: stops in Preflight (exit 10)' {
        Mock Test-NetCmdlets { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Get-NetAdapterInfo -Times 0 -Exactly
    }

    It 'not on Windows: stops in Preflight (exit 10)' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        $script:sys.Hosts = 'hosts-redirected'
        foreach ($run in 1..2) {
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'NetWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Network OK' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script     | Should -Be 'NetWatch'
        $last.version    | Should -Be $script:Version
        @($last.findings).Count | Should -Be 3
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter {
            $Source -eq 'NetWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'every repair is notified, also when the findings stay the same' {
        foreach ($run in 1..2) {
            $script:sys.Adapters   = Read-AdapterFixture 'adapters-apipa.json'
            $script:sys.RenewFixes = $true
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'NetWatch' -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Network OK' -Json
        }
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter { $Id -eq 1001 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 2 -Exactly
    }
}
