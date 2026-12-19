# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-BrowserWatch.ps1.
# Nothing here reads a real browser: the user folders are the fake Chrome and Edge profiles in
# tests/fixtures (made-up users "ops" and "guest"), copied to $TestDrive when a test changes them.
# Policies, Windows/admin checks, event log and notification are mocked.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-BrowserWatch.ps1"

    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:Coupon   = 'ponmlkjihgfedcbaponmlkjihgfedcba'
    $script:Toolbar  = 'gggggggggggggggggggggggggggggggg'

    # The fake users as Get-UserProfileDirs returns them.
    function Get-FakeUsers ([string]$PC) {
        foreach ($u in 'ops', 'guest') { [pscustomobject]@{ User = $u; Path = Join-Path (Join-Path $PC 'Users') $u } }
    }

    # A private copy of the fixtures that a test may change.
    function New-FakePC {
        $dir = Join-Path $TestDrive ('pc-' + [guid]::NewGuid().ToString('N'))
        Copy-Item -LiteralPath $script:Fixtures -Destination $dir -Recurse
        $dir
    }

    function Get-ProfileFile ([string]$PC, [string]$User, [string]$Browser, [string]$ProfileName = 'Default', [string]$File = 'Preferences') {
        $parts = @('Users', $User, 'AppData', 'Local')
        $parts += if ($Browser -eq 'Chrome') { @('Google', 'Chrome') } else { @('Microsoft', 'Edge') }
        $parts += @('User Data', $ProfileName, $File)
        $p = $PC
        foreach ($x in $parts) { $p = Join-Path $p $x }
        $p
    }

    function Set-FileText ([string]$Path, [string]$Old, [string]$New) {
        $text = [IO.File]::ReadAllText($Path)
        if (-not $text.Contains($Old)) { throw "text not found in ${Path}: $Old" }
        [IO.File]::WriteAllText($Path, $text.Replace($Old, $New))
    }

    function Find-Item ([object[]]$Items, [string]$Scope, [string]$Kind, [string]$NameLike = '*') {
        @($Items | Where-Object { $_.Scope -eq $Scope -and $_.Kind -eq $Kind -and $_.Name -like $NameLike })
    }

    function New-TestItem ([string]$Kind, [string]$Scope, [string]$Name, [string]$Value, [bool]$Suspicious = $false) {
        New-InventoryItem $Kind $Scope $Name $Value $Suspicious
    }
}

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
Describe 'Browser JSON' {
    It 'reads keys that differ only in case, as Chromium writes them' {
        $o = ConvertFrom-BrowserJson '{ "Accept": 1, "accept": 2, "n": { "x": [ "a", "b" ] } }'
        Get-JsonNode $o @('Accept') | Should -Be 1
        Get-JsonNode $o @('accept') | Should -Be 2
        @(Get-JsonNode $o @('n', 'x')) | Should -Be @('a', 'b')
    }
    It 'returns nothing for a missing key or a path through a non-object' {
        $o = ConvertFrom-BrowserJson '{ "a": 1 }'
        Get-JsonNode $o @('missing')  | Should -BeNullOrEmpty
        Get-JsonNode $o @('a', 'b')   | Should -BeNullOrEmpty
        Get-JsonNode $null @('a')     | Should -BeNullOrEmpty
    }
    It 'turns content-setting patterns into site names' {
        ConvertTo-SiteName 'https://news.example.com:443,*' | Should -Be 'https://news.example.com'
        ConvertTo-SiteName 'http://old.example.com:80,*'    | Should -Be 'http://old.example.com'
        ConvertTo-SiteName 'https://lab.example.com:8443,*' | Should -Be 'https://lab.example.com:8443'
    }
}

Describe 'Get-BrowserProfiles' {
    It 'finds Default and "Profile N" folders with Preferences, per user and browser' {
        $p = Get-BrowserProfiles (Get-FakeUsers $script:Fixtures)
        @($p | ForEach-Object { $_.Scope }) | Should -Be @('Chrome ops/Default', 'Chrome ops/Profile 2', 'Edge ops/Default', 'Edge guest/Default')
    }
    It 'ignores the guest and system profiles' {
        $p = Get-BrowserProfiles (Get-FakeUsers $script:Fixtures)
        @($p | Where-Object { $_.Profile -in 'Guest Profile', 'System Profile' }).Count | Should -Be 0
    }
    It 'returns nothing for a user without browsers' {
        @(Get-BrowserProfiles @([pscustomobject]@{ User = 'empty'; Path = $TestDrive })).Count | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
# Inventory from the fake profiles
# ---------------------------------------------------------------------------
Describe 'Get-BrowserInventory' {
    BeforeAll {
        Mock Get-UserProfileDirs { Get-FakeUsers $script:Fixtures }
        Mock Get-BrowserPolicyValues { @() }
        $script:inv = Get-BrowserInventory
    }

    It 'reads every profile' {
        $script:inv.Unreadable.Count | Should -Be 0
        @($script:inv.Items | ForEach-Object { $_.Scope } | Sort-Object -Unique) |
            Should -Be @('Chrome ops/Default', 'Chrome ops/Profile 2', 'Edge guest/Default', 'Edge ops/Default')
    }
    It 'lists store extensions as harmless and leaves out built-in components' {
        $e = @(Find-Item $script:inv.Items 'Chrome ops/Default' 'extension' 'Password Helper *')
        $e.Count         | Should -Be 1
        $e[0].Value      | Should -Be 'enabled, from the store'
        $e[0].Suspicious | Should -BeFalse
        @(Find-Item $script:inv.Items 'Chrome ops/Default' 'extension' 'Built-in Viewer*').Count | Should -Be 0
        (Find-Item $script:inv.Items 'Chrome ops/Default' 'extension' 'Old Notes *')[0].Value | Should -Be 'disabled, from the store'
    }
    It 'takes an extension from Secure Preferences and its name from the newest manifest and locale' {
        $e = @(Find-Item $script:inv.Items 'Chrome ops/Default' 'extension' "*($($script:Coupon))")
        $e.Count         | Should -Be 1
        $e[0].Name       | Should -Be "Coupon Finder Pro ($($script:Coupon))"
        $e[0].Value      | Should -Be 'enabled, installed by other software'
        $e[0].Suspicious | Should -BeTrue
    }
    It 'reads enabled/disabled from disable_reasons when there is no state' {
        (Find-Item $script:inv.Items 'Edge ops/Default'   'extension' 'Reader Mode Plus *')[0].Value | Should -Be 'enabled, installed by a user'
        (Find-Item $script:inv.Items 'Edge guest/Default' 'extension' 'Shopping Buddy *')[0].Value   | Should -Be 'disabled, installed by a user'
    }
    It 'lists only sites that are allowed to send notifications' {
        @(Find-Item $script:inv.Items 'Chrome ops/Default' 'notification' | ForEach-Object { $_.Name }) | Should -Be @('https://news.example.com')
        @(Find-Item $script:inv.Items 'Edge guest/Default' 'notification' | ForEach-Object { $_.Name }) | Should -Be @('https://prize-winner.example')
    }
    It 'reads homepage, startup pages and search engine' {
        (Find-Item $script:inv.Items 'Chrome ops/Default' 'homepage')[0].Value | Should -Be 'https://start.example.org/'
        (Find-Item $script:inv.Items 'Chrome ops/Default' 'startup')[0].Value  | Should -Be 'open pages: https://start.example.org/, https://mail.example.org/'
        (Find-Item $script:inv.Items 'Chrome ops/Default' 'search')[0].Value   | Should -Be 'Example Search (https://search.example.org/?q={searchTerms})'
        (Find-Item $script:inv.Items 'Chrome ops/Profile 2' 'homepage')[0].Value | Should -Be 'new tab page'
        (Find-Item $script:inv.Items 'Chrome ops/Profile 2' 'startup')[0].Value  | Should -Be 'restore last session'
        (Find-Item $script:inv.Items 'Edge ops/Default' 'homepage')[0].Value     | Should -Be 'default'
        (Find-Item $script:inv.Items 'Edge ops/Default' 'search')[0].Value       | Should -Be 'default'
    }
    It 'lists a profile it can not read as unreadable and still reads the others' {
        $script:brokenPC = New-FakePC
        [IO.File]::WriteAllText((Get-ProfileFile $script:brokenPC 'guest' 'Edge'), '{ broken')
        Mock Get-UserProfileDirs { Get-FakeUsers $script:brokenPC }
        $inv = Get-BrowserInventory
        @($inv.Unreadable.Keys) | Should -Be @('Edge guest/Default')
        @(Find-Item $inv.Items 'Chrome ops/Default' 'extension').Count | Should -Be 3
    }
    It 'turns machine policies into suspicious items' {
        Mock Get-BrowserPolicyValues { @([pscustomobject]@{ Browser = 'Chrome'; Name = 'ExtensionInstallForcelist\1'; Value = "$($script:Toolbar);https://update.example.invalid" }) }
        $p = @((Get-BrowserInventory).Items | Where-Object Kind -eq 'policy')
        $p.Count         | Should -Be 1
        $p[0].Scope      | Should -Be 'machine policy'
        $p[0].Name       | Should -Be 'Chrome: ExtensionInstallForcelist\1'
        $p[0].Suspicious | Should -BeTrue
    }
}

# ---------------------------------------------------------------------------
# Pure logic: findings
# ---------------------------------------------------------------------------
Describe 'Get-BaselineToSave' {
    It 'adds the old items of unreadable profiles to the current inventory' {
        $old = @((New-TestItem 'extension' 'Chrome a/Default' 'Old (x)' 'enabled'), (New-TestItem 'extension' 'Chrome b/Default' 'Gone (y)' 'enabled'), (New-TestItem 'extension' 'Chrome c/Default' 'Locked (z)' 'enabled'))
        $cur = @((New-TestItem 'extension' 'Chrome a/Default' 'New (n)' 'enabled'))
        $r = @(Get-BaselineToSave $old $cur @('Chrome c/Default'))
        @($r | ForEach-Object { $_.Name }) | Should -Be @('New (n)', 'Locked (z)')
        @(Get-BaselineToSave $old $cur @()).Count | Should -Be 1
        @(Get-BaselineToSave @() $cur @('Chrome c/Default')).Count | Should -Be 1
    }
}

Describe 'Get-InventoryFindings' {
    BeforeAll {
        $script:base = @(
            (New-TestItem 'extension' 'Chrome ops/Default' 'Password Helper (a)' 'enabled, from the store')
            (New-TestItem 'homepage' 'Chrome ops/Default' 'homepage' 'https://start.example.org/')
            (New-TestItem 'notification' 'Chrome ops/Default' 'https://news.example.com' 'allowed' $true)
            (New-TestItem 'homepage' 'Edge ops/Default' 'homepage' 'default')
        )
    }

    It 'on the first run: a summary plus everything suspicious' {
        $f = @(Get-InventoryFindings -Current $script:base -FirstRun)
        $f | Should -Be @(
            'baseline created: 2 browser profile(s), 1 extension(s), 1 notification permission(s), 0 browser policy value(s)'
            'found notification permission in Chrome ops/Default: https://news.example.com')
    }
    It 'reports nothing when nothing changed' {
        @(Get-InventoryFindings -Baseline $script:base -Current $script:base).Count | Should -Be 0
    }
    It 'reports new, changed and removed items' {
        $cur = @(
            (New-TestItem 'extension' 'Chrome ops/Default' 'Password Helper (a)' 'disabled, from the store')
            (New-TestItem 'extension' 'Chrome ops/Default' 'Search Toolbar (g)' 'enabled, installed by other software' $true)
            (New-TestItem 'homepage' 'Chrome ops/Default' 'homepage' 'https://hijack.example.net/')
            (New-TestItem 'homepage' 'Edge ops/Default' 'homepage' 'default')
        )
        @(Get-InventoryFindings -Baseline $script:base -Current $cur) | Should -Be @(
            'extension changed in Chrome ops/Default: Password Helper (a): enabled, from the store -> disabled, from the store'
            'new extension in Chrome ops/Default: Search Toolbar (g) [enabled, installed by other software]'
            'homepage changed in Chrome ops/Default: https://start.example.org/ -> https://hijack.example.net/'
            'removed notification permission in Chrome ops/Default: https://news.example.com')
    }
    It 'a new profile is one finding plus its suspicious items, a gone profile one finding' {
        $cur = @($script:base | Where-Object Scope -ne 'Edge ops/Default') + @(
            (New-TestItem 'homepage' 'Edge guest/Default' 'homepage' 'default')
            (New-TestItem 'notification' 'Edge guest/Default' 'https://prize-winner.example' 'allowed' $true))
        @(Get-InventoryFindings -Baseline $script:base -Current $cur) | Should -Be @(
            'new browser profile: Edge guest/Default'
            'new notification permission in Edge guest/Default: https://prize-winner.example'
            'browser profile gone: Edge ops/Default')
    }
    It 'skips a profile that could not be read instead of reporting it as gone' {
        $cur = @($script:base | Where-Object Scope -ne 'Edge ops/Default')
        @(Get-InventoryFindings -Baseline $script:base -Current $cur -Unreadable 'Edge ops/Default').Count | Should -Be 0
    }
    It 'compares machine policies even when the baseline had none' {
        $cur = @($script:base) + @(New-TestItem 'policy' 'machine policy' 'Edge: HomepageLocation' 'https://hijack.example.net/' $true)
        @(Get-InventoryFindings -Baseline $script:base -Current $cur) |
            Should -Be @('new browser policy in machine policy: Edge: HomepageLocation [https://hijack.example.net/]')
    }
    It 'reports a reset homepage' {
        $cur = @($script:base | Where-Object Kind -ne 'homepage') + @(New-TestItem 'homepage' 'Edge ops/Default' 'homepage' 'default')
        @(Get-InventoryFindings -Baseline $script:base -Current $cur) |
            Should -Be @('homepage reset in Chrome ops/Default (was https://start.example.org/)')
    }
    It 'keeps at most 25 findings plus a count of the rest' {
        $f = @(Limit-Findings @(1..30 | ForEach-Object { "finding $_" }))
        $f.Count | Should -Be 26
        $f[-1]   | Should -Be '... and 5 more (see the log)'
        @(Limit-Findings @('a', 'b')) | Should -Be @('a', 'b')
    }
}

Describe 'Small helpers' {
    It 'stores the monitor settings in the task arguments, the notify URL only when given' {
        Get-TaskArguments 30 '' | Should -Be @('-KeepDays', 30)
        @(Get-TaskArguments 30 'https://notify.example.invalid/t')[-2..-1] | Should -Be @('-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'BrowserWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'BrowserWatch' } | Should -Not -Throw
    }
    It 'saves and reads the baseline unchanged' {
        $path  = Join-Path $TestDrive 'roundtrip.json'
        $items = @((New-TestItem 'search' 'Chrome ops/Default' 'search' 'Example Search (https://search.example.org/?q={searchTerms})'),
                   (New-TestItem 'notification' 'Edge guest/Default' 'https://prize-winner.example' 'allowed' $true))
        Save-Baseline -Path $path -Items $items
        $back = Read-Baseline $path
        @($back.Items | ForEach-Object { "$($_.Key)=$($_.Value)/$($_.Suspicious)" }) | Should -Be @(
            'notification|Edge guest/Default|https://prize-winner.example=allowed/True'
            'search|Chrome ops/Default|search=Example Search (https://search.example.org/?q={searchTerms})/False')
        "$path.tmp" | Should -Not -Exist
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against the fake profiles
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake profiles)' {
    BeforeEach {
        $script:pc   = New-FakePC
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))
        $script:baselineFile = Join-Path $script:data 'baseline.json'

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Get-UserProfileDirs { Get-FakeUsers $script:pc }
        Mock Get-BrowserPolicyValues { @() }
    }
    BeforeAll {
        function Invoke-Once ([bool]$Accept = $false) {
            $ctx = New-ScriptContext -Data $script:data -Accept $Accept
            $ctx.Json = $true
            $null = Invoke-PCWatchRun $ctx
            $ctx
        }
        function Add-Toolbar {
            Set-FileText (Get-ProfileFile $script:pc 'guest' 'Edge') '"settings": {' (
                '"settings": { "' + $script:Toolbar + '": { "location": 2, "state": 1, "manifest": { "name": "Search Toolbar", "version": "1.0" } },')
        }
    }

    It 'the first run creates the baseline and reports a summary plus the suspicious items (exit 0)' {
        $ctx = Invoke-Once
        $ctx.ExitCode | Should -Be 0
        $script:baselineFile | Should -Exist
        @($ctx.Findings) | Should -Be @(
            'baseline created: 4 browser profile(s), 5 extension(s), 2 notification permission(s), 0 browser policy value(s)'
            "found extension in Chrome ops/Default: Coupon Finder Pro ($($script:Coupon)) [enabled, installed by other software]"
            'found notification permission in Chrome ops/Default: https://news.example.com'
            'found notification permission in Edge guest/Default: https://prize-winner.example')
    }

    It 'an unchanged PC gives no findings' {
        $null = Invoke-Once
        $ctx  = Invoke-Once
        $ctx.ExitCode       | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
    }

    It 'a new extension is reported on every run until it is accepted, and the baseline stays as it was' {
        $null = Invoke-Once
        $before = [IO.File]::ReadAllText($script:baselineFile)
        Add-Toolbar
        $expected = "new extension in Edge guest/Default: Search Toolbar ($($script:Toolbar)) [enabled, installed by other software]"
        @((Invoke-Once).Findings) | Should -Be @($expected)
        @((Invoke-Once).Findings) | Should -Be @($expected)
        [IO.File]::ReadAllText($script:baselineFile) | Should -Be $before

        $ctx = Invoke-Once -Accept $true
        $ctx.ExitCode       | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
        (Invoke-Once).Findings.Count | Should -Be 0
        "$($script:baselineFile).bak" | Should -Not -Exist
    }

    It 'a changed homepage is reported' {
        $null = Invoke-Once
        Set-FileText (Get-ProfileFile $script:pc 'ops' 'Chrome') '"homepage": "https://start.example.org/"' '"homepage": "https://hijack.example.net/"'
        @((Invoke-Once).Findings) | Should -Be @('homepage changed in Chrome ops/Default: https://start.example.org/ -> https://hijack.example.net/')
    }

    It 'an unreadable profile is reported, not taken for removed' {
        $null = Invoke-Once
        [IO.File]::WriteAllText((Get-ProfileFile $script:pc 'guest' 'Edge'), '{ broken')
        $f = @((Invoke-Once).Findings)
        $f.Count | Should -Be 1
        $f[0]    | Should -BeLike 'could not read Edge guest/Default: *'
    }

    It '-AcceptCurrent keeps the baseline of an unreadable profile, so a later change in it is still seen' {
        $null = Invoke-Once
        $guest = Get-ProfileFile $script:pc 'guest' 'Edge'
        $orig  = [IO.File]::ReadAllText($guest)
        Set-FileText (Get-ProfileFile $script:pc 'ops' 'Chrome') '"homepage": "https://start.example.org/"' '"homepage": "https://new.example.org/"'
        [IO.File]::WriteAllText($guest, '{ broken')

        $ctx = Invoke-Once -Accept $true
        $ctx.ExitCode | Should -Be 0
        @($ctx.Findings).Count | Should -Be 1
        @($ctx.Findings)[0] | Should -BeLike 'could not read Edge guest/Default: *'
        (Read-Baseline $script:baselineFile).Items | Where-Object { $_.Scope -eq 'Edge guest/Default' } | Should -Not -BeNullOrEmpty
        ((Read-Baseline $script:baselineFile).Items | Where-Object { $_.Name -eq 'homepage' -and $_.Scope -eq 'Chrome ops/Default' }).Value | Should -Be 'https://new.example.org/'

        [IO.File]::WriteAllText($guest, $orig)       # readable again, nothing changed: quiet
        (Invoke-Once).Findings.Count | Should -Be 0
        Add-Toolbar                                  # now a change in the formerly unreadable profile
        @((Invoke-Once).Findings) | Should -Be @("new extension in Edge guest/Default: Search Toolbar ($($script:Toolbar)) [enabled, installed by other software]")
    }

    It 'a profile that is gone is not carried into the accepted baseline' {
        $null = Invoke-Once
        Remove-Item -LiteralPath (Split-Path -Parent (Get-ProfileFile $script:pc 'guest' 'Edge')) -Recurse -Force
        $ctx = Invoke-Once -Accept $true
        $ctx.ExitCode | Should -Be 0
        (Read-Baseline $script:baselineFile).Items | Where-Object { $_.Scope -eq 'Edge guest/Default' } | Should -BeNullOrEmpty
    }

    It 'when saving the accepted baseline fails, the old baseline is restored (exit 30, rollback)' {
        $null = Invoke-Once
        $before = [IO.File]::ReadAllText($script:baselineFile)
        Add-Toolbar
        Mock Save-Baseline { [IO.File]::WriteAllText($Path, 'half'); throw 'disk full' }
        $ctx = Invoke-Once -Accept $true
        $ctx.ExitCode                  | Should -Be 30
        $ctx.Rollback['BaselineSaved'] | Should -Be 'UNDONE'
        [IO.File]::ReadAllText($script:baselineFile) | Should -Be $before
        "$($script:baselineFile).bak" | Should -Not -Exist
    }

    It 'when the first baseline can not be saved, nothing is left behind (exit 30)' {
        Mock Save-Baseline { throw 'disk full' }
        $ctx = Invoke-Once
        $ctx.ExitCode        | Should -Be 30
        $script:baselineFile | Should -Not -Exist
    }

    It 'not on Windows: stops in Preflight (exit 10) and writes nothing' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        (Invoke-Once).ExitCode | Should -Be 10
        $script:data | Should -Not -Exist
    }

    It 'no browser profile is only a warning' {
        Mock Get-UserProfileDirs { @() }
        $ctx = Invoke-Once
        $ctx.ExitCode | Should -Be 0
        $ctx.Findings[0] | Should -Be 'baseline created: 0 browser profile(s), 0 extension(s), 0 notification permission(s), 0 browser policy value(s)'
    }

    It '-WhatIf writes no baseline' {
        $ctx = New-ScriptContext -Data $script:data
        $ctx.Json = $true
        $null = Invoke-PCWatchRun $ctx -WhatIf
        $script:baselineFile | Should -Not -Exist
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        $url = 'https://notify.example.invalid/topic'
        foreach ($i in 1..3) {
            if ($i -eq 2) { Add-Toolbar }
            $ctx = New-ScriptContext -Data $script:data
            $null = Invoke-PCWatchScript -Context $ctx -Name 'BrowserWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl $url -OkText 'Browsers unchanged' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script     | Should -Be 'BrowserWatch'
        @($last.findings) | Should -Be @("new extension in Edge guest/Default: Search Toolbar ($($script:Toolbar)) [enabled, installed by other software]")
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 3 -Exactly -ParameterFilter {
            $Source -eq 'BrowserWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 2 -Exactly
    }
}
