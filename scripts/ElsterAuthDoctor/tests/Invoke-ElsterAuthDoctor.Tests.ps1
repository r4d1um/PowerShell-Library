# SPDX-License-Identifier: MIT
BeforeDiscovery { $script:OnWindows = $env:OS -eq 'Windows_NT' }

BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-ElsterAuthDoctor.ps1')
    $script:Pcs = & (Join-Path $PSScriptRoot 'fixtures/sample-pcs.ps1')
    $script:SampleLog = Join-Path $PSScriptRoot 'fixtures/elster-authenticator.log'
    # everything in the sample log that must never come out again
    $script:Private = @('mara', 'muster', 'LAB-PC01', 'office.example', 'geheim', 'ge,heim', 'proxy01', '1012345678', '0A1B2C3D', '4F3A2B1C', '3B D2',
        '2893081508152', '93/815', '12 345 678', 'DE02', '23125', '192.168', 'fe80', '987654', 'abc123', 'nas.')
    function Get-Rows ($Pc, $Area) { @(Get-ElsterInstallRows $script:Pcs[$Pc] | Where-Object Area -eq $Area) }
}

Describe 'ElsterAuthDoctor paths' {
    It 'takes the program out of a command line' {
        Get-ElsterCommandPath '"C:\Program Files\ElsterAuthenticator\uninstall.exe" -q' | Should -Be 'C:\Program Files\ElsterAuthenticator\uninstall.exe'
        Get-ElsterCommandPath 'C:\Program Files\A\ElsterAuthenticator.exe -min' | Should -Be 'C:\Program Files\A\ElsterAuthenticator.exe'
    }
    It 'finds the folder of an entry, with and without InstallLocation' {
        Get-ElsterEntryFolder ([pscustomobject]@{ InstallLocation = '"C:\E\"'; UninstallString = '' }) | Should -Be 'C:\E'
        Get-ElsterEntryFolder ([pscustomobject]@{ InstallLocation = ''; UninstallString = '"C:\E\uninstall.exe"' }) | Should -Be 'C:\E'
        Get-ElsterEntryFolder ([pscustomobject]@{ InstallLocation = ''; UninstallString = '' }) | Should -Be ''
    }
}

Describe 'ElsterAuthDoctor installation' {
    It 'finds nothing to complain about on a clean PC' {
        $rows = @(Get-ElsterInstallRows $Pcs.Clean)
        @($rows | Where-Object Level -ne 'OK').Count | Should -Be 0
        Get-ElsterVerdict $rows $false | Should -Be 'CLEAN'
    }
    It 'reports every fault of the messy PC' {
        (Get-Rows Messy 'Installation')[0].Text | Should -BeLike 'Installed 2 times*'
        @(Get-Rows Messy 'Files' | Where-Object Level -eq 'PROBLEM').Count | Should -Be 1
        @(Get-Rows Messy 'Leftovers').Count | Should -Be 2
        (Get-Rows Messy 'Running')[0].Level | Should -Be 'PROBLEM'
        (Get-Rows Messy 'Port')[0].Text | Should -Be 'Port 24848 is taken by OtherProgram.'
        (Get-Rows Messy 'Smart card')[0].Level | Should -Be 'PROBLEM'
        (Get-Rows Messy 'Windows')[0].Level | Should -Be 'HINT'
    }
    It 'tells a missing program from a half-removed one' {
        @(Get-Rows Missing 'Leftovers')[0].Level | Should -Be 'OK'
        @(Get-Rows HalfRemoved 'Leftovers' | Where-Object Level -eq 'HINT').Count | Should -Be 2
        (Get-Rows HalfRemoved 'Installation')[0].Text | Should -BeLike '*not installed*'
    }
    It 'rates the signature' -ForEach @(
        @{ Status = 'Valid'; Level = 'OK' }, @{ Status = 'HashMismatch'; Level = 'PROBLEM' }, @{ Status = 'NotSigned'; Level = 'HINT' }, @{ Status = 'UnknownError'; Level = 'HINT' }
    ) {
        $pc = & (Join-Path $PSScriptRoot 'fixtures/sample-pcs.ps1')
        $pc.Clean.Folders[0].Signature = $Status
        @(Get-ElsterInstallRows $pc.Clean | Where-Object Area -eq 'Signature')[0].Level | Should -Be $Level
    }
    It 'reports a missing program file as a problem, a missing uninstaller as a hint' {
        $pc = & (Join-Path $PSScriptRoot 'fixtures/sample-pcs.ps1')
        $pc.Clean.Folders[0].Uninstaller = $false
        @(Get-ElsterInstallRows $pc.Clean | Where-Object Area -eq 'Files')[0].Level | Should -Be 'HINT'
        $pc.Clean.Folders[0].Exe = $false
        @(Get-ElsterInstallRows $pc.Clean | Where-Object Area -eq 'Files')[0].Level | Should -Be 'PROBLEM'
    }
    It 'reports a running program that listens nowhere, but only informs on a server' {
        $pc = & (Join-Path $PSScriptRoot 'fixtures/sample-pcs.ps1')
        $pc.Clean.PortOwner = $null
        @(Get-ElsterInstallRows $pc.Clean | Where-Object Area -eq 'Port')[0].Level | Should -Be 'HINT'
        $pc.Clean.Os = [pscustomobject]@{ Build = 20348; Server = $true }
        @(Get-ElsterInstallRows $pc.Clean | Where-Object Area -eq 'Port')[0].Level | Should -Be 'INFO'
    }
    It 'does not call a stopped smart card service a fault (Windows starts it on demand)' {
        $pc = & (Join-Path $PSScriptRoot 'fixtures/sample-pcs.ps1')
        $pc.Clean.CardService = [pscustomobject]@{ Running = $false; Disabled = $false }
        @(Get-ElsterInstallRows $pc.Clean | Where-Object Area -eq 'Smart card')[0].Level | Should -Be 'INFO'
    }
}

Describe 'ElsterAuthDoctor program log' {
    It 'counts only the window and names the causes' {
        $text = "2026-01-01 08:00:00 ERROR old`n2026-01-10 08:00:00 WARN a`n2026-01-10 08:00:01 ERROR x java.net.BindException: Address in use`n`tat java.net.Socket.bind(Socket.java:1)"
        $s = Measure-ElsterLog $text ([datetime]'2026-01-05')
        $s.Errors | Should -Be 1
        $s.Warnings | Should -Be 1
        $s.Causes['BindException'] | Should -Be 1
        $s.LastEntry | Should -Be ([datetime]'2026-01-10')
        @(Get-ElsterLogRows ([pscustomobject]@{ Found = 1; Unreadable = 0; Anonymised = $true; Stats = $s }) 14).Count | Should -Be 2
    }
    It 'reads German dates and logs without any date' {
        (Measure-ElsterLog "31.12.2025 ERROR a`n10.01.2026 ERROR b" ([datetime]'2026-01-05')).Errors | Should -Be 1
        $s = Measure-ElsterLog "ERROR a`nERROR b" ([datetime]'2026-01-05')
        $s.Dated | Should -BeFalse
        $s.Errors | Should -Be 2
    }
    It 'reads the newest part of a big file from a whole line, also while it is open elsewhere' {
        $f = Join-Path $TestDrive 'elster-authenticator.log'
        [IO.File]::WriteAllText($f, (('x' * 99) + "`n") * 40)
        $keep = $script:MaxLogBytes
        $script:MaxLogBytes = 250
        $open = [IO.File]::Open($f, 'Open', 'ReadWrite', 'ReadWrite')
        try { $r = Read-ElsterLog $f } finally { $open.Dispose(); $script:MaxLogBytes = $keep }
        $r.Cut | Should -BeTrue
        $r.Text | Should -Be ((('x' * 99) + "`n") * 2)
    }
    It 'reads UTF-8 and Latin-1' {
        $u = [string][char]0xFC
        foreach ($enc in [Text.UTF8Encoding]::new($true), [Text.Encoding]::GetEncoding(28591)) {
            $f = Join-Path $TestDrive 'enc.log'
            [IO.File]::WriteAllText($f, "M${u}ller", $enc)
            (Read-ElsterLog $f).Text | Should -Be "M${u}ller"
        }
    }
}

Describe 'ElsterAuthDoctor run' {
    BeforeEach {
        Mock Test-PCWatchWindows { $true }
        Mock Get-ElsterKnownNames { [pscustomobject]@{ Names = @('mara.muster', 'Mara Muster'); Hosts = @('LAB-PC01') } }
        Mock Get-ElsterFacts { $script:Pcs.Clean }
        Mock Get-ElsterLogFiles { @() }
        Mock Open-ReportFolder { }
        Mock Write-Host { }
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    }
    It 'ends with 0 on a clean PC and writes one log' {
        $j = Invoke-ElsterAuthDoctor -Days 14 -ReportDir $Dir -Json $true | ConvertFrom-Json
        $DoctorExit | Should -Be 0
        $j.Verdict | Should -Be 'CLEAN'
        $j.Mask | Should -Be 31
        @(Get-ChildItem -LiteralPath $Dir).Count | Should -Be 1
    }
    It 'ends with 40 when it is not installed' {
        Mock Get-ElsterFacts { $script:Pcs.Missing }
        $j = Invoke-ElsterAuthDoctor -Days 14 -Json $true -NoLog $true | ConvertFrom-Json
        $DoctorExit | Should -Be 40
        $j.Verdict | Should -Be 'NOT INSTALLED'
        $j.Log | Should -BeNullOrEmpty
    }
    It 'lets nothing personal into the file, the JSON or the screen' {
        Mock Get-ElsterFacts { $script:Pcs.Messy }
        Mock Get-ElsterLogFiles { Get-Item -LiteralPath $script:SampleLog }
        $json = Invoke-ElsterAuthDoctor -Days 14 -ReportDir $Dir -Json $true | Out-String
        $file = Get-Content -LiteralPath @(Get-ChildItem -LiteralPath $Dir)[0].FullName -Raw
        foreach ($p in $Private) {
            $file.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) | Should -Be -1 -Because "'$p' must be masked in the file"
            ($json -replace '(?m)^\s*"Log":.*$', '').IndexOf($p, [StringComparison]::OrdinalIgnoreCase) | Should -Be -1 -Because "'$p' must be masked in the JSON"
        }
        $file | Should -Match 'CardException: connect\(\) failed 0x8010000C'      # still useful
        $file | Should -Match 'result 610001050'
    }
    It 'writes no program log at all when anonymising fails' {
        Mock Get-ElsterLogFiles { Get-Item -LiteralPath $script:SampleLog }
        Mock ConvertTo-PCWatchAnonymousText { if ($Text -match 'program log 1') { throw 'x' }; $Text }
        $j = Invoke-ElsterAuthDoctor -Days 14 -ReportDir $Dir -Json $true | ConvertFrom-Json
        $DoctorExit | Should -Be 40
        ([int]$j.Mask -band 16) | Should -Be 0
        Get-Content -LiteralPath @(Get-ChildItem -LiteralPath $Dir)[0].FullName -Raw | Should -Not -Match 'de\.example'
    }
    It 'reads only the log with -LogOnly, on any system' {
        Mock Test-PCWatchWindows { $false }
        Mock Get-ElsterLogFiles { Get-Item -LiteralPath $script:SampleLog }
        $j = Invoke-ElsterAuthDoctor -Days 90 -LogOnly $true -ReportDir $Dir -Json $true | ConvertFrom-Json
        @($j.Checks | Where-Object Area -ne 'Program log').Count | Should -Be 0
        Should -Invoke Get-ElsterFacts -Times 0
        Test-Path -LiteralPath $j.Log | Should -BeTrue
    }
    It 'stops at preflight off Windows and reads nothing with -PreflightOnly' {
        $null = Invoke-ElsterAuthDoctor -Days 14 -PreflightOnly $true -Json $true
        $DoctorExit | Should -Be 0
        Mock Test-PCWatchWindows { $false }
        $null = Invoke-ElsterAuthDoctor -Days 14 -Json $true
        $DoctorExit | Should -Be 10
        Should -Invoke Get-ElsterFacts -Times 0
    }
}

Describe 'ElsterAuthDoctor on the real Windows (read-only)' -Skip:(!$OnWindows) {
    It 'reads every source without an error' {
        $f = Get-ElsterFacts
        $f.Os.Build | Should -BeGreaterThan 9000
        $f.CardService | Should -Not -BeNullOrEmpty
        { Get-ElsterInstallRows $f } | Should -Not -Throw
        (Get-ElsterKnownNames).Hosts | Should -Contain $env:COMPUTERNAME
    }
    It 'finds an entry in the registry' {
        $null = New-Item -Path 'TestRegistry:\Uninstall\1234-5678' -Force
        $k = Get-Item 'TestRegistry:\Uninstall\1234-5678'
        foreach ($p in @(@('DisplayName', 'ElsterAuthenticator 67.1.0'), @('DisplayVersion', '67.1.0'), @('UninstallString', '"C:\E\uninstall.exe"'))) { $null = New-ItemProperty -LiteralPath $k.PSPath -Name $p[0] -Value $p[1] }
        $e = @(Get-ElsterUninstallEntries @{ 'TestRegistry:\Uninstall' = 'this user' })
        $e.Count | Should -Be 1
        $e[0].Version | Should -Be '67.1.0'
        Get-ElsterEntryFolder $e[0] | Should -Be 'C:\E'
    }
    It 'reads folder and signature of a signed program' {
        $d = Join-Path $TestDrive 'ElsterAuthenticator'
        $null = New-Item -ItemType Directory -Path (Join-Path $d '.install4j') -Force
        Copy-Item (Get-Process -Id $PID).Path (Join-Path $d 'ElsterAuthenticator.exe')
        $r = Get-ElsterFolder $d
        $r.Exe | Should -BeTrue
        $r.Metadata | Should -BeTrue
        $r.Uninstaller | Should -BeFalse
        $r.Signature | Should -Not -BeNullOrEmpty
    }
}
