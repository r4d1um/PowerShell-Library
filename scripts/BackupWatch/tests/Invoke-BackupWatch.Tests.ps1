# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-BackupWatch.ps1')
}
Describe 'BackupWatch' {
    It 'requires one share and canonical IPv4' {
        Test-BackupTarget 'invalid' 'one\two' 'bad' | Should -BeFalse
        Test-BackupTarget 'invalid' 'folder' ([ipaddress]::Loopback.ToString()) | Should -BeTrue
        Test-BackupTarget 'invalid' '..' ([ipaddress]::Loopback.ToString()) | Should -BeFalse
    }
    It 'matches exact shares, treating punctuation literally' {
        $key = [guid]::NewGuid().ToString()
        Test-BackupMatch "smb://$key/f.one/" $key 'f.one' | Should -BeTrue
        Test-BackupMatch "\\$key\f.one\item" $key 'f.one' | Should -BeTrue
        Test-BackupMatch "nas://$key/f.one-more/" $key 'f.one' | Should -BeFalse
    }
    It 'keeps distinct terminal outcomes and ignores incomplete runs' {
        Get-BackupResult 'I013C0006: done' | Should -Be Completed
        Get-BackupResult 'W013C0001: stopped' | Should -Be Interrupted
        Get-BackupResult 'E013C0005: failure' | Should -Be OtherFailure
        Get-BackupResult '0x80070035' | Should -Be Unconfirmed
        Get-BackupResult "0x80070035`nE013C0005: failure" | Should -Be NetworkPathFailed
    }
    It 'only pairs nearby name errors' {
        $now = Get-Date
        Test-BackupOverlap @(@{Id=30800;At=$now}) $now $now | Should -BeTrue
        Test-BackupOverlap @(@{Id=30804;At=$now}) $now $now | Should -BeFalse
        Test-BackupOverlap @(@{Id=30800;At=$now.AddSeconds(6)}) $now $now | Should -BeFalse
    }
    It 'does not echo invalid input or run network checks on preflight failure' {
        Mock Test-PCWatchWindows { $true }
        Mock Invoke-BackupProbe { throw 'unexpected probe' }
        $Server = [guid]::NewGuid().ToString()
        $Share = '..'
        $IPv4 = 'invalid'
        $Json = $true
        $data = Invoke-BackupDiagnostic $Server $Share $IPv4 1 1 1 $null $Json $false $false
        $data | Should -Not -Match $Server
        ($data | ConvertFrom-Json).ExitCode | Should -Be 10
        Should -Invoke Invoke-BackupProbe -Times 0
    }
    It 'aggregates failures without copying exception details' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-BackupHistory { throw 'PRIVATE_MARKER' }
        $Server = [guid]::NewGuid().ToString()
        $Share = 'folder'
        $IPv4 = [ipaddress]::Loopback.ToString()
        $Json = $true
        $data = Invoke-BackupDiagnostic $Server $Share $IPv4 1 1 1 $null $Json $false $false
        $data | Should -Not -Match 'PRIVATE_MARKER'
        $data | Should -Not -Match $Server
        ($data | ConvertFrom-Json).ExitCode | Should -Be 40
    }
    It 'names each missing target part without echoing values' {
        Mock Test-PCWatchWindows { $true }
        Mock Invoke-BackupProbe { throw 'unexpected probe' }
        $Server = $null
        $Share = 'folder'
        $IPv4 = 'PRIVATE_MARKER'
        $Json = $true
        $data = Invoke-BackupDiagnostic $Server $Share $IPv4 1 1 1 $null $Json $false $false
        $data | Should -Not -Match 'PRIVATE_MARKER'
        $labels = (($data | ConvertFrom-Json).Checks).Check -join '|'
        $labels | Should -Match '-Server'
        $labels | Should -Match '-IPv4'
        $labels | Should -Not -Match 'Share: '
    }
    It 'accepts a full UNC path for the share and a UNC server' {
        ConvertTo-BackupShare '\\nas.example\backup' 'nas.example' | Should -Be 'backup'
        ConvertTo-BackupShare '\\NAS.example\backup\sub\dir' 'nas.example' | Should -Be 'backup'
        ConvertTo-BackupShare '//nas.example/backup' 'nas.example' | Should -Be 'backup'
        ConvertTo-BackupShare 'backup' 'nas.example' | Should -Be 'backup'
        ConvertTo-BackupShare '\\other.example\backup' 'nas.example' | Should -Be '\\other.example\backup'
        ConvertTo-BackupShare 'one\two' 'nas.example' | Should -Be 'one\two'
        ConvertTo-BackupServer '\\nas.example' | Should -Be 'nas.example'
        ConvertTo-BackupServer '\\nas.example\' | Should -Be 'nas.example'
        ConvertTo-BackupServer 'nas.example' | Should -Be 'nas.example'
        Test-BackupTarget 'nas.example' (ConvertTo-BackupShare '\\other.example\backup' 'nas.example') '192.0.2.10' | Should -BeFalse
    }
    It 'turns a relative report path into an absolute .json path' {
        Push-Location $TestDrive
        try {
            $full = Resolve-BackupReport 'out'
            [IO.Path]::IsPathRooted($full) | Should -BeTrue
            $full | Should -BeLike '*out.json'
            (Resolve-BackupReport '.\sub\r.json') | Should -BeLike '*r.json'
            Resolve-BackupReport $null | Should -BeNullOrEmpty
        } finally { Pop-Location }
    }
    It 'runs with a full UNC share and writes a relative report' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-BackupHistory { }
        Mock Invoke-BackupProbe { }
        if (!(Get-Command Get-Service -ErrorAction SilentlyContinue)) { function global:Get-Service { } }
        Mock Get-Service { @() }
        Push-Location $TestDrive
        try {
            $data = Invoke-BackupDiagnostic 'nas.example' '\\nas.example\backup' '192.0.2.10' 1 1 1 'rel-report' $true $false $false | ConvertFrom-Json
            ($data.Checks.Check -join '|') | Should -Match 'Share given as full path'
            ($data.Checks.Check -join '|') | Should -Not -Match 'Target parameters.*FAIL'
            Test-Path (Join-Path $TestDrive 'rel-report.json') | Should -BeTrue
        } finally { Pop-Location }
    }
    It 'counts runs that overlap sleep or start right after wake' {
        $base = [datetime]'2026-01-10T00:00:00'
        $power = @(
            [pscustomobject]@{ Id = 506; At = $base.AddHours(2) }, [pscustomobject]@{ Id = 507; At = $base.AddHours(4) },
            [pscustomobject]@{ Id = 42; At = $base.AddHours(10) }, [pscustomobject]@{ Id = 107; At = $base.AddHours(11) })
        $runs = @(
            @{ Result = 'Failed'; Start = $base.AddHours(3); End = $base.AddHours(3).AddMinutes(1) },
            @{ Result = 'Failed'; Start = $base.AddHours(11).AddMinutes(3); End = $base.AddHours(11).AddMinutes(4) },
            @{ Result = 'Failed'; Start = $base.AddHours(7); End = $base.AddHours(7).AddMinutes(1) },
            @{ Result = 'Completed'; Start = $base.AddHours(8); End = $base.AddHours(8).AddMinutes(30) },
            @{ Result = 'Unconfirmed'; Start = $base.AddHours(3); End = $base.AddHours(3).AddMinutes(1) })
        $o = Measure-BackupSleepOverlap $runs $power
        $o.Failed | Should -Be 3
        $o.FailedNear | Should -Be 2
        $o.Completed | Should -Be 1
        $o.CompletedNear | Should -Be 0
        (Measure-BackupSleepOverlap @(@{ Result = 'Failed'; Start = $base.AddHours(11).AddMinutes(10); End = $base.AddHours(11).AddMinutes(11) }) $power).FailedNear | Should -Be 0
    }
    It 'opens the report folder with the file selected, unless told not to' {
        Mock Test-PCWatchWindows { $true }
        Mock Test-DesktopSession { $true }
        Mock Start-Process { }
        Open-ReportFolder 'C:\\Temp\\r.json' $false
        Should -Invoke Start-Process -Times 1 -ParameterFilter { $FilePath -eq 'explorer.exe' -and $ArgumentList -eq '/select,"C:\\Temp\\r.json"' }
        Open-ReportFolder 'C:\\Temp\\r.json' $true
        Open-ReportFolder $null $false
        Should -Invoke Start-Process -Times 1
    }
    It 'does not open Explorer without Windows or a desktop session' {
        Mock Test-PCWatchWindows { $false }
        Mock Test-DesktopSession { $true }
        Mock Start-Process { }
        Open-ReportFolder 'C:\\Temp\\r.json' $false
        Should -Invoke Start-Process -Times 0
        Mock Test-PCWatchWindows { $true }
        Mock Test-DesktopSession { $false }
        Open-ReportFolder 'C:\\Temp\\r.json' $false
        Should -Invoke Start-Process -Times 0
    }
}
