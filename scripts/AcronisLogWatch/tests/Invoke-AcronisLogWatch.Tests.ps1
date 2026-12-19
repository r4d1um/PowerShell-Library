# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-AcronisLogWatch.ps1')

    function New-FakeRun ([string]$Name, [string]$Body, [int]$AgeDays, [int]$Hour = 0) {
        $dir = Join-Path $script:Root 'ti_demon'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $file = Join-Path $dir "ti_demon_$Name.log"
        Set-Content -LiteralPath $file -Value $Body
        (Get-Item -LiteralPath $file).LastWriteTime = (Get-Date).Date.AddDays(-$AgeDays).AddHours($Hour)
    }
    $script:Ok = "2026-01-01T10:00:00 x I013C0006: done`n2026-01-01T10:30:00 end"
    $script:Bad = "2026-01-01T10:00:00 x E013C0005: failed 0x80070035"
}

Describe 'AcronisLogWatch' {
    It 'keeps distinct outcomes and treats an incomplete log as unconfirmed' {
        Get-AcronisRunResult $Ok | Should -Be 'Completed'
        Get-AcronisRunResult $Bad | Should -Be 'Failed'
        Get-AcronisRunResult '2026-01-01T10:00:00 x W013C0001: stop' | Should -Be 'Interrupted'
        Get-AcronisRunResult 'nothing yet' | Should -Be 'Unconfirmed'
    }
    It 'counts error codes and explains known ones' {
        $codes = Get-AcronisErrorCodes "0x80070035 and 0x80070035 and 0x8007003b and returned error = '67' and 0x00000000 and 0x7FF612345678"
        $codes['0x80070035'] | Should -Be 2
        $codes['0x8007003B'] | Should -Be 1
        $codes['win32 67'] | Should -Be 1
        $codes.Count | Should -Be 3
        Get-AcronisCodeMeaning '0x80070035' | Should -Be 'network path not found'
        Get-AcronisCodeMeaning '0x8FFFFFFF' | Should -Be 'not in the known list'
    }
    It 'measures rate, streak and last success' {
        $runs = @(
            [pscustomobject]@{ Age = 3; Order = 1; Result = 'Completed'; Minutes = 10; Codes = @{} }
            [pscustomobject]@{ Age = 2; Order = 2; Result = 'Failed'; Minutes = 1; Codes = @{ '0x80070035' = 2 } }
            [pscustomobject]@{ Age = 1; Order = 3; Result = 'Interrupted'; Minutes = 1; Codes = @{} }
            [pscustomobject]@{ Age = 0; Order = 4; Result = 'Unconfirmed'; Minutes = 0; Codes = @{} })
        $s = Measure-AcronisRuns $runs 5 2
        $s.Rate | Should -Be 33
        $s.Streak | Should -Be 2
        $s.LastSuccessAge | Should -Be 3
        $s.Timeline.Count | Should -Be 5
        $s.Timeline[-1].Symbols | Should -Be '?'
        $rows = Get-AcronisFindings $s
        ($rows | Where-Object Status -eq 'FAIL').Count | Should -BeGreaterThan 1
        Get-AcronisVerdict $rows | Should -Be 'PROBLEM'
    }
    It 'reports healthy when every run completed and is fresh' {
        $runs = 0..2 | ForEach-Object { [pscustomobject]@{ Age = $_; Order = $_; Result = 'Completed'; Minutes = 5; Codes = @{} } }
        $rows = Get-AcronisFindings (Measure-AcronisRuns $runs 7 3)
        Get-AcronisVerdict $rows | Should -Be 'HEALTHY'
    }
    It 'fails preflight for a missing folder (exit 10) without echoing it' {
        $missing = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $data = Invoke-AcronisDiagnostic $missing 7 3 $null $true $false $false
        $data | Should -Not -Match ([regex]::Escape($missing))
        ($data | ConvertFrom-Json).ExitCode | Should -Be 10
    }
    It 'reads fake logs end to end and writes a report once' {
        $script:Root = Join-Path $TestDrive 'logs'
        New-FakeRun 'a' $Ok 2
        New-FakeRun 'b' $Bad 1
        New-FakeRun 'c' $Ok 0
        $report = Join-Path $TestDrive 'r.json'
        $data = Invoke-AcronisDiagnostic $script:Root 5 3 $report $true $false $false | ConvertFrom-Json
        $data.Summary.Runs | Should -Be 3
        $data.Summary.Failed | Should -Be 1
        $data.ExitCode | Should -Be 40
        $data | ConvertTo-Json -Depth 6 | Should -Not -Match 'ti_demon'
        Test-Path $report | Should -BeTrue
        $again = Invoke-AcronisDiagnostic $script:Root 5 3 $report $true $false $false | ConvertFrom-Json
        $again.Checks.Check | Should -Contain 'Cannot create report; use a new absolute .json path'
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
