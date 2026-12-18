# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-BackupDoctor.ps1')
    function New-Rows ([object[]]$Rows) {
        if ($Rows[0] -isnot [array]) { $Rows = ,$Rows }
        [pscustomobject]@{ Checks = @($Rows | ForEach-Object { [pscustomobject]@{ Check = $_[0]; Status = $_[1]; Count = $_[2] } }) }
    }
}

Describe 'BackupDoctor' {
    It 'finds targets in log text, most frequent first, names only' {
        $text = "a \\nas.example\Backups\sub x`nb nas://nas.example/Backups/x`nc smb://other.example/Media/y`nd \\192.0.2.5\Raw\z"
        $t = @(Find-BackupTargets $text)
        $t[0].Server | Should -Be 'nas.example'
        $t[0].Share | Should -Be 'Backups'
        $t[0].Count | Should -Be 2
        $t.Count | Should -Be 3
        Test-BackupDoctorIPv4 '192.0.2.5' | Should -BeTrue
        Test-BackupDoctorIPv4 'nas.example' | Should -BeFalse
    }
    It 'blames the name, not the NAS, when the address works' {
        $b = New-Rows @(
            @('Name resolution', 'FAIL', 0), @('TCP 445 / supplied IPv4', 'PASS', 1),
            @('Name resolution', 'PASS', 1), @('TCP 445 / supplied IPv4', 'PASS', 1))
        $d = @(Get-BackupDiagnosis $null $b)
        ($d.Title -join '|') | Should -Match 'Name lookup'
        Get-DoctorVerdict $d | Should -Be 'PROBLEM'
    }
    It 'reports an unreachable NAS and an intermittent one differently' {
        $all = New-Rows @(@('TCP 445 / supplied IPv4', 'FAIL', 1), @('TCP 445 / supplied IPv4', 'FAIL', 1))
        $some = New-Rows @(@('TCP 445 / supplied IPv4', 'FAIL', 1), @('TCP 445 / supplied IPv4', 'PASS', 1))
        (@(Get-BackupDiagnosis $null $all).Title -join '|') | Should -Match 'every probe'
        (@(Get-BackupDiagnosis $null $some).Title -join '|') | Should -Match 'only some of the time'
    }
    It 'maps account, events and Acronis codes to advice' {
        $b = New-Rows @(
            @('TCP 445 / supplied IPv4', 'PASS', 1), @('Share metadata / current account', 'FAIL', 1),
            @('SMB authentication / 31001', 'WARN', 2), @('Power transitions / PC / 506', 'INFO', 3))
        $a = New-Rows @(@('Error 0x80070070: destination disk is full', 'WARN', 4), @('Last completed run too old (limit D-3)', 'FAIL', 9))
        $t = (@(Get-BackupDiagnosis $a $b).Title) -join '|'
        $t | Should -Match 'cannot open the share'
        $t | Should -Match 'sign-in failures'
        $t | Should -Match 'sleep'
        $t | Should -Match 'full'
        $t | Should -Match 'no recent successful backup'
    }
    It 'says all is fine when nothing is wrong' {
        $b = New-Rows @(@('Name resolution', 'PASS', 1), @('TCP 445 / supplied IPv4', 'PASS', 1), @('Share metadata / current account', 'PASS', 1))
        $d = @(Get-BackupDiagnosis (New-Rows @(@('Last completed run recent', 'PASS', 1))) $b)
        $d.Count | Should -Be 1
        Get-DoctorVerdict $d | Should -Be 'HEALTHY'
    }
    It 'fails preflight off Windows (exit 10) and does not run anything' {
        Mock Test-PCWatchWindows { $false }
        Mock Invoke-DoctorStep { throw 'unexpected' }
        $data = Invoke-BackupDoctor $null $null $null 10 3 20 $null $true $true $false $false $null | ConvertFrom-Json
        $data.ExitCode | Should -Be 10
        Should -Invoke Invoke-DoctorStep -Times 0
    }
    It 'runs both steps, picks the found target and writes a new report' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-BackupDoctorTargets { @([pscustomobject]@{ Server = 'nas.example'; Share = 'Backups'; Count = 5 }) }
        $script:calls = @()
        $script:ac = New-Rows @(@('Backup runs found', 'INFO', 3))
        $script:bk = New-Rows @(@('TCP 445 / supplied IPv4', 'FAIL', 1))
        Mock Invoke-DoctorStep {
            $script:calls += ,(@($Name) + $Arguments)
            if ($Name -eq 'AcronisLogWatch') { return $script:ac }
            return $script:bk
        }
        $dir = Join-Path $TestDrive 'rep'
        $data = Invoke-BackupDoctor 'nas.example' $null '192.0.2.10' 10 2 5 $dir $true $true $false $false $null | ConvertFrom-Json
        $data.Verdict | Should -Be "PROBLEM"
        $data.ExitCode | Should -Be 40
        $script:calls.Count | Should -Be 2
        ($script:calls[1] -join ' ') | Should -Match '-Share Backups'
        @(Get-ChildItem $dir -Filter 'BackupDoctor-*.json').Count | Should -Be 1
        ($data | ConvertTo-Json -Depth 8) | Should -Not -Match 'nas.example'
    }
    It 'handles a single probe whose row has Count 0 (rows carry a Count property)' {
        $b = New-Rows @(@('Name resolution', 'FAIL', 0), @('TCP 445 / supplied IPv4', 'PASS', 1))
        (@(Get-BackupDiagnosis $null $b).Title -join '|') | Should -Match 'cannot be resolved'
    }
    It 'does not blame the account without sign-in evidence, and finds sleep as cause' {
        $b = New-Rows @(
            @('Name resolution', 'PASS', 3), @('TCP 445 / supplied IPv4', 'PASS', 1), @('Share metadata / current account', 'FAIL', 1),
            @('Power transitions / PC / 506', 'INFO', 118), @('Power transitions / PC / 42', 'INFO', 9),
            @('Service not running / AcrSch2Svc', 'WARN', 0), @('Scheduler and managed service running', 'FAIL', 1))
        $a = New-Rows @(@('Error 0x80070035: network path not found', 'WARN', 14))
        $d = @(Get-BackupDiagnosis $a $b)
        $t = $d.Title -join '|'
        $t | Should -Not -Match 'sign-in errors were logged'
        $t | Should -Match 'Windows account cannot open'
        ($d | Where-Object Title -like '*sleeps or wakes often*').Level | Should -Be 'PROBLEM'
        $t | Should -Match 'not running \(AcrSch2Svc\)'
    }
    It 'still blames the account when sign-in errors exist' {
        $b = New-Rows @(@('TCP 445 / supplied IPv4', 'PASS', 1), @('Share metadata / current account', 'FAIL', 1), @('SMB authentication / 31001', 'WARN', 2))
        (@(Get-BackupDiagnosis $null $b).Title -join '|') | Should -Match 'sign-in errors were logged'
    }
}
