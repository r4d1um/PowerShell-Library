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
        Mock Get-AcronisServiceInfo { [pscustomobject]@{ Name = $Name; Found = $true; Status = 'Running'; StartType = 'Automatic'; RestartOnCrash = $true } }
        Mock Read-AcronisCrashes { @() }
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
    It 'reads the restart-after-crash action from the service recovery bytes' {
        $none = [byte[]](0..19 | ForEach-Object { 0 })
        $restart = [byte[]]((@(0x80,0x51,0x01,0,0,0,0,0,0,0,0,0,1,0,0,0,0x14,0,0,0) + @(1,0,0,0,0x60,0xEA,0,0)))
        $other = [byte[]]((@(0x80,0x51,0x01,0,0,0,0,0,0,0,0,0,1,0,0,0,0x14,0,0,0) + @(0,0,0,0,0,0,0,0)))
        Test-FailureActionsRestart $restart | Should -BeTrue
        Test-FailureActionsRestart $other | Should -BeFalse
        Test-FailureActionsRestart $none | Should -BeFalse
        Test-FailureActionsRestart $null | Should -BeFalse
    }
    It 'builds a crash signature from event data regardless of language and groups repeats' {
        function New-FakeEvent ($App, $Module) { [pscustomobject]@{ Properties = @($App, '25.6.1.4107', '0x1', $Module, '10.0.1', '0x2', '0xc0000409', '0xa527e') | ForEach-Object { [pscustomobject]@{ Value = $_ } } } }
        $a = ConvertTo-CrashSignature (New-FakeEvent 'mms_mini.exe' 'ucrtbase.dll')
        $a.Module | Should -Be 'ucrtbase.dll'
        $a.Code | Should -Be '0xc0000409'
        ConvertTo-CrashSignature (New-FakeEvent 'other.exe' 'x.dll') | Should -BeNullOrEmpty
        $g = @(Group-CrashSignatures @($a, $a, (ConvertTo-CrashSignature (New-FakeEvent 'mms_mini.exe' 'other.dll'))))
        $g.Count | Should -Be 2
        $g[0].Count | Should -Be 2
    }
    It 'names the crash signature and finds sleep confirmed or ruled out' {
        $sig = [pscustomobject]@{ App = 'mms_mini.exe'; Version = '25.6.1.4107'; Module = 'ucrtbase.dll'; Code = '0xc0000409'; Offset = '0xa527e'; Count = 12 }
        $extra = [pscustomobject]@{ Services = @(); Crashes = @($sig) }
        $runs = @(@('Run 1 / D-9 / NetworkPathFailed / direct', 'FAIL', 1), @('Run 2 / D-8 / NetworkPathFailed / direct', 'FAIL', 1), @('Run 3 / D-7 / Completed / direct', 'PASS', 1))
        $conf = New-Rows ($runs + @(@('Failed runs during sleep or right after wake', 'INFO', 2), @('Completed runs during sleep or right after wake', 'INFO', 0)))
        $none = New-Rows ($runs + @(@('Run 4 / D-6 / NetworkPathFailed / direct', 'FAIL', 1), @('Failed runs during sleep or right after wake', 'INFO', 0), @('Completed runs during sleep or right after wake', 'INFO', 1)))
        $d = @(Get-BackupDiagnosis $null $conf $extra)
        ($d | Where-Object Title -like 'Confirmed:*').Level | Should -Be 'PROBLEM'
        ($d.Title -join '|') | Should -Match 'crashed 12 times'
        ($d.Title -join '|') | Should -Match '0xa527e'
        $n = @(Get-BackupDiagnosis $null $none $extra)
        ($n.Title -join '|') | Should -Match 'do not line up with sleep'
        ($n.Title -join '|') | Should -Not -Match 'Confirmed'
    }
    It 'plans only what is needed to repair the service' {
        $stopped = [pscustomobject]@{ Name = 'mmsminisrv'; Found = $true; Status = 'Stopped'; StartType = 'Automatic'; RestartOnCrash = $false }
        $fine = [pscustomobject]@{ Name = 'mmsminisrv'; Found = $true; Status = 'Running'; StartType = 'Automatic'; RestartOnCrash = $true }
        @(Get-DoctorRepairTasks $stopped).Count | Should -Be 2
        @(Get-DoctorRepairTasks $fine).Count | Should -Be 0
        @(Get-DoctorRepairTasks ([pscustomobject]@{ Name = 'x'; Found = $false })).Count | Should -Be 0
        Test-DoctorYes 'j' | Should -BeTrue
        Test-DoctorYes 'n' | Should -BeFalse
        Test-DoctorYes '' | Should -BeFalse
    }
    It 'repairs the service when asked, and undoes it when a step fails' {
        if (!(Get-Command Start-Service -ErrorAction SilentlyContinue)) { function global:Start-Service { } }
        if (!(Get-Command Stop-Service -ErrorAction SilentlyContinue)) { function global:Stop-Service { } }
        Mock Test-PCWatchWindows { $true }
        Mock Test-PCWatchAdmin { $true }
        Mock Read-BackupDoctorTargets { @() }
        Mock Read-AcronisCrashes { @() }
        Mock Start-Sleep { }
        $script:running = $false
        $script:restart = $false
        $script:restored = 0
        $script:startFails = $false
        Mock Get-AcronisServiceInfo { [pscustomobject]@{ Name = $Name; Found = $true; Status = $(if ($script:running) { 'Running' } else { 'Stopped' }); StartType = 'Automatic'; RestartOnCrash = $script:restart } }
        Mock Get-AcronisFailureBytes { $null }
        Mock Set-AcronisRestartOnCrash { $script:restart = $true }
        Mock Restore-AcronisFailureBytes { $script:restored++; $script:restart = $false }
        Mock Start-Service { if ($script:startFails) { throw 'cannot start' }; $script:running = $true }
        Mock Stop-Service { $script:running = $false }
        $ac = New-Rows @(@('Backup runs found', 'INFO', 1))
        $bk = New-Rows @(@('TCP 445 / supplied IPv4', 'PASS', 1))
        Mock Invoke-DoctorStep { if ($Name -eq 'AcronisLogWatch') { return $ac }; return $bk }
        $dir = Join-Path $TestDrive 'rep2'
        $ok = Invoke-BackupDoctor 'nas.example' 'Backups' '192.0.2.10' 10 1 1 $dir $true $true $false $false $null $true | ConvertFrom-Json
        $ok.Repair.Succeeded | Should -BeTrue
        $ok.Repair.ServiceRunning | Should -BeTrue
        $ok.Repair.RestartOnCrash | Should -BeTrue
        $script:running = $false
        $script:restart = $false
        $script:startFails = $true
        $bad = Invoke-BackupDoctor 'nas.example' 'Backups' '192.0.2.10' 10 1 1 $dir $true $true $false $false $null $true | ConvertFrom-Json
        $bad.Repair.Succeeded | Should -BeFalse
        $bad.Repair.RolledBack | Should -BeTrue
        $bad.ExitCode | Should -Be 30
        $script:restored | Should -Be 1
        $script:restart | Should -BeFalse
    }
    Context 'rollback status of a failed repair' {
        BeforeEach {
            if (!(Get-Command Start-Service -ErrorAction SilentlyContinue)) { function global:Start-Service { } }
            if (!(Get-Command Stop-Service -ErrorAction SilentlyContinue)) { function global:Stop-Service { } }
            Mock Test-PCWatchWindows { $true }
            Mock Test-PCWatchAdmin { $true }
            Mock Read-BackupDoctorTargets { @() }
            Mock Read-AcronisCrashes { @() }
            Mock Start-Sleep { }
            $script:running = $false
            $script:restart = $false
            $script:restored = 0
            Mock Get-AcronisServiceInfo { [pscustomobject]@{ Name = $Name; Found = $true; Status = $(if ($script:running) { 'Running' } else { 'Stopped' }); StartType = 'Automatic'; RestartOnCrash = $script:restart } }
            Mock Get-AcronisFailureBytes { $null }
            Mock Set-AcronisRestartOnCrash { $script:restart = $true }
            Mock Restore-AcronisFailureBytes { $script:restored++; $script:restart = $false }
            Mock Start-Service { throw 'cannot start' }
            Mock Stop-Service { $script:running = $false }
            $ac = New-Rows @(@('Backup runs found', 'INFO', 1))
            $bk = New-Rows @(@('TCP 445 / supplied IPv4', 'PASS', 1))
            Mock Invoke-DoctorStep { if ($Name -eq 'AcronisLogWatch') { return $ac }; return $bk }
        }
        It 'complete: every step undone, RolledBack true' {
            $r = Invoke-BackupDoctor 'nas.example' 'Backups' '192.0.2.10' 10 1 1 (Join-Path $TestDrive 'rb1') $true $true $false $false $null $true | ConvertFrom-Json
            $r.Repair.RolledBack | Should -BeTrue
            $r.Repair.RollbackStatus | Should -Be 'Complete'
            $r.ExitCode | Should -Be 30
        }
        It 'a failing undo: incomplete, RolledBack false, exit 35, the other step is still undone' {
            Mock Stop-Service { throw 'cannot stop' }
            $r = Invoke-BackupDoctor 'nas.example' 'Backups' '192.0.2.10' 10 1 1 (Join-Path $TestDrive 'rb2') $true $true $false $false $null $true | ConvertFrom-Json
            $r.Repair.RolledBack | Should -BeFalse
            $r.Repair.RollbackStatus | Should -Be 'Incomplete'
            $r.ExitCode | Should -Be 35
            $script:restored | Should -Be 1
        }
        It '-NoRollback: skipped, nothing undone, RolledBack false' {
            $r = Invoke-BackupDoctor 'nas.example' 'Backups' '192.0.2.10' 10 1 1 (Join-Path $TestDrive 'rb3') $true $true $false $true $null $true | ConvertFrom-Json
            $r.Repair.RolledBack | Should -BeFalse
            $r.Repair.RollbackStatus | Should -Be 'Skipped'
            $script:restored | Should -Be 0
        }
        It 'the text matches the state' {
            Get-DoctorRepairNote $true ([pscustomobject]@{ Status = 'Complete' }) | Should -Be 'Repair failed; the changes were undone.'
            Get-DoctorRepairNote $true ([pscustomobject]@{ Status = 'Skipped' }) | Should -BeLike '*-NoRollback*kept*'
            Get-DoctorRepairNote $true ([pscustomobject]@{ Status = 'Incomplete'; Failed = @('ServiceStarted'); Kept = @() }) | Should -BeLike '*could not be fully undone (ServiceStarted)*'
            Get-DoctorRepairNote $true ([pscustomobject]@{ Status = 'NotNeeded' }) | Should -BeLike '*before anything was changed*'
        }
    }
    It 'a failing registry restore is an error, not silence' {
        Mock Get-ItemProperty { [pscustomobject]@{ FailureActions = [byte[]]@(1) } }
        Mock Remove-ItemProperty { throw 'access denied' }
        { Restore-AcronisFailureBytes 'svc' $null } | Should -Throw '*access denied*'
        Mock Get-ItemProperty { $null }
        { Restore-AcronisFailureBytes 'svc' $null } | Should -Not -Throw       # nothing there: nothing to remove
    }
    It 'changes nothing without -Repair' {
        Mock Test-PCWatchWindows { $true }
        Mock Read-BackupDoctorTargets { @() }
        Mock Read-AcronisCrashes { @() }
        Mock Get-AcronisServiceInfo { [pscustomobject]@{ Name = $Name; Found = $true; Status = 'Stopped'; StartType = 'Automatic'; RestartOnCrash = $false } }
        Mock Set-AcronisRestartOnCrash { throw 'must not run' }
        $ac = New-Rows @(@('Backup runs found', 'INFO', 1))
        $bk = New-Rows @(@('TCP 445 / supplied IPv4', 'PASS', 1))
        Mock Invoke-DoctorStep { if ($Name -eq 'AcronisLogWatch') { return $ac }; return $bk }
        $r = Invoke-BackupDoctor 'nas.example' 'Backups' '192.0.2.10' 10 1 1 (Join-Path $TestDrive 'rep3') $true $true $false $false $null | ConvertFrom-Json
        $r.Repair | Should -BeNullOrEmpty
        Should -Invoke Set-AcronisRestartOnCrash -Times 0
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
