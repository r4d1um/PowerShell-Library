# SPDX-License-Identifier: MIT
BeforeAll {
    . (Join-Path $PSScriptRoot '../Invoke-SleepWatch.ps1')
    $script:Base = [datetime]'2026-01-10T00:00:00'
    function New-Power ($Id, $Hours) { [pscustomobject]@{ Id = $Id; At = $script:Base.AddHours($Hours) } }
    function New-Run ($Result, $Hours, $Minutes = 1) { [pscustomobject]@{ Result = $Result; Start = $script:Base.AddHours($Hours); End = $script:Base.AddHours($Hours).AddMinutes($Minutes) } }
    function New-Summary ($Runs, $Power) {
        $iv = @(Get-SleepIntervals $Power)
        $m = Measure-SleepRuns $Runs $iv
        [pscustomobject]@{ Completed = $m.Completed; Failed = $m.Failed; Situations = $m.Situations; PowerKnown = $true
            StandbyKnown = (@($iv | Where-Object Kind -eq 'Standby').Count -gt 0); SleepShare = 5; StandbyShare = 20 }
    }
    $script:NoConfig = [pscustomobject]@{ StandbyAcSeconds = 0; Adapters = @() }
    $script:Sleepy = [pscustomobject]@{ StandbyAcSeconds = 1800; Adapters = @([pscustomobject]@{ Name = 'Secret NIC 7'; Kind = 'wired'; Supported = $true; Allowed = $true }) }
}

Describe 'SleepWatch' {
    It 'reads the sleep timeout from powercfg output in any language' {
        $en = "  Minimum Possible Setting: 0x00000000`n  Maximum Possible Setting: 0xffffffff`n  Current AC Power Setting Index: 0x00000708`n  Current DC Power Setting Index: 0x00000258"
        $de = "  Aktuelle Netzbetrieb-Einstellung: 0x00000000`n  Aktuelle Akkubetrieb-Einstellung: 0x00000e10"
        (ConvertFrom-PowercfgIndex $en).Ac | Should -Be 1800
        (ConvertFrom-PowercfgIndex $en).Dc | Should -Be 600
        (ConvertFrom-PowercfgIndex $de).Ac | Should -Be 0
        (ConvertFrom-PowercfgIndex $de).Dc | Should -Be 3600
        ConvertFrom-PowercfgIndex 'nothing here' | Should -BeNullOrEmpty
    }
    It 'classifies a run result from the Acronis log markers' {
        Get-SleepRunResult "2026-01-01T00:00:00 I013C0006: done" | Should -Be 'Completed'
        Get-SleepRunResult "2026-01-01T00:00:00 E013C0005: failed" | Should -Be 'Failed'
        Get-SleepRunResult "2026-01-01T00:00:00 W013C0001: stopped" | Should -Be 'Interrupted'
        Get-SleepRunResult "2026-01-01T00:00:00 nothing" | Should -Be 'Unconfirmed'
    }
    It 'reads run windows from log files and ignores old or empty ones' {
        $root = Join-Path $TestDrive 'logs'
        $dir = Join-Path $root 'ti_demon'
        $null = New-Item -ItemType Directory -Path $dir
        $new = (Get-Date).Date.AddHours(-30)
        $line1 = $new.ToString('yyyy-MM-ddTHH:mm:ss') + ' start'
        $line2 = $new.AddMinutes(3).ToString('yyyy-MM-ddTHH:mm:ss') + ' E013C0005: x'
        Set-Content -LiteralPath (Join-Path $dir 'ti_demon_1.log') -Value "$line1`n$line2"
        Set-Content -LiteralPath (Join-Path $dir 'ti_demon_2.log') -Value 'no timestamp'
        $r = @(Read-SleepRuns $root (Get-Date).AddDays(-5))
        $r.Count | Should -Be 1
        $r[0].Result | Should -Be 'Failed'
        ($r[0].End - $r[0].Start).TotalMinutes | Should -Be 3
        @(Read-SleepRuns $root (Get-Date).AddHours(1)).Count | Should -Be 0
    }
    It 'pairs enter and leave events per kind and keeps an open one open' {
        $p = @((New-Power 42 1), (New-Power 107 2), (New-Power 506 3), (New-Power 507 4), (New-Power 42 10))
        $iv = @(Get-SleepIntervals $p)
        @($iv | Where-Object Kind -eq 'Sleep').Count | Should -Be 2
        @($iv | Where-Object Kind -eq 'Standby').Count | Should -Be 1
        ($iv | Where-Object { $_.Kind -eq 'Sleep' } | Sort-Object From | Select-Object -Last 1).To | Should -Be ([datetime]::MaxValue)
    }
    It 'sorts every run into one situation' {
        $iv = @(Get-SleepIntervals @((New-Power 42 2), (New-Power 107 4), (New-Power 506 6), (New-Power 507 8)))
        (Get-SleepSituation (New-Run 'Failed' 3) $iv) | Should -Be 'DuringSleep'
        (Get-SleepSituation (New-Run 'Failed' 4.05) $iv) | Should -Be 'AfterWake'
        (Get-SleepSituation (New-Run 'Failed' 4.2) $iv) | Should -Be 'Awake'
        (Get-SleepSituation (New-Run 'Failed' 1.99 200) $iv) | Should -Be 'SleepDuringRun'
        (Get-SleepSituation (New-Run 'Failed' 7) $iv) | Should -Be 'DuringStandby'
        (Get-SleepSituation (New-Run 'Failed' 8.05) $iv) | Should -Be 'AfterStandby'
        (Get-SleepSituation (New-Run 'Failed' 20) $iv) | Should -Be 'Awake'
    }
    It 'counts failed and completed runs per situation and leaves unconfirmed ones out' {
        $iv = @(Get-SleepIntervals @((New-Power 42 2), (New-Power 107 4)))
        $m = Measure-SleepRuns @((New-Run 'Failed' 3), (New-Run 'Interrupted' 4.05), (New-Run 'Completed' 9), (New-Run 'Unconfirmed' 3)) $iv
        $m.Failed | Should -Be 2
        $m.Completed | Should -Be 1
        ($m.Situations | Where-Object Name -eq 'DuringSleep').Failed | Should -Be 1
        ($m.Situations | Where-Object Name -eq 'AfterWake').Failed | Should -Be 1
        ($m.Situations | Where-Object Name -eq 'Awake').Completed | Should -Be 1
    }
    It 'measures how much of the time the PC slept or stood by' {
        $iv = @(Get-SleepIntervals @((New-Power 42 0), (New-Power 107 6), (New-Power 506 12), (New-Power 507 18)))
        $s = Measure-SleepShare $iv $script:Base $script:Base.AddHours(24)
        $s.Sleep | Should -Be 25
        $s.Standby | Should -Be 25
    }
    It 'confirms sleep when failures line up with it and no success does' {
        $p = @((New-Power 42 2), (New-Power 107 4), (New-Power 42 12), (New-Power 107 14))
        $sum = New-Summary @((New-Run 'Failed' 3), (New-Run 'Failed' 13), (New-Run 'Failed' 14.02), (New-Run 'Completed' 20)) $p
        $d = @(Get-SleepDiagnosis $sum $script:NoConfig)
        ($d | Where-Object Title -like 'Confirmed:*').Level | Should -Be 'PROBLEM'
        Get-SleepVerdict $d | Should -Be 'PROBLEM'
    }
    It 'only hints when a successful backup was near sleep too' {
        $p = @((New-Power 42 2), (New-Power 107 4))
        $sum = New-Summary @((New-Run 'Failed' 3), (New-Run 'Completed' 3.5), (New-Run 'Failed' 20)) $p
        $d = @(Get-SleepDiagnosis $sum $script:NoConfig)
        $d.Level | Should -Not -Contain 'PROBLEM'
        ($d.Title -join '|') | Should -Match 'linked to sleep'
    }
    It 'rules sleep out when several failures have nothing to do with it' {
        $p = @((New-Power 42 2), (New-Power 107 4))
        $sum = New-Summary @((New-Run 'Failed' 10), (New-Run 'Failed' 11), (New-Run 'Failed' 12), (New-Run 'Completed' 13)) $p
        $d = @(Get-SleepDiagnosis $sum $script:NoConfig)
        ($d.Title -join '|') | Should -Match 'Sleep is ruled out'
        Get-SleepVerdict $d | Should -Be 'HEALTHY'
    }
    It 'does not blame standby when the PC is in standby most of the time' {
        $sum = [pscustomobject]@{ Completed = 1; Failed = 3; PowerKnown = $true; StandbyKnown = $true; StandbyShare = 70
            Situations = @([pscustomobject]@{ Name = 'DuringStandby'; Label = 'x'; Completed = 1; Failed = 3 }) }
        $d = @(Get-SleepDiagnosis $sum $script:NoConfig)
        ($d.Title -join '|') | Should -Match 'says nothing'
        $d.Level | Should -Not -Contain 'PROBLEM'
        $few = $sum.PSObject.Copy()
        $few.StandbyShare = 10
        $few.Situations = @([pscustomobject]@{ Name = 'DuringStandby'; Label = 'x'; Completed = 0; Failed = 3 })
        $fd = @(Get-SleepDiagnosis $few $script:NoConfig)
        ($fd.Title -join '|') | Should -Match 'only 10% of the time'
        ($fd | Where-Object Title -like 'Confirmed:*').Level | Should -Be 'PROBLEM'
    }
    It 'needs failures clearly above the standby share before it confirms standby' {
        $close = [pscustomobject]@{ Completed = 0; Failed = 4; PowerKnown = $true; StandbyKnown = $true; StandbyShare = 48
            Situations = @([pscustomobject]@{ Name = 'DuringStandby'; Label = 'x'; Completed = 0; Failed = 3 }, [pscustomobject]@{ Name = 'Awake'; Label = 'y'; Completed = 0; Failed = 1 }) }
        $d = @(Get-SleepDiagnosis $close $script:NoConfig)
        $d.Level | Should -Not -Contain 'PROBLEM'
        $real = [pscustomobject]@{ Completed = 3; Failed = 8; PowerKnown = $true; StandbyKnown = $true; StandbyShare = 41
            Situations = @([pscustomobject]@{ Name = 'DuringStandby'; Label = 'x'; Completed = 0; Failed = 7 }, [pscustomobject]@{ Name = 'Awake'; Label = 'y'; Completed = 3; Failed = 1 }) }
        (@(Get-SleepDiagnosis $real $script:NoConfig) | Where-Object Title -like 'Confirmed:*').Level | Should -Be 'PROBLEM'
    }
    It 'names the settings that cause sleep, and only when backups failed' {
        $p = @((New-Power 42 2), (New-Power 107 4))
        $bad = New-Summary @((New-Run 'Failed' 10)) $p
        $good = New-Summary @((New-Run 'Completed' 10)) $p
        $t = ((@(Get-SleepDiagnosis $bad $script:Sleepy)).Title) -join '|'
        $t | Should -Match 'after 30 minutes'
        $t | Should -Match 'wired network adapter'
        $t | Should -Not -Match 'Secret NIC'
        ((@(Get-SleepDiagnosis $good $script:Sleepy)).Title -join '|') | Should -Not -Match 'after 30 minutes'
    }
    It 'says so when there are no runs or no power events' {
        $none = New-Summary @() @((New-Power 42 1), (New-Power 107 2))
        ((@(Get-SleepDiagnosis $none $script:NoConfig)).Title -join '|') | Should -Match 'No finished backup run'
        $blind = New-Summary @((New-Run 'Failed' 1)) @()
        $blind.PowerKnown = $false
        ((@(Get-SleepDiagnosis $blind $script:NoConfig)).Title -join '|') | Should -Match 'could not be read'
    }
    It 'plans only what is needed to repair' {
        @(Get-SleepRepairTasks $script:Sleepy).Count | Should -Be 2
        @(Get-SleepRepairTasks $script:NoConfig).Count | Should -Be 0
        @(Get-SleepRepairTasks ([pscustomobject]@{ StandbyAcSeconds = 600; Adapters = @() })).Count | Should -Be 1
        Test-SleepYes 'j' | Should -BeTrue
        Test-SleepYes 'n' | Should -BeFalse
        Test-SleepYes '' | Should -BeFalse
    }
    It 'fails preflight off Windows (exit 10) and reads nothing' {
        Mock Test-PCWatchWindows { $false }
        Mock Read-SleepPowerEvents { throw 'unexpected' }
        $r = Invoke-SleepWatch 10 $null $true $true $false $false $null | ConvertFrom-Json
        $r.ExitCode | Should -Be 10
        Should -Invoke Read-SleepPowerEvents -Times 0
    }
}

Describe 'SleepWatch run' {
    BeforeEach {
        Mock Test-PCWatchWindows { $true }
        Mock Test-PCWatchAdmin { $true }
        Mock Open-ReportFolder { }
        $script:t0 = Get-Date
        Mock Read-SleepPowerEvents { @([pscustomobject]@{ Id = 42; At = $script:t0.AddHours(-30) }, [pscustomobject]@{ Id = 107; At = $script:t0.AddHours(-29) }) }
        Mock Read-SleepRuns { @([pscustomobject]@{ Result = 'Failed'; Start = $script:t0.AddHours(-29.99); End = $script:t0.AddHours(-29.9) },
            [pscustomobject]@{ Result = 'Failed'; Start = $script:t0.AddHours(-29.98); End = $script:t0.AddHours(-29.9) },
            [pscustomobject]@{ Result = 'Failed'; Start = $script:t0.AddHours(-29.97); End = $script:t0.AddHours(-29.9) }) }
        $script:ac = 1800
        $script:nicAllowed = $true
        $script:setAc = New-Object System.Collections.Generic.List[int]
        $script:failStep = $false
        Mock Get-SleepStandbyAcSeconds { $script:ac }
        Mock Set-SleepStandbyAcSeconds { param([int]$Seconds) $script:setAc.Add($Seconds); $script:ac = $Seconds }
        Mock Get-SleepAdapters { @([pscustomobject]@{ Name = 'Secret NIC 7'; Kind = 'wired'; Supported = $true; Allowed = $script:nicAllowed }) }
        $script:failUndo = $false
        $script:stuckNic = $false
        Mock Set-SleepAdapterPower {
            param($Name, [bool]$Allow)
            if ($script:failStep -and -not $Allow) { throw 'cannot change adapter' }
            if ($script:failUndo -and $Allow) { throw 'cannot set adapter back' }
            if (-not $script:stuckNic) { $script:nicAllowed = $Allow }
        }
    }
    It 'diagnoses, writes a report without names or times and changes nothing without -Repair' {
        $dir = Join-Path $TestDrive 'rep1'
        $r = Invoke-SleepWatch 10 $dir $true $true $false $false $null | ConvertFrom-Json
        $r.Verdict | Should -Be 'PROBLEM'
        $r.ExitCode | Should -Be 40
        $r.Repair | Should -BeNullOrEmpty
        $script:setAc.Count | Should -Be 0
        $file = @(Get-ChildItem -LiteralPath $dir -Filter 'SleepWatch-*.json')
        $file.Count | Should -Be 1
        $text = Get-Content -LiteralPath $file[0].FullName -Raw
        $text | Should -Not -Match 'Secret NIC'
        $text | Should -Not -Match '\d{4}-\d\d-\d\dT'
        $text | Should -Match 'MaySwitchOffToSavePower'
    }
    It 'repairs the settings when asked' {
        $r = Invoke-SleepWatch 10 (Join-Path $TestDrive 'rep2') $true $true $false $false $null $true | ConvertFrom-Json
        $r.Repair.Succeeded | Should -BeTrue
        $r.Repair.StandbyNever | Should -BeTrue
        $r.Repair.AdaptersStayOn | Should -BeTrue
        $script:ac | Should -Be 0
        $script:nicAllowed | Should -BeFalse
    }
    It 'sets everything back when a step fails (exit 30)' {
        $script:failStep = $true
        $r = Invoke-SleepWatch 10 (Join-Path $TestDrive 'rep3') $true $true $false $false $null $true | ConvertFrom-Json
        $r.Repair.Succeeded | Should -BeFalse
        $r.Repair.RolledBack | Should -BeTrue
        $r.Repair.RollbackStatus | Should -Be 'Complete'
        $r.ExitCode | Should -Be 30
        $script:ac | Should -Be 1800
        $script:setAc.ToArray() | Should -Be @(0, 1800)
    }
    It 'a failed undo is not reported as rolled back (exit 35)' {
        $script:stuckNic = $true      # disabling "works" but verify finds the adapter unchanged -> rollback
        $script:failUndo = $true
        $r = Invoke-SleepWatch 10 (Join-Path $TestDrive 'rep5') $true $true $false $false $null $true | ConvertFrom-Json
        $r.Repair.Succeeded | Should -BeFalse
        $r.Repair.RolledBack | Should -BeFalse
        $r.Repair.RollbackStatus | Should -Be 'Incomplete'
        $r.ExitCode | Should -Be 35
        $script:ac | Should -Be 1800                 # the other step was still undone
    }
    It 'with -NoRollback the changes stay and nothing claims otherwise' {
        $script:failStep = $true
        $r = Invoke-SleepWatch 10 (Join-Path $TestDrive 'rep6') $true $true $false $true $null $true | ConvertFrom-Json
        $r.Repair.Succeeded | Should -BeFalse
        $r.Repair.RolledBack | Should -BeFalse
        $r.Repair.RollbackStatus | Should -Be 'Skipped'
        $script:ac | Should -Be 0
    }
    It 'the repair text matches what the rollback did' {
        Get-SleepRepairNote $false ([pscustomobject]@{ Status = 'NotNeeded' }) | Should -BeLike 'Repair done*'
        Get-SleepRepairNote $true ([pscustomobject]@{ Status = 'Complete' }) | Should -Be 'Repair failed; the changes were set back.'
        Get-SleepRepairNote $true ([pscustomobject]@{ Status = 'Skipped' }) | Should -BeLike '*-NoRollback*kept*'
        Get-SleepRepairNote $true ([pscustomobject]@{ Status = 'Incomplete'; Failed = @('AdapterAwake'); Kept = @() }) | Should -BeLike '*could not be fully set back (AdapterAwake)*'
        Get-SleepRepairNote $true ([pscustomobject]@{ Status = 'NotNeeded' }) | Should -BeLike '*before anything was changed*'
    }
    It 'refuses to change the sleep timeout when the old value cannot be read' {
        Mock Get-SleepStandbyAcSeconds { $null }
        $t = @(Get-SleepRepairTasks ([pscustomobject]@{ StandbyAcSeconds = 1800; Adapters = @() }))[0]
        { & $t.Run } | Should -Throw '*cannot be read*'
        $script:setAc.Count | Should -Be 0
    }
    It 'asks for an administrator window instead of repairing without one' {
        Mock Test-PCWatchAdmin { $false }
        $r = Invoke-SleepWatch 10 (Join-Path $TestDrive 'rep4') $true $true $false $false $null $true | ConvertFrom-Json
        $r.Repair.Attempted | Should -BeFalse
        $r.Repair.Note | Should -Match 'administrator'
        $script:setAc.Count | Should -Be 0
    }
}

Describe 'Open-ReportFolder' {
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
