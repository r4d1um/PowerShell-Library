# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
#
# Pester 5 tests for Invoke-DiskSpaceWatch.ps1.
# Nothing here reads a real drive or deletes a real file: the drives come from
# tests/fixtures/drives-*.json, folder sizes and deletable old files from a fake PC (hashtable).
# Deleting old temporary files and emptying the Delivery Optimization cache change that fake PC
# (folder sizes go down, free space goes up). The trend file is real JSON in $TestDrive, seeded
# from tests/fixtures/history-*.json. Windows/admin checks, event log writing and notification
# are mocked in PCWatch.Core.
# The engine itself (Preflight/Prepare/Execute/Post, rollback, exit codes), the status files
# and the installer are tested in modules/PCWatch.Core/tests.
# Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

BeforeAll {
    . "$PSScriptRoot/../Invoke-DiskSpaceWatch.ps1"

    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:Now      = [DateTime]::new(2026, 12, 4, 8, 0, 0, [DateTimeKind]::Utc)
    $script:GiB      = [long]1073741824
    $script:DoKey    = 'c:\windows\serviceprofiles\networkservice\appdata\local\microsoft\windows\deliveryoptimization\cache'

    # Windows PowerShell 5.1's ConvertFrom-Json writes a whole array as ONE object to the
    # pipeline, so it is assigned first and enumerated with foreach, never piped on directly.
    function Read-JsonFixture ([string]$File) {
        $parsed = Get-Content -LiteralPath (Join-Path $script:Fixtures $File) -Raw | ConvertFrom-Json
        @(foreach ($x in @($parsed)) { $x })
    }

    function Read-DriveFixture ([string]$File) {
        @(foreach ($d in @(Read-JsonFixture $File)) {
            [pscustomobject]@{ Name = [string]$d.name; Label = [string]$d.label; FileSystem = [string]$d.fileSystem
                               Serial = [string]$d.serial; Size = [long]$d.size; Free = [long]$d.free }
        })
    }

    function Get-Drive ([object[]]$Drives, [string]$Name) { @($Drives | Where-Object Name -eq $Name)[0] }

    # Paths of the fake PC: one spelling for C:\... and C:/..., case does not matter.
    function Get-FakeKey ([string]$Path) { ($Path -replace '/', '\').ToLowerInvariant() }

    function Add-FakeFree ([string]$Name, [long]$Bytes) {
        $d = Get-Drive $script:sys.Drives $Name
        $d.Free += $Bytes
    }

    # A system drive with 8 GB free and what typically fills it; D: and E: are low too.
    function Set-LowPC {
        $script:sys.Drives  = Read-DriveFixture 'drives-low.json'
        $script:sys.Sizes   = @{
            'c:\$recycle.bin'                              = 3 * $script:GiB
            'c:\windows.old'                               = 15 * $script:GiB
            'c:\windows\softwaredistribution\download'     = [long](0.8 * $script:GiB)
            $script:DoKey                                  = 2 * $script:GiB
            'c:\windows\temp'                              = [long](4.2 * $script:GiB)
            'c:\users\ops\appdata\local\temp'              = [long](1.3 * $script:GiB)
            'c:\hiberfil.sys'                              = [long](6.4 * $script:GiB)
        }
        $script:sys.OldTemp = @{
            'c:\windows\temp'                 = 4 * $script:GiB
            'c:\users\ops\appdata\local\temp' = 1 * $script:GiB
        }
    }

    function New-Context ([switch]$NoRepair, [string[]]$Exclude = @()) {
        $ctx = New-ScriptContext -Repair (-not $NoRepair) -MinGB 10 -MinPercent 5 -SystemGB 20 -FullDays 7 `
                   -Exclude $Exclude -Data $script:data
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }

    function New-TestCfg ([int]$MinGB = 10, [int]$MinPercent = 5, [int]$SystemGB = 20) {
        @{ MinFreeGB = $MinGB; MinFreePercent = $MinPercent; SystemMinFreeGB = $SystemGB; FullWithinDays = 7; Exclude = [string[]]@() }
    }
}

# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------
Describe 'Small helpers' {
    It 'reads drive letters in every usual spelling, each once' {
        @(ConvertTo-DriveList @('d', 'E:\', 'D:,f:;g h:')) | Should -Be @('D:', 'E:', 'F:', 'G:', 'H:')
        @(ConvertTo-DriveList @('not-a-drive', '')).Count  | Should -Be 0
        @(ConvertTo-DriveList @()).Count                    | Should -Be 0
    }
    It 'writes sizes in GB or MB' {
        Format-Size (5 * $script:GiB)   | Should -Be '5.0 GB'
        Format-Size (850 * 1048576)     | Should -Be '850 MB'
        Format-Size 0                   | Should -Be '0 MB'
    }
    It 'names a drive with its label, if it has one' {
        Format-DriveName ([pscustomobject]@{ Name = 'C:'; Label = 'System' }) | Should -Be 'drive C: (System)'
        Format-DriveName ([pscustomobject]@{ Name = 'E:'; Label = ' ' })      | Should -Be 'drive E:'
    }
    It 'keys the trend by letter and volume serial' {
        Get-DriveKey ([pscustomobject]@{ Name = 'C:'; Serial = '1A2B3C4D' }) | Should -Be 'C:|1A2B3C4D'
        Get-DriveKey ([pscustomobject]@{ Name = 'C:'; Serial = '' })         | Should -Be 'C:'
    }
    It 'joins Windows paths without checking the drive' {
        Join-WinPath 'C:\Windows\' '\Temp' | Should -Be 'C:\Windows\Temp'
        Join-WinPath 'C:' 'hiberfil.sys'   | Should -Be 'C:\hiberfil.sys'
    }
    It 'stores the monitor settings in the task arguments, optional ones only when given' {
        Get-TaskArguments 30 '' | Should -Be @('-KeepDays', 30, '-MinFreeGB', 10, '-MinFreePercent', 5,
                                               '-SystemMinFreeGB', 20, '-FullWithinDays', 7)
        Get-TaskArguments 30 'https://notify.example.invalid/t' $true 15 3 25 14 @('e', 'F:') |
            Should -Be @('-KeepDays', 30, '-MinFreeGB', 15, '-MinFreePercent', 3, '-SystemMinFreeGB', 25,
                         '-FullWithinDays', 14, '-NoRepair', '-ExcludeDrives', 'E:,F:', '-NotifyUrl', 'https://notify.example.invalid/t')
    }
    It 'stores -EnableCleanup in the task only when asked, and -NoRepair wins' {
        Get-TaskArguments 30 '' $false 10 5 20 7 @() $true | Should -Contain '-EnableCleanup'
        Get-TaskArguments 30 '' $false 10 5 20 7 @() $false | Should -Not -Contain '-EnableCleanup'
        Get-TaskArguments 30 '' $true 10 5 20 7 @() $true | Should -Not -Contain '-EnableCleanup'
        Get-TaskArguments 30 '' $true 10 5 20 7 @() $true | Should -Contain '-NoRepair'
        Get-TaskArguments 30 '' | Should -Not -Contain '-EnableCleanup'        # an existing call without the new value
    }
    It 'the cleanup is enabled only with -EnableCleanup and never with -NoRepair' {
        Get-CleanupEnabled $false $false | Should -BeFalse
        Get-CleanupEnabled $true  $false | Should -BeTrue
        Get-CleanupEnabled $false $true  | Should -BeFalse
        Get-CleanupEnabled $true  $true  | Should -BeFalse
    }
    It 'has every state the PCWatch.Core installer needs' {
        { New-PCWatchInstallContext -StateType ([State]) -Name 'DiskSpaceWatch' -ScriptPath $PSCommandPath `
            -DataDir (Join-Path $TestDrive 'install-check') } | Should -Not -Throw
        { New-PCWatchUninstallContext -StateType ([State]) -Name 'DiskSpaceWatch' } | Should -Not -Throw
    }
}

Describe 'Low drives' {
    It 'a healthy PC has no finding' {
        @(Get-DriveFindings (Read-DriveFixture 'drives-healthy.json') (New-TestCfg) 'C:').Count | Should -Be 0
    }
    It 'the system drive by its GB limit, big drives by percent' {
        @(Get-DriveFindings (Read-DriveFixture 'drives-low.json') (New-TestCfg) 'C:') | Should -Be @(
            'drive C: (System) has less than 20 GB free - Windows updates and programs may fail',
            'drive D: (Data) is more than 95 % full',
            'drive E: is more than 95 % full')
    }
    It 'a small drive by its GB limit' {
        $small = [pscustomobject]@{ Name = 'F:'; Label = 'Stick'; Size = 32 * $script:GiB; Free = 7 * $script:GiB }
        @(Get-DriveFindings @($small) (New-TestCfg) 'C:') | Should -Be @('drive F: (Stick) has less than 10 GB free')
    }
    It 'the system drive uses the larger of -MinFreeGB and -SystemMinFreeGB' {
        $c = [pscustomobject]@{ Name = 'C:'; Label = ''; Size = 500 * $script:GiB; Free = 25 * $script:GiB }
        @(Get-DriveFindings @($c) (New-TestCfg -MinGB 30 -SystemGB 20) 'C:') |
            Should -Be @('drive C: has less than 30 GB free - Windows updates and programs may fail')
        @(Get-DriveFindings @($c) (New-TestCfg -MinGB 10 -SystemGB 20) 'C:').Count | Should -Be 0
    }
    It 'a drive without a size is never low' {
        Test-DriveLow ([pscustomobject]@{ Name = 'X:'; Size = 0; Free = 0 }) (New-TestCfg) 'C:' | Should -BeFalse
    }
}

Describe 'Trend' {
    BeforeAll {
        $script:filling = Read-SpaceHistory (Join-Path $script:Fixtures 'history-filling.json')
    }

    It 'reads the trend file, a missing or broken one is no history' {
        $script:filling.Keys.Count           | Should -Be 3
        $script:filling['C:|1A2B3C4D'].Count | Should -Be 3
        (Read-SpaceHistory (Join-Path $script:Fixtures 'history-broken.json')).Count  | Should -Be 0
        (Read-SpaceHistory (Join-Path $script:Fixtures 'does-not-exist.json')).Count | Should -Be 0
    }
    It 'adds a sample and drops old samples, future ones and drives without samples' {
        $h = Read-SpaceHistory (Join-Path $script:Fixtures 'history-filling.json')
        $h['C:|1A2B3C4D'].Add([pscustomobject]@{ T = (ConvertTo-UnixSeconds $script:Now) + 3600; Free = 1 })
        Add-SpaceSample $h 'C:|1A2B3C4D' (120 * $script:GiB) $script:Now
        @($h.Keys | Sort-Object)  | Should -Be @('C:|1A2B3C4D', 'D:|5E6F7A8B')
        $h['C:|1A2B3C4D'].Count   | Should -Be 4
        $h['C:|1A2B3C4D'][3].Free | Should -Be (120 * $script:GiB)
        $h['D:|5E6F7A8B'].Count   | Should -Be 2
    }
    It 'computes the loss per day from the oldest sample of the last 7 days' {
        $h = Read-SpaceHistory (Join-Path $script:Fixtures 'history-filling.json')
        Add-SpaceSample $h 'C:|1A2B3C4D' (120 * $script:GiB) $script:Now
        Get-SpaceLossPerDay @($h['C:|1A2B3C4D']) $script:Now | Should -Be (20 * $script:GiB)
    }
    It 'no trend for less than a day, a gain or a loss under 1 GB' {
        $t = ConvertTo-UnixSeconds $script:Now
        Get-SpaceLossPerDay @([pscustomobject]@{ T = $t - 3600; Free = 50 * $script:GiB },
                              [pscustomobject]@{ T = $t; Free = 10 * $script:GiB }) $script:Now | Should -BeNullOrEmpty
        Get-SpaceLossPerDay @([pscustomobject]@{ T = $t - 172800; Free = 10 * $script:GiB },
                              [pscustomobject]@{ T = $t; Free = 50 * $script:GiB }) $script:Now | Should -BeNullOrEmpty
        Get-SpaceLossPerDay @([pscustomobject]@{ T = $t - 172800; Free = 50 * $script:GiB },
                              [pscustomobject]@{ T = $t; Free = 50 * $script:GiB - 1048576 }) $script:Now | Should -BeNullOrEmpty
        Get-SpaceLossPerDay @([pscustomobject]@{ T = $t; Free = 1 }) $script:Now | Should -BeNullOrEmpty
    }
    It 'reports a drive that is full within -FullWithinDays' {
        $c = [pscustomobject]@{ Name = 'C:'; Label = 'System'; Size = 238 * $script:GiB; Free = 120 * $script:GiB }
        @(Get-TrendFindings $c (20 * $script:GiB) 7) | Should -Be @('drive C: (System) fills up within 7 days at the rate of the last days')
        @(Get-TrendFindings $c (10 * $script:GiB) 7).Count | Should -Be 0
        @(Get-TrendFindings $c $null 7).Count              | Should -Be 0
        @(Get-TrendFindings $c (200 * $script:GiB) 1)      | Should -Be @('drive C: (System) fills up within 1 day at the rate of the last days')
    }
    It 'writes the trend file under a temporary name and reads back what it wrote' {
        $path = Join-Path $TestDrive 'trend/history.json'
        $h = Read-SpaceHistory (Join-Path $script:Fixtures 'history-filling.json')
        Save-SpaceHistory $path $h
        Test-Path -LiteralPath "$path.tmp" | Should -BeFalse
        $back = Read-SpaceHistory $path
        $back.Keys.Count              | Should -Be 3
        $back['C:|1A2B3C4D'][2].Free  | Should -Be (140 * $script:GiB)
        $back['C:|00000000'].Count    | Should -Be 1
    }
}

Describe 'Space users' {
    It 'names those over 1 GB, alphabetical' {
        $c = [pscustomobject]@{ Name = 'C:'; Label = 'System' }
        $users = @(
            [pscustomobject]@{ Name = 'Windows.old'; Bytes = 15 * $script:GiB }
            [pscustomobject]@{ Name = 'temporary files'; Bytes = 500 * 1048576 }
            [pscustomobject]@{ Name = 'Recycle Bin'; Bytes = 3 * $script:GiB }
            [pscustomobject]@{ Name = 'hibernation file'; Bytes = 7 * $script:GiB })
        @(Get-SpaceUserFindings $c $users) |
            Should -Be @('known space users on drive C: (more than 1 GB each): hibernation file, Recycle Bin, Windows.old')
        @(Get-SpaceUserFindings $c @([pscustomobject]@{ Name = 'Recycle Bin'; Bytes = 1 })).Count | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
# Whole monitor runs against a fake PC
# ---------------------------------------------------------------------------
Describe 'Monitor run (fake PC)' {
    BeforeEach {
        $script:sys = @{
            Drives  = Read-DriveFixture 'drives-healthy.json'
            Sizes   = @{}          # folder or file (Get-FakeKey) -> bytes
            OldTemp = @{}          # temp folder (Get-FakeKey) -> bytes older than 7 days
            DoWorks = $true        # does Delete-DeliveryOptimizationCache work?
        }
        $script:data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))
        $script:history = Join-Path $script:data 'history.json'

        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $true }
        Mock -ModuleName PCWatch.Core Test-PCWatchAdmin   { $true }
        Mock -ModuleName PCWatch.Core Write-PCWatchEvent {}
        Mock -ModuleName PCWatch.Core Send-PCWatchNotification {}
        Mock Get-UtcNow          { $script:Now }
        Mock Get-SystemDriveName { 'C:' }
        Mock Get-WindowsFolder   { 'C:\Windows' }
        Mock Get-UserTempFolders { @('C:\Users\ops\AppData\Local\Temp') }
        Mock Get-LocalDrives {
            @(foreach ($d in $script:sys.Drives) {
                [pscustomobject]@{ Name = $d.Name; Label = $d.Label; FileSystem = $d.FileSystem; Serial = $d.Serial; Size = $d.Size; Free = $d.Free }
            })
        }
        Mock Get-PathSize {
            $k = Get-FakeKey $Path
            if ($script:sys.Sizes.ContainsKey($k)) { [long]$script:sys.Sizes[$k] } else { [long]0 }
        }
        Mock Remove-OldFiles {
            $k = Get-FakeKey $Folder
            [long]$n = 0
            if ($script:sys.OldTemp.ContainsKey($k)) {
                $n = $script:sys.OldTemp[$k]
                $script:sys.OldTemp[$k] = 0
                $script:sys.Sizes[$k] -= $n
                Add-FakeFree 'C:' $n
            }
            $n
        }
        Mock Clear-DeliveryOptimizationCache {
            if (-not $script:sys.DoWorks) { throw 'The service cannot be started' }
            $n = [long]$script:sys.Sizes[$script:DoKey]
            $script:sys.Sizes[$script:DoKey] = 0
            Add-FakeFree 'C:' $n
        }
    }

    It 'a healthy PC: all green, mask 0x1F, nothing deleted, no findings, the trend file started' {
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        [long]$ctx.State    | Should -Be 0x1F
        $ctx.Repairs.Count  | Should -Be 0
        $ctx.Findings.Count | Should -Be 0
        Should -Invoke Remove-OldFiles                 -Times 0 -Exactly
        Should -Invoke Clear-DeliveryOptimizationCache -Times 0 -Exactly
        Should -Invoke Get-PathSize                    -Times 0 -Exactly
        $h = Read-SpaceHistory $script:history
        @($h.Keys | Sort-Object) | Should -Be @('C:|1A2B3C4D', 'D:|5E6F7A8B')
    }

    It 'a full system drive: old temp files and the cache are deleted, what is still low is reported' {
        Set-LowPC
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        [long]$ctx.State | Should -Be 0x1F
        @($ctx.Repairs)  | Should -Be @(
            'deleted temporary files older than 7 days on C: (freed 5.0 GB)',
            'emptied the Delivery Optimization cache on C: (freed 2.0 GB)')
        @($ctx.Findings) | Should -Be @(
            'drive C: (System) has less than 20 GB free - Windows updates and programs may fail',
            'drive D: (Data) is more than 95 % full',
            'drive E: is more than 95 % full',
            'known space users on drive C: (more than 1 GB each): hibernation file, Recycle Bin, Windows.old')
        (Get-Drive $script:sys.Drives 'C:').Free | Should -Be (15 * $script:GiB)
        Should -Invoke Remove-OldFiles -Times 3 -Exactly -ParameterFilter { $Days -eq 7 }
    }

    It 'when the cleanup frees enough, the system drive is no finding any more' {
        Set-LowPC
        (Get-Drive $script:sys.Drives 'C:').Free = 18 * $script:GiB
        $ctx  = New-Context -Exclude @('D:,E:')
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode       | Should -Be 0
        $ctx.Repairs.Count  | Should -Be 2
        $ctx.Findings.Count | Should -Be 0
    }

    It 'only other drives low: nothing is deleted, they are reported; -ExcludeDrives leaves one out' {
        Set-LowPC
        (Get-Drive $script:sys.Drives 'C:').Free = 100 * $script:GiB
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @('drive D: (Data) is more than 95 % full', 'drive E: is more than 95 % full')
        Should -Invoke Remove-OldFiles -Times 0 -Exactly

        $ctx  = New-Context -Exclude @('e')
        $null = Invoke-PCWatchRun $ctx
        @($ctx.Findings) | Should -Be @('drive D: (Data) is more than 95 % full')
    }

    It 'the default run only reports: a full system drive deletes nothing (exit 0)' {
        Set-LowPC
        $ctx  = New-ScriptContext -MinGB 10 -MinPercent 5 -SystemGB 20 -FullDays 7 -Exclude @('D:', 'E:') -Data $script:data
        $ctx.Json = $true
        $ctx.Cfg.NoRepair | Should -BeTrue
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings).Count | Should -BeGreaterThan 0
        Should -Invoke Remove-OldFiles                 -Times 0 -Exactly
        Should -Invoke Clear-DeliveryOptimizationCache -Times 0 -Exactly
    }
    It 'explicitly enabled, -PreflightOnly and -WhatIf still delete nothing' {
        Set-LowPC
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx -PreflightOnly
        Should -Invoke Remove-OldFiles -Times 0 -Exactly
        $ctx2 = New-Context
        $null = Invoke-PCWatchRun $ctx2 -WhatIf
        Should -Invoke Remove-OldFiles                 -Times 0 -Exactly
        Should -Invoke Clear-DeliveryOptimizationCache -Times 0 -Exactly
    }
    It 'with -NoRepair nothing is deleted and every space user shows (exit 0)' {
        Set-LowPC
        $ctx  = New-Context -NoRepair -Exclude @('D:', 'E:')
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode      | Should -Be 0
        $ctx.Repairs.Count | Should -Be 0
        @($ctx.Findings)   | Should -Be @(
            'drive C: (System) has less than 20 GB free - Windows updates and programs may fail',
            'known space users on drive C: (more than 1 GB each): Delivery Optimization cache, hibernation file, Recycle Bin, temporary files, Windows.old')
        Should -Invoke Remove-OldFiles                 -Times 0 -Exactly
        Should -Invoke Clear-DeliveryOptimizationCache -Times 0 -Exactly
        Test-Path -LiteralPath $script:history | Should -BeTrue
    }

    It 'a drive that loses 20 GB a day is reported before it is low' {
        New-Item -ItemType Directory -Path $script:data -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Fixtures 'history-filling.json') -Destination $script:history
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @('drive C: (System) fills up within 7 days at the rate of the last days')
        $h = Read-SpaceHistory $script:history
        $h['C:|1A2B3C4D'].Count       | Should -Be 4
        $h.ContainsKey('C:|00000000') | Should -BeFalse
    }

    It 'a broken trend file starts afresh, without a finding' {
        New-Item -ItemType Directory -Path $script:data -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Fixtures 'history-broken.json') -Destination $script:history
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.Findings.Count | Should -Be 0
        (Read-SpaceHistory $script:history)['C:|1A2B3C4D'].Count | Should -Be 1
    }

    It 'a trend file that can not be written is a finding, the run stays green' {
        Mock Save-SpaceHistory { throw 'Access to the path is denied.' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode    | Should -Be 0
        @($ctx.Findings) | Should -Be @('could not update the trend file: Access to the path is denied.')
    }

    It 'the cache can not be emptied: only the temp files count, the run stays green' {
        Set-LowPC
        $script:sys.DoWorks = $false
        $ctx  = New-Context -Exclude @('D:', 'E:')
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode   | Should -Be 0
        @($ctx.Repairs) | Should -Be @('deleted temporary files older than 7 days on C: (freed 5.0 GB)')
    }

    It 'a failed run keeps what was deleted (rollback KEEP, exit 30)' {
        Set-LowPC
        Mock Get-SpaceStatus { throw 'boom' }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode               | Should -Be 30
        $ctx.Rollback['SpaceFreed'] | Should -Be 'KEEP'
    }

    It 'no watched drive: stops in Preflight (exit 10)' {
        $ctx  = New-Context -Exclude @('C:', 'D:')
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
        Should -Invoke Remove-OldFiles -Times 0 -Exactly
    }

    It 'not on Windows: stops in Preflight (exit 10)' {
        Mock -ModuleName PCWatch.Core Test-PCWatchWindows { $false }
        $ctx  = New-Context
        $null = Invoke-PCWatchRun $ctx
        $ctx.ExitCode | Should -Be 10
    }

    It 'as the scheduled task runs it: findings go to the event log every run, notified only when they change' {
        Set-LowPC
        (Get-Drive $script:sys.Drives 'C:').Free = 100 * $script:GiB
        foreach ($run in 1..2) {
            $ctx  = New-Context
            $null = Invoke-PCWatchScript -Context $ctx -Name 'DiskSpaceWatch' -Version $script:Version -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Disk space OK' -Json
            $ctx.ExitCode | Should -Be 0
        }
        $last = Get-Content -LiteralPath (Join-Path $script:data 'last.json') -Raw | ConvertFrom-Json
        $last.script            | Should -Be 'DiskSpaceWatch'
        $last.version           | Should -Be $script:Version
        @($last.findings).Count | Should -Be 2
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter {
            $Source -eq 'DiskSpaceWatch' -and $Type -eq 'Warning' -and $Id -eq 1003 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 1 -Exactly
    }

    It 'every cleanup is notified, also when the findings stay the same' {
        foreach ($run in 1..2) {
            Set-LowPC
            $ctx  = New-Context -Exclude @('D:', 'E:')
            $null = Invoke-PCWatchScript -Context $ctx -Name 'DiskSpaceWatch' -DataDir $script:data `
                        -NotifyUrl 'https://notify.example.invalid/topic' -OkText 'Disk space OK' -Json
        }
        Should -Invoke -ModuleName PCWatch.Core Write-PCWatchEvent -Times 2 -Exactly -ParameterFilter { $Id -eq 1001 }
        Should -Invoke -ModuleName PCWatch.Core Send-PCWatchNotification -Times 2 -Exactly
    }
}
