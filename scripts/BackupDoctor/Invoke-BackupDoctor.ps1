#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    One guided run that finds out why Acronis backups to a network share fail.
.DESCRIPTION
    Read-only. Runs AcronisLogWatch (what do the Acronis logs say?) and BackupWatch (is the
    share reachable right now, and what did Windows log?), finds the backup target in the
    Acronis logs for you, and turns both results into a short diagnosis in plain words with
    numbered next steps. Starts the two scripts from the same folder tree; nothing is
    installed, repaired or uploaded. The optional report holds fixed labels and counts only.
.PARAMETER Server
    DNS name of the backup target. Default: found in the Acronis logs, you confirm it.
.PARAMETER Share
    Share name only (a full \\server\share is accepted). Default: found in the Acronis logs.
.PARAMETER IPv4
    IPv4 address of the NAS. Default: you are asked; Enter takes what the name resolves to.
.PARAMETER Days
    How many days of history to read (1-30). Default 10.
.PARAMETER Samples
    How many times to probe the share (1-20). Default 3.
.PARAMETER IntervalSeconds
    Pause between probes (1-600). Default 20.
.PARAMETER ReportDir
    Folder for the report. Default: %LOCALAPPDATA%\BackupDoctor. A new file per run.
.PARAMETER Repair
    Also repair the Acronis service: start "Acronis Managed Machine Service Mini" if it is
    stopped and tell Windows to restart it after a crash (three tries, one minute apart).
    Needs an administrator window (use Start-BackupDoctor-Repair.cmd). Asks before it changes
    anything; if a step fails, everything this run changed is undone.
.PARAMETER NoOpen
    Do not open the folder of the new report in the Explorer.
.PARAMETER Yes
    Ask nothing: use the most frequent target found and the name's IPv4.
.PARAMETER Json
    Print one JSON object instead of the screen. Implies -Yes.
.PARAMETER PreflightOnly
    Only check Windows and that the other scripts are present.
.PARAMETER NoRollback
    Kept for the common interface; there is nothing to roll back.
.OUTPUTS
    Exit code 0 no problem found, 10 preflight, 40 problems or hints to review.
.EXAMPLE
    .\Invoke-BackupDoctor.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Server, [string]$Share, [string]$IPv4,
    [ValidateRange(1,30)][int]$Days = 10,
    [ValidateRange(1,20)][int]$Samples = 3,
    [ValidateRange(1,600)][int]$IntervalSeconds = 20,
    [string]$ReportDir, [switch]$Repair, [switch]$Yes, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen
)
$script:Version = '1.4.1'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum DoctorState {
    None = 0
    Windows = 1
    ToolsFound = 2
    Diagnosed = 4
    ServiceRecoverySet = 8
    ServiceStarted = 16
}

$script:MiniService = 'mmsminisrv'
$script:SchedulerService = 'AcrSch2Svc'

function Find-BackupTargets ($Text) {
    # Return the destinations a log mentions, most frequent first. Names only, no paths.
    $found = @{}
    foreach ($m in [regex]::Matches($Text, '(?:nas://|smb://|\\\\)([A-Za-z0-9][A-Za-z0-9.-]{0,252})[/\\]([\w$-][\w$.-]{0,79})')) {
        $name = $m.Groups[1].Value
        $folder = $m.Groups[2].Value.TrimEnd('.')
        if (!$folder) { continue }
        $key = $name.ToLowerInvariant() + '|' + $folder
        if (!$found.ContainsKey($key)) { $found[$key] = [pscustomobject]@{ Server = $name; Share = $folder; Count = 0 } }
        $found[$key].Count++
    }
    return @($found.Values | Sort-Object @{ Expression = 'Count'; Descending = $true }, Server, Share)
}

function Read-BackupDoctorTargets ($LogRoot, $Since) {
    $all = @{}
    foreach ($sub in 'ti_demon', 'backup_worker') {
        $dir = Join-Path $LogRoot $sub
        if (!(Test-Path -LiteralPath $dir -PathType Container)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $dir -File -Filter '*.log' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Since -and $_.Length -le 64MB })) {
            try {
                foreach ($t in (Find-BackupTargets ([IO.File]::ReadAllText($file.FullName)))) {
                    $key = $t.Server.ToLowerInvariant() + '|' + $t.Share
                    if (!$all.ContainsKey($key)) { $all[$key] = [pscustomobject]@{ Server = $t.Server; Share = $t.Share; Count = 0 } }
                    $all[$key].Count += $t.Count
                }
            } catch { continue }
        }
    }
    return @($all.Values | Sort-Object @{ Expression = 'Count'; Descending = $true }, Server, Share)
}

function Test-BackupDoctorIPv4 ($Name) { return [bool]($Name -match '^\d{1,3}(\.\d{1,3}){3}$') }

function Test-FailureActionsRestart ($Bytes) {
    # Windows stores a service's recovery actions as: reset period, 2 pointers, action count,
    # offset, then 8 bytes per action (type, delay). Type 1 is "restart the service".
    $b = @($Bytes)
    if ($b.Count -lt 20) { return $false }
    $count = [BitConverter]::ToInt32([byte[]]$b, 12)
    for ($i = 0; $i -lt $count; $i++) {
        $off = 20 + 8 * $i
        if ($off + 4 -gt $b.Count) { break }
        if ([BitConverter]::ToInt32([byte[]]$b, $off) -eq 1) { return $true }
    }
    return $false
}

function Get-AcronisFailureBytes ($Name) {
    try { return (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name FailureActions -ErrorAction Stop).FailureActions }
    catch { return $null }
}

function Get-AcronisServiceInfo ($Name) {
    $svc = @(Get-Service -Name $Name -ErrorAction SilentlyContinue)
    if (!$svc.Count) { return [pscustomobject]@{ Name = $Name; Found = $false; Status = 'NotFound'; StartType = ''; RestartOnCrash = $false } }
    return [pscustomobject]@{
        Name = $Name; Found = $true; Status = [string]$svc[0].Status; StartType = [string]$svc[0].StartType
        RestartOnCrash = (Test-FailureActionsRestart (Get-AcronisFailureBytes $Name))
    }
}

function ConvertTo-CrashSignature ($Record) {
    # Application event 1000 carries: app, app version, timestamp, module, module version,
    # timestamp, exception code, fault offset. Positions do not depend on the Windows language.
    $p = @($Record.Properties | ForEach-Object { [string]$_.Value })
    if ($p.Count -lt 8 -or $p[0] -notlike 'mms_mini*') { return $null }
    return [pscustomobject]@{ App = $p[0]; Version = $p[1]; Module = $p[3]; Code = $p[6]; Offset = $p[7] }
}

function Group-CrashSignatures ($Signatures) {
    $groups = @{}
    foreach ($sig in @($Signatures | Where-Object { $null -ne $_ })) {
        $key = '{0}|{1}|{2}|{3}|{4}' -f $sig.App, $sig.Version, $sig.Module, $sig.Code, $sig.Offset
        if (!$groups.ContainsKey($key)) { $groups[$key] = [pscustomobject]@{ App = $sig.App; Version = $sig.Version; Module = $sig.Module; Code = $sig.Code; Offset = $sig.Offset; Count = 0 } }
        $groups[$key].Count++
    }
    return @($groups.Values | Sort-Object @{ Expression = 'Count'; Descending = $true })
}

function Read-AcronisCrashes ($Days) {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction Stop)
        return @(Group-CrashSignatures ($events | ForEach-Object { ConvertTo-CrashSignature $_ }))
    } catch { return @() }
}

function Set-AcronisRestartOnCrash ($Name) {
    & sc.exe failure $Name reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set the restart-after-crash recovery action' }
}

function Restore-AcronisFailureBytes ($Name, $Bytes) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if ($null -eq $Bytes) {
        # nothing there before this run: remove what the run wrote (a failure is not hidden)
        if (Get-ItemProperty -LiteralPath $key -Name FailureActions -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $key -Name FailureActions -ErrorAction Stop }
    } else { Set-ItemProperty -LiteralPath $key -Name FailureActions -Value ([byte[]]$Bytes) -Type Binary }
}

function Get-DoctorRepairTasks ($Info) {
    # Plan from the service's state: restart-after-crash first, then start it. Both undoable.
    # The blocks read $script:RepairService instead of closing over a variable: a closure
    # (GetNewClosure) could no longer see this script's functions when the engine runs it.
    if (!$Info -or !$Info.Found) { return @() }
    $script:RepairService = $Info.Name
    $tasks = @()
    if (!$Info.RestartOnCrash) {
        $tasks += @{ State = [DoctorState]::ServiceRecoverySet; Phase = 'Execute'
            Run = { $script:PrevFailureActions = Get-AcronisFailureBytes $script:RepairService; Set-AcronisRestartOnCrash $script:RepairService }
            Verify = { (Get-AcronisServiceInfo $script:RepairService).RestartOnCrash }
            Undo = { Restore-AcronisFailureBytes $script:RepairService $script:PrevFailureActions } }
    }
    if ($Info.Status -ne 'Running') {
        $tasks += @{ State = [DoctorState]::ServiceStarted; Phase = 'Execute'
            Run = { Start-Service -Name $script:RepairService -ErrorAction Stop }
            Verify = { Start-Sleep -Seconds 3; (Get-AcronisServiceInfo $script:RepairService).Status -eq 'Running' }
            Undo = { Stop-Service -Name $script:RepairService -Force -ErrorAction Stop } }
    }
    return $tasks
}

function Get-DoctorRepairNote ([bool]$Failed, $Rollback) {
    if (!$Failed) { return 'Repair done: the service runs and restarts after a crash.' }
    switch ($Rollback.Status) {
        'Complete'   { 'Repair failed; the changes were undone.' }
        'Skipped'    { 'Repair failed; -NoRollback was given, so the changes were kept.' }
        'Incomplete' { 'Repair failed and could not be fully undone ({0}); check the Acronis service settings.' -f ((@($Rollback.Failed) + @($Rollback.Kept)) -join ', ') }
        default      { 'Repair failed before anything was changed.' }
    }
}

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    # Show the new report in Explorer (selected), so it is easy to find and send.
    # Never in -Json runs, with -NoOpen, off Windows or without a desktop session.
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

function Test-DoctorYes ($Answer) { return [bool]($Answer -match '^\s*(y|yes|j|ja)\s*$') }

function Get-DoctorRows ($Result, $Prefix) {
    if (!$Result -or !$Result.Checks) { return @() }
    return @($Result.Checks | Where-Object { $_.Check -like "$Prefix*" })
}

function Get-DoctorCount ($Rows) {
    $n = 0
    foreach ($r in $Rows) { if ($null -ne $r) { $n += [int]$r.Count } }
    return $n
}

function Get-BackupDiagnosis ($Acronis, $Backup, $Extra = $null) {
    # Acronis and Backup are the parsed -Json results of AcronisLogWatch / BackupWatch (or $null).
    # Extra holds what the doctor read itself: Services and Crashes (or $null).
    $out = [Collections.Generic.List[object]]::new()
    $add = { param($Level, $Title, $Actions) $out.Add([pscustomobject]@{ Level = $Level; Title = $Title; Actions = @($Actions) }) }

    $ports = @(Get-DoctorRows $Backup 'TCP 445 / supplied IPv4')
    $portFail = @($ports | Where-Object Status -eq 'FAIL').Count
    $portOk = @($ports | Where-Object Status -eq 'PASS').Count
    $names = @(Get-DoctorRows $Backup 'Name resolution')
    $nameFail = @($names | Where-Object Status -eq 'FAIL').Count
    $nameOk = @($names | Where-Object Status -eq 'PASS').Count
    $share = @(Get-DoctorRows $Backup 'Share metadata')
    $shareFail = @($share | Where-Object Status -eq 'FAIL').Count

    if ($ports.Count -and $portFail -and !$portOk) {
        & $add 'PROBLEM' 'The NAS does not answer on the file-sharing port (445), in every probe.' @(
            'Check that the NAS is switched on and not in standby, and that its network cable or Wi-Fi is fine.',
            'Open the NAS address in the browser or ping it from this PC. If that fails too, the problem is the network, not Acronis.',
            'Check that the IP address entered is still the NAS address (the router may have given it a new one).')
    } elseif ($ports.Count -and $portFail) {
        & $add 'PROBLEM' 'The NAS answers only some of the time.' @(
            'Switch off hibernation or energy saving on the NAS (disks and network), so it is awake when the backup starts.',
            'Use a network cable instead of Wi-Fi for the PC and the NAS if you can.',
            'On this PC: Device Manager > network adapter > Power Management > untick "Allow the computer to turn off this device".')
    }
    if ($names.Count -and $nameFail -and $portOk) {
        $title = if ($nameOk) { 'Name lookup of the NAS fails at times, while its address works.' } else { 'The NAS name cannot be resolved, but its address works.' }
        & $add 'PROBLEM' $title @(
            'This matches Acronis error 0x80070035 (network path not found): the name fails, not the NAS.',
            'Give the NAS a fixed address in the router (FRITZ!Box: Home Network > Network > the NAS > always assign the same IPv4 address).',
            'In Acronis, set the destination again using the NAS IP address instead of its name, or add the name to the hosts file.')
    }
    if (@(Get-DoctorRows $Backup 'Expected IPv4 missing').Count) {
        & $add 'PROBLEM' 'The NAS name points to a different address than the one you gave.' @(
            'Either the NAS got a new address or the name is outdated. Check the NAS address in the router.',
            'Give the NAS a fixed address and flush the name cache: ipconfig /flushdns.')
    }
    $authEvents = (Get-DoctorCount (Get-DoctorRows $Backup 'SMB authentication / 31001')) -gt 0
    $authCodes = @(Get-DoctorRows $Acronis 'Error 0x8007052E').Count + @(Get-DoctorRows $Acronis 'Error 0x80070005').Count
    if ($shareFail -and $portOk) {
        if ($authEvents -or $authCodes) {
            & $add 'PROBLEM' 'The port answers, but the account cannot open the share, and sign-in errors were logged.' @(
                'Check the user name and password saved in Acronis for this destination.',
                'Check on the NAS that this user may read and write the share.')
        } else {
            & $add 'HINT' 'This Windows account cannot open the share (Acronis uses its own saved sign-in, so this alone proves nothing).' @(
                'Open the NAS share in the Explorer. If it opens without a password question, check the sign-in saved in Acronis.',
                'If Windows asks for a password there, that is normal when only Acronis knows it: no action needed.')
        }
    }
    if ((Get-DoctorCount (Get-DoctorRows $Backup 'SMB authentication / 31001')) -gt 0) {
        & $add 'PROBLEM' 'Windows logged sign-in failures to the NAS (event 31001).' @(
            'The saved password is probably wrong or was changed on the NAS. Enter it again in Acronis.')
    }
    if ((Get-DoctorCount (Get-DoctorRows $Backup 'SMB connectivity / 30800')) -gt 0) {
        & $add 'HINT' 'Windows logged name lookup failures for the NAS (event 30800).' @(
            'Same cause as above: use a fixed address and the IP in Acronis.')
    }
    if ((Get-DoctorCount (Get-DoctorRows $Backup 'SMB connectivity / 30804')) -gt 0) {
        & $add 'HINT' 'Windows logged dropped connections to the NAS (event 30804).' @(
            'The NAS or the network cut the connection during a transfer: see the standby and cable advice above.')
    }
    $sleepCount = (Get-DoctorCount (Get-DoctorRows $Backup 'Power transitions / PC / 42')) + (Get-DoctorCount (Get-DoctorRows $Backup 'Power transitions / PC / 506'))
    $networkErrors = @(Get-DoctorRows $Acronis 'Error 0x80070035').Count -gt 0
    $corrFailed = @(Get-DoctorRows $Backup 'Failed runs during sleep')
    $corrOk = @(Get-DoctorRows $Backup 'Completed runs during sleep')
    $failedRuns = @(Get-DoctorRows $Backup 'Run ' | Where-Object Status -eq 'FAIL').Count
    $sleepFix = @(
        'Settings > System > Power: set Sleep to "Never" while plugged in, at least around the backup time.',
        'In Acronis, look at the backup schedule: start the backup when the PC is on, and run missed backups at the next start.',
        'Network adapter in Device Manager > Power Management: untick "Allow the computer to turn off this device".')
    if ($corrFailed.Count -and $corrOk.Count) {
        $nf = Get-DoctorCount $corrFailed
        $nc = Get-DoctorCount $corrOk
        if ($nf -ge 1 -and (2 * $nf) -ge $failedRuns -and $nc -eq 0) {
            & $add 'PROBLEM' ('Confirmed: {0} of {1} failed backups started while the PC slept or just woke up; no successful backup did.' -f $nf, $failedRuns) $sleepFix
        } elseif ($nf -ge 1) {
            & $add 'HINT' ('Some failed backups ({0} of {1}) started while the PC slept or just woke up, but others did not, or successful ones did too.' -f $nf, $failedRuns) $sleepFix
        } elseif ($failedRuns -ge 3) {
            & $add 'HINT' 'The failed backups do not line up with sleep: none started while the PC slept or just woke up.' @(
                'Sleep is probably not the cause. Look at the service crashes and the Acronis error codes.')
        }
    } elseif ($sleepCount -gt 0 -and $networkErrors -and $portOk -and !$portFail) {
        & $add 'PROBLEM' 'The NAS is fine, but the PC sleeps or wakes often, and the backups fail with "network path not found". Most likely they run while the PC sleeps or just wakes up.' $sleepFix
    } elseif ($sleepCount -gt 0) {
        & $add 'HINT' 'The PC went to sleep or woke up during this period.' @(
            'A backup that runs while the PC sleeps fails. Set Sleep to "Never" while plugged in, or schedule the backup for when the PC is on.')
    }
    $stopped = @(Get-DoctorRows $Backup 'Service not running / ') + @(Get-DoctorRows $Backup 'Service not found / ')
    if (@(Get-DoctorRows $Backup 'Scheduler and managed service' | Where-Object Status -eq 'FAIL').Count -or $stopped.Count) {
        $which = ($stopped | ForEach-Object { ($_.Check -split ' / ')[-1] }) -join ', '
        $what = if ($which) { "An Acronis service is not running ($which)." } else { 'An Acronis service is not running.' }
        & $add 'PROBLEM' $what @(
            'Easiest: double-click Start-BackupDoctor-Repair.cmd. It starts the service and makes Windows restart it after a crash.',
            'By hand: start the service in Services (services.msc), or restart the PC. If it stops again, see the crash hint.')
    }
    $crashes = @()
    if ($Extra -and $Extra.Crashes) { $crashes = @($Extra.Crashes) }
    if ($crashes.Count) {
        $top = $crashes[0]
        & $add 'HINT' ('mms_mini.exe crashed {0} times with the same signature (version {1}, module {2}, code {3}, offset {4}). Same place every time means a program error of this Acronis version.' -f $top.Count, $top.Version, $top.Module, $top.Code, $top.Offset) @(
            'Update Acronis True Image to the newest build, then repair the installation if it still crashes.',
            'If it still crashes, give Acronis support exactly these values (version, module, code, offset).',
            'Until it is fixed, Start-BackupDoctor-Repair.cmd makes Windows restart the service after a crash.')
    } elseif ((Get-DoctorCount (Get-DoctorRows $Backup 'Acronis service crashes')) -gt 0) {
        & $add 'HINT' 'The Acronis service crashed in this period (event 1000). A crashed service stays stopped and the next backup then fails.' @('Update Acronis True Image; if it keeps crashing, repair the installation or contact Acronis support.')
    }

    if ($Acronis) {
        foreach ($row in (Get-DoctorRows $Acronis 'Error 0x')) {
            $code = ($row.Check -split ':')[0] -replace '^Error ', ''
            switch ($code) {
                '0x8007052E' { & $add 'PROBLEM' 'Acronis logs show wrong sign-in data (0x8007052E).' @('Enter the NAS user name and password again in Acronis.') }
                '0x80070005' { & $add 'PROBLEM' 'Acronis logs show access denied (0x80070005).' @('Check the NAS user rights for the share and the credentials in Acronis.') }
                '0x80070070' { & $add 'PROBLEM' 'Acronis logs show the destination is full (0x80070070).' @('Free space on the NAS or shorten how many backup versions Acronis keeps.') }
            }
        }
        if (@(Get-DoctorRows $Acronis 'Error 0x80070035').Count -and !@($out | Where-Object { $_.Title -like '*0x80070035*' -or $_.Title -like '*sleeps or wakes often*' -or $_.Title -like '*slept or just woke*' }).Count) {
            & $add 'HINT' 'Acronis logs blame the network path (0x80070035); the live probes did not reproduce it.' @(
                'The problem comes and goes. Run again with more probes (-Samples 10) at the time the backup usually runs.')
        }
        if (@(Get-DoctorRows $Acronis 'Last completed run too old').Count -or @(Get-DoctorRows $Acronis 'No completed run').Count) {
            & $add 'PROBLEM' 'There is no recent successful backup.' @('Until this is fixed your data is not protected. Start with the first item above, then run a backup by hand.')
        } elseif (@(Get-DoctorRows $Acronis 'Failed or interrupted runs in a row').Count) {
            & $add 'HINT' 'Backups failed several times in a row.' @('See the causes above; run a backup by hand after the fix.')
        }
    }
    if (!$out.Count) {
        & $add 'OK' 'No problem found in these checks.' @(
            'If backups still fail, run again around the time the backup usually runs, with more probes (-Samples 10).')
    }
    # Problems first, then hints, each group in the order the rules found them.
    return @(@($out | Where-Object Level -eq 'PROBLEM') + @($out | Where-Object Level -eq 'HINT') + @($out | Where-Object Level -eq 'OK'))
}

function Get-DoctorVerdict ($Diagnosis) {
    if (@($Diagnosis | Where-Object Level -eq 'PROBLEM').Count) { return 'PROBLEM' }
    if (@($Diagnosis | Where-Object Level -eq 'HINT').Count) { return 'ATTENTION' }
    return 'HEALTHY'
}

function Invoke-DoctorStep ($Name, [string[]]$Arguments) {
    # Run one sibling script in its own PowerShell and parse its -Json output.
    $path = Join-Path $PSScriptRoot "../$Name/Invoke-$Name.ps1"
    $exe = (Get-Process -Id $PID).Path
    $lines = & $exe -NoProfile -ExecutionPolicy Bypass -File $path @Arguments -Json 2>$null
    $text = ($lines | Out-String).Trim()
    if (!$text.StartsWith('{')) { return $null }
    try { return ($text | ConvertFrom-Json) } catch { return $null }
}

function Write-DoctorLine ($Text, $Color = 'Gray') { if (!$script:DoctorQuiet) { Write-Host $Text -ForegroundColor $Color } }

function Write-DoctorScreen ($Diagnosis, $Verdict, $Acronis, $Backup, $Extra = $null) {
    $vcol = @{ HEALTHY = 'Green'; ATTENTION = 'Yellow'; PROBLEM = 'Red' }[$Verdict]
    $line = '+' + ('-' * 56) + '+'
    Write-Host ''
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ('  |  {0,-34}{1,18}  |' -f ('BACKUP DOCTOR ' + $script:Version), 'Acronis + SMB') -ForegroundColor Cyan
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host '  VERDICT  ' -NoNewline
    Write-Host (' {0} ' -f $Verdict) -ForegroundColor Black -BackgroundColor $vcol
    if ($Acronis -and $Acronis.Summary) {
        $s = $Acronis.Summary
        Write-Host ('  Acronis: {0} runs, {1} ok, {2} failed, {3} interrupted' -f $s.Runs, $s.Completed, $s.Failed, $s.Interrupted) -ForegroundColor Gray
    }
    if ($Backup -and $Backup.Checks) {
        $live = @($Backup.Checks)
        $first = 0
        for ($i = 0; $i -lt $live.Count; $i++) { if ($live[$i].Check -like 'Sample *') { $first = $i; break } }
        $live = @($live | Select-Object -Skip $first | Where-Object { $_.Check -notlike 'Sample *' })
        $ok = @($live | Where-Object Status -eq 'PASS').Count
        $bad = @($live | Where-Object Status -eq 'FAIL').Count
        Write-Host ('  Live probes: {0} passed, {1} failed' -f $ok, $bad) -ForegroundColor Gray
    }
    if ($Extra) {
        foreach ($svc in @($Extra.Services)) {
            $rc = if ($svc.RestartOnCrash) { 'restarts after crash' } else { 'no restart after crash' }
            $c = if ($svc.Status -eq 'Running') { 'Gray' } else { 'Yellow' }
            Write-Host ('  Service {0}: {1} ({2}), {3}' -f $svc.Name, $svc.Status, $svc.StartType, $rc) -ForegroundColor $c
        }
        foreach ($cr in @($Extra.Crashes) | Select-Object -First 2) {
            Write-Host ('  Crash: {0} {1} in {2}, code {3}, offset {4} ({5}x)' -f $cr.App, $cr.Version, $cr.Module, $cr.Code, $cr.Offset, $cr.Count) -ForegroundColor Yellow
        }
    }
    $n = 0
    foreach ($d in $Diagnosis) {
        $n++
        $c = @{ PROBLEM = 'Red'; HINT = 'Yellow'; OK = 'Green' }[$d.Level]
        Write-Host ''
        Write-Host ('  {0}. [{1}] {2}' -f $n, $d.Level, $d.Title) -ForegroundColor $c
        foreach ($a in $d.Actions) { Write-Host ('       - {0}' -f $a) -ForegroundColor Gray }
    }
    Write-Host ''
}

function Read-DoctorChoice ($Candidates, $ParamServer, $ParamShare) {
    # Interactive: let the user confirm or change the target. Returns @{Server; Share}.
    $server = $ParamServer
    $share = $ParamShare
    if ($server -and $share) { return @{ Server = $server; Share = $share } }
    $named = @($Candidates | Where-Object { !(Test-BackupDoctorIPv4 $_.Server) })
    if ($named.Count -gt 0 -and !$server -and !$share) {
        Write-Host '  Backup targets found in the Acronis logs:' -ForegroundColor Cyan
        for ($i = 0; $i -lt $named.Count; $i++) { Write-Host ('    {0}) \\{1}\{2}   ({3} mentions)' -f ($i + 1), $named[$i].Server, $named[$i].Share, $named[$i].Count) }
        $pick = Read-Host '  Number to use (Enter = 1, or type s to enter another)'
        if ($pick -ne 's') {
            $idx = 1
            if ($pick -match '^\d+$') { $idx = [int]$pick }
            if ($idx -ge 1 -and $idx -le $named.Count) { return @{ Server = $named[$idx - 1].Server; Share = $named[$idx - 1].Share } }
        }
    } elseif (@($Candidates | Where-Object { Test-BackupDoctorIPv4 $_.Server }).Count) {
        Write-Host '  Acronis uses an IP address as destination; there is no name to check.' -ForegroundColor Yellow
    }
    if (!$server) { $server = Read-Host '  NAS DNS name (e.g. nas.example)' }
    if (!$share) { $share = Read-Host '  Share name only (the first folder after the NAS name)' }
    return @{ Server = $server; Share = $share }
}

function Invoke-BackupDoctor {
    param($Server, $Share, $IPv4, $Days, $Samples, $IntervalSeconds, $ReportDir, $Yes, $Json, $PreflightOnly, $NoRollback, $LogRoot, $Repair = $false, $NoOpen = $false)
    $script:DoctorQuiet = [bool]$Json
    $windows = Test-PCWatchWindows
    $tools = (Test-Path -LiteralPath (Join-Path $PSScriptRoot '../AcronisLogWatch/Invoke-AcronisLogWatch.ps1')) -and
        (Test-Path -LiteralPath (Join-Path $PSScriptRoot '../BackupWatch/Invoke-BackupWatch.ps1'))
    $state = @{ Done = $false }
    $checks = @(
        @{ State = [DoctorState]::Windows; Phase = 'Preflight'; Test = { $windows }.GetNewClosure() }
        @{ State = [DoctorState]::ToolsFound; Phase = 'Preflight'; Test = { $tools }.GetNewClosure() }
        @{ State = [DoctorState]::Diagnosed; Phase = 'Post'; Test = { $state.Done }.GetNewClosure() }
    )
    $only = $PreflightOnly -or $WhatIfPreference
    $acronis = $null
    $backup = $null
    $diagnosis = @()
    $reportPath = $null
    $problem = $null
    $extra = $null
    $repairTasks = @()
    $repairNote = $null
    if ($windows -and $tools -and !$only) {
        $interactive = !($Yes -or $Json) -and [Environment]::UserInteractive
        try {
            if (!$LogRoot) { $LogRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Acronis\TrueImageHome\Logs' }
            Write-DoctorLine '  [1/3] Reading the Acronis logs ...' Cyan
            $acronis = Invoke-DoctorStep 'AcronisLogWatch' @('-Days', "$Days", '-LogRoot', $LogRoot)
            $targets = @(Read-BackupDoctorTargets $LogRoot (Get-Date).AddDays(-$Days))

            Write-DoctorLine '  [2/3] Choosing the backup target ...' Cyan
            if ($interactive) { $pick = Read-DoctorChoice $targets $Server $Share }
            else {
                $first = $targets | Where-Object { !(Test-BackupDoctorIPv4 $_.Server) } | Select-Object -First 1
                $pick = @{ Server = $Server; Share = $Share }
                if (!$pick.Server -and $first) { $pick.Server = $first.Server }
                if (!$pick.Share -and $first) { $pick.Share = $first.Share }
            }
            $Server = $pick.Server
            $Share = $pick.Share
            if (!$IPv4 -and $Server) {
                $resolved = ''
                try { $resolved = [string](@([Net.Dns]::GetHostAddresses($Server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)[0]) } catch { $resolved = '' }
                if ($interactive) {
                    $prompt = '  NAS IP address (Enter = use what the name resolves to)'
                    if (!$resolved) { $prompt = '  NAS IP address' }
                    $typed = Read-Host $prompt
                    if ($typed) { $IPv4 = $typed } else { $IPv4 = $resolved }
                } else { $IPv4 = $resolved }
            }
            if ($Server -and $Share -and $IPv4) {
                $est = $Samples * $IntervalSeconds
                Write-DoctorLine ('  [3/3] Testing the share ({0} probes, about {1} s) ...' -f $Samples, $est) Cyan
                $backup = Invoke-DoctorStep 'BackupWatch' @('-Server', $Server, '-Share', $Share, '-IPv4', $IPv4,
                    '-Days', "$Days", '-Samples', "$Samples", '-IntervalSeconds', "$IntervalSeconds")
            } else {
                $problem = 'No usable backup target (DNS name, share and IPv4 are needed).'
            }
            $extra = [pscustomobject]@{
                Services = @((Get-AcronisServiceInfo $script:SchedulerService), (Get-AcronisServiceInfo $script:MiniService))
                Crashes = @(Read-AcronisCrashes $Days)
            }
            $diagnosis = @(Get-BackupDiagnosis $acronis $backup $extra)
            if ($Repair) {
                $mini = $extra.Services | Where-Object Name -eq $script:MiniService | Select-Object -First 1
                $plan = @(Get-DoctorRepairTasks $mini)
                if (!$plan.Count) { $repairNote = 'Nothing to repair: the service runs and restarts after a crash.' }
                elseif (!(Test-PCWatchAdmin)) { $repairNote = 'Repair needs an administrator window. Use Start-BackupDoctor-Repair.cmd.' }
                else {
                    $go = [bool]$Yes
                    if (!$go -and $interactive) {
                        Write-Host ''
                        Write-Host '  Repair plan:' -ForegroundColor Cyan
                        if ($plan | Where-Object { $_.State -eq [DoctorState]::ServiceRecoverySet }) { Write-Host '    - Let Windows restart "Acronis Managed Machine Service Mini" after a crash' }
                        if ($plan | Where-Object { $_.State -eq [DoctorState]::ServiceStarted }) { Write-Host '    - Start "Acronis Managed Machine Service Mini" now' }
                        Write-Host '    If a step fails, both are undone.'
                        $go = Test-DoctorYes (Read-Host '  Do this now? (y/n)')
                    }
                    if ($go) { $repairTasks = $plan } else { $repairNote = 'Repair skipped.' }
                }
            }
            if ($problem) { $diagnosis = @([pscustomobject]@{ Level = 'HINT'; Title = $problem; Actions = @('Run again and enter the target when asked, or pass -Server, -Share and -IPv4.') }) + $diagnosis }
            $state.Done = ($null -ne $acronis) -or ($null -ne $backup)
        } catch {
            $diagnosis = @([pscustomobject]@{ Level = 'HINT'; Title = 'The run could not be completed.'; Actions = @('Run again; if it repeats, run AcronisLogWatch and BackupWatch one by one.') })
        }
    }
    $ctx = New-PCWatchContext -StateType ([DoctorState]) -Checks $checks -Tasks $repairTasks
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback:$NoRollback -WhatIf:$WhatIfPreference
    $repairResult = $null
    if ($repairTasks.Count -and !$only) {
        $after = Get-AcronisServiceInfo $script:MiniService
        $failed = $ctx.ExitCode -ge 30
        $rb = Get-PCWatchRollbackStatus $ctx $failed ([bool]$NoRollback)
        $repairResult = [ordered]@{
            Attempted = $true; Succeeded = !$failed; RolledBack = [bool]$rb.RolledBack; RollbackStatus = [string]$rb.Status
            ServiceRunning = ($after.Status -eq 'Running'); RestartOnCrash = [bool]$after.RestartOnCrash
        }
        $repairNote = Get-DoctorRepairNote $failed $rb
    } elseif ($repairNote) { $repairResult = [ordered]@{ Attempted = $false; Note = $repairNote } }
    $verdict = Get-DoctorVerdict $diagnosis
    $exit = $ctx.ExitCode
    if (!$exit -and !$only -and $verdict -ne 'HEALTHY') { $exit = 40 }
    $result = [ordered]@{
        Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx.State
        Verdict = $verdict
        Diagnosis = @($diagnosis | ForEach-Object { [ordered]@{ Level = $_.Level; Title = $_.Title; Actions = $_.Actions } })
        Services = $(if ($extra) { @($extra.Services | ForEach-Object { [ordered]@{ Name = $_.Name; Status = $_.Status; StartType = $_.StartType; RestartOnCrash = $_.RestartOnCrash } }) } else { @() })
        Crashes = $(if ($extra) { @($extra.Crashes) } else { @() })
        Repair = $repairResult
        Acronis = $acronis; BackupWatch = $backup
    }
    if ($state.Done -and !$only) {
        try {
            if (!$ReportDir) { $ReportDir = Join-Path $env:LOCALAPPDATA 'BackupDoctor' }
            if (!(Test-Path -LiteralPath $ReportDir)) { $null = New-Item -ItemType Directory -Path $ReportDir -ErrorAction Stop }
            $name = 'BackupDoctor-{0}-{1}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 6))
            $reportPath = Join-Path $ReportDir $name
            $stream = [IO.File]::Open($reportPath, 'CreateNew', 'Write', 'None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes(($result | ConvertTo-Json -Depth 8))
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        } catch { $reportPath = $null }
    }
    if ($Json) { $result | ConvertTo-Json -Depth 8 }
    elseif ($state.Done) {
        Write-DoctorScreen $diagnosis $verdict $acronis $backup $extra
        if ($repairNote) { Write-Host ('  ' + $repairNote) -ForegroundColor $(if ($repairNote -like '*failed*') { 'Red' } else { 'Cyan' }) }
        if ($reportPath) { Write-Host "  Report: $reportPath" -ForegroundColor DarkGray; Open-ReportFolder $reportPath $NoOpen }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, $result.Mask) -ForegroundColor DarkGray
    } else {
        $what = if (!$windows) { 'This script needs Windows.' } elseif (!$tools) { 'AcronisLogWatch and BackupWatch must stay next to this script (keep the folder tree together).' } else { 'Preflight passed.' }
        Write-Host "  $what" -ForegroundColor Yellow
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, $result.Mask)
    }
    $script:DoctorExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BackupDoctor $Server $Share $IPv4 $Days $Samples $IntervalSeconds $ReportDir $Yes $Json $PreflightOnly $NoRollback $null $Repair $NoOpen
    exit $script:DoctorExit
}
