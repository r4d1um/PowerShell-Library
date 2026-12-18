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
    [string]$ReportDir, [switch]$Yes, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback
)
$script:Version = '1.1.0'
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum DoctorState {
    None = 0
    Windows = 1
    ToolsFound = 2
    Diagnosed = 4
}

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

function Get-DoctorRows ($Result, $Prefix) {
    if (!$Result -or !$Result.Checks) { return @() }
    return @($Result.Checks | Where-Object { $_.Check -like "$Prefix*" })
}

function Get-DoctorCount ($Rows) {
    $n = 0
    foreach ($r in @($Rows)) { $n += [int]$r.Count }
    return $n
}

function Get-BackupDiagnosis ($Acronis, $Backup) {
    # Both arguments are the parsed -Json results of AcronisLogWatch / BackupWatch (or $null).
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
    if ($sleepCount -gt 0 -and $networkErrors -and $portOk -and !$portFail) {
        & $add 'PROBLEM' 'The NAS is fine, but the PC sleeps or wakes often, and the backups fail with "network path not found". Most likely they run while the PC sleeps or just wakes up.' @(
            'Settings > System > Power: set Sleep to "Never" while plugged in, at least around the backup time.',
            'In Acronis, look at the backup schedule: start the backup when the PC is on, and run missed backups at the next start.',
            'Network adapter in Device Manager > Power Management: untick "Allow the computer to turn off this device".')
    } elseif ($sleepCount -gt 0) {
        & $add 'HINT' 'The PC went to sleep or woke up during this period.' @(
            'A backup that runs while the PC sleeps fails. Set Sleep to "Never" while plugged in, or schedule the backup for when the PC is on.')
    }
    $stopped = @(Get-DoctorRows $Backup 'Service not running / ') + @(Get-DoctorRows $Backup 'Service not found / ')
    if (@(Get-DoctorRows $Backup 'Scheduler and managed service' | Where-Object Status -eq 'FAIL').Count -or $stopped.Count) {
        $which = ($stopped | ForEach-Object { ($_.Check -split ' / ')[-1] }) -join ', '
        $what = if ($which) { "An Acronis service is not running ($which)." } else { 'An Acronis service is not running.' }
        & $add 'PROBLEM' $what @(
            'Start the stopped service in Services (services.msc), or restart the PC. If it stops again, see the crash hint.')
    }
    if ((Get-DoctorCount (Get-DoctorRows $Backup 'Acronis service crashes')) -gt 0) {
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
        if (@(Get-DoctorRows $Acronis 'Error 0x80070035').Count -and !@($out | Where-Object { $_.Title -like '*0x80070035*' -or $_.Title -like '*sleeps or wakes often*' }).Count) {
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

function Write-DoctorScreen ($Diagnosis, $Verdict, $Acronis, $Backup) {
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
    param($Server, $Share, $IPv4, $Days, $Samples, $IntervalSeconds, $ReportDir, $Yes, $Json, $PreflightOnly, $NoRollback, $LogRoot)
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
            $diagnosis = @(Get-BackupDiagnosis $acronis $backup)
            if ($problem) { $diagnosis = @([pscustomobject]@{ Level = 'HINT'; Title = $problem; Actions = @('Run again and enter the target when asked, or pass -Server, -Share and -IPv4.') }) + $diagnosis }
            $state.Done = ($null -ne $acronis) -or ($null -ne $backup)
        } catch {
            $diagnosis = @([pscustomobject]@{ Level = 'HINT'; Title = 'The run could not be completed.'; Actions = @('Run again; if it repeats, run AcronisLogWatch and BackupWatch one by one.') })
        }
    }
    $ctx = New-PCWatchContext -StateType ([DoctorState]) -Checks $checks
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback:$NoRollback -WhatIf:$WhatIfPreference
    $verdict = Get-DoctorVerdict $diagnosis
    $exit = $ctx.ExitCode
    if (!$exit -and !$only -and $verdict -ne 'HEALTHY') { $exit = 40 }
    $result = [ordered]@{
        Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx.State
        Verdict = $verdict
        Diagnosis = @($diagnosis | ForEach-Object { [ordered]@{ Level = $_.Level; Title = $_.Title; Actions = $_.Actions } })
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
        Write-DoctorScreen $diagnosis $verdict $acronis $backup
        if ($reportPath) { Write-Host "  Report: $reportPath" -ForegroundColor DarkGray }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, $result.Mask) -ForegroundColor DarkGray
    } else {
        $what = if (!$windows) { 'This script needs Windows.' } elseif (!$tools) { 'AcronisLogWatch and BackupWatch must stay next to this script (keep the folder tree together).' } else { 'Preflight passed.' }
        Write-Host "  $what" -ForegroundColor Yellow
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, $result.Mask)
    }
    $script:DoctorExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BackupDoctor $Server $Share $IPv4 $Days $Samples $IntervalSeconds $ReportDir $Yes $Json $PreflightOnly $NoRollback $null
    exit $script:DoctorExit
}
