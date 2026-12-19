#Requires -Version 5.1
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Diagnose one Acronis True Image SMB destination without starting a backup.
.DESCRIPTION
    Compare live probes with recent local evidence. Only fixed labels, relative
    days, counts and status flags reach the console and optional new JSON file.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Server, [string]$Share, [string]$IPv4,
    [ValidateRange(1,30)][int]$Days = 10,
    [ValidateRange(1,120)][int]$Samples = 1,
    [ValidateRange(1,600)][int]$IntervalSeconds = 30,
    [string]$Report, [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen
)
$script:Version = '1.4.1'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum BackupState {
    None = 0
    Windows = 1
    ValidTarget = 2
    LiveChecks = 4
    History = 8
}

function ConvertTo-BackupServer ($Name) {
    # Accept \\name or //name as well; anything else is left for validation to judge.
    if ($Name -is [string] -and $Name -match '^(\\\\|//)([^\\/]+)[\\/]?$') { return $Matches[2] }
    return $Name
}

function ConvertTo-BackupShare ($Folder, $Name) {
    # Accept \\server\share or \\server\share\sub when the server is the one given.
    # Another server, or a path without the leading slashes, stays as typed and fails validation.
    if ($Folder -is [string] -and $Folder -match '^(\\\\|//)') {
        $parts = @($Folder.Substring(2) -split '[\\/]' | Where-Object { $_ })
        if ($parts.Count -ge 2 -and $parts[0] -ieq $Name) { return $parts[1] }
    }
    return $Folder
}

function Resolve-BackupReport ($Path) {
    # A relative path means: relative to the folder the PowerShell window is in.
    if (!$Path) { return $Path }
    if (![IO.Path]::HasExtension($Path)) { $Path += '.json' }
    if ([IO.Path]::IsPathRooted($Path)) { return $Path }
    $here = (Get-Location -PSProvider FileSystem).ProviderPath
    return [IO.Path]::GetFullPath((Join-Path $here $Path))
}

function Test-BackupName ($Name) {
    return ($Name -match '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$' -and
        [Uri]::CheckHostName($Name) -eq 'Dns')
}

function Test-BackupShare ($Folder) {
    return ($Folder -match '^[\w$-][\w$ .-]{0,79}$' -and $Folder -notmatch '[. ]$')
}

function Test-BackupAddress ($Address) {
    $parsed = $null
    return ($Address -match '^\d{1,3}(\.\d{1,3}){3}$' -and
        [ipaddress]::TryParse($Address, [ref]$parsed) -and $parsed.ToString() -eq $Address)
}

function Test-BackupTarget ($Name, $Folder, $Address) {
    return ((Test-BackupName $Name) -and (Test-BackupShare $Folder) -and (Test-BackupAddress $Address))
}

function Test-BackupPort ($Address) {
    $client = $null
    try {
        $client = [Net.Sockets.TcpClient]::new($Address.AddressFamily)
        return ($client.ConnectAsync($Address, 445).Wait(3000) -and $client.Connected)
    } catch { return $false }
    finally { if ($client) { $client.Dispose() } }
}

function Get-BackupResult ($Text) {
    # Never return a captured string or an exception. An incomplete log is unknown.
    if ($Text -match '(?m)^.{0,60}\bW013C0001:') { return 'Interrupted' }
    if ($Text -match '(?m)^.{0,60}\bI013C0006:') { return 'Completed' }
    if ($Text -match '(?m)^.{0,60}\bE013C0005:') {
        if ($Text -match '0x80070035\b') { return 'NetworkPathFailed' }
        return 'OtherFailure'
    }
    return 'Unconfirmed'
}

function Test-BackupMatch ($Text, $Name, $Folder) {
    $pattern = '(?:nas://|smb://|\\\\)' + [regex]::Escape($Name) +
        '[/\\]' + [regex]::Escape($Folder) + '(?:[/\\]|$)'
    return ($Text -match $pattern)
}

function Get-BackupEvents ($Channel, $Ids, $From, $Until, $Pattern) {
    $query = @{ LogName=$Channel; Id=$Ids; StartTime=$From; EndTime=$Until }
    try {
        Get-WinEvent -FilterHashtable $query -ErrorAction Stop | ForEach-Object {
            if ($_.ToXml() -match $Pattern) {
                [pscustomobject]@{ Id=$_.Id; At=$_.TimeCreated }
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
}

function Test-BackupOverlap ($Events, $Start, $End) {
    foreach ($event in $Events) {
        if ($event.Id -eq 30800 -and $event.At -ge $Start.AddSeconds(-5) -and
            $event.At -le $End.AddSeconds(5)) { return $true }
    }
    return $false
}

function Measure-BackupSleepOverlap ($Runs, $PowerEvents, [int]$GraceMinutes = 5) {
    # Compare run times with the PC's sleep: asleep from event 42 or 506 until 107 or 507.
    # A run counts as near sleep when it overlaps asleep time or starts within the grace
    # period after the PC woke up. Only counts leave this function.
    $asleep = [Collections.Generic.List[object]]::new()
    $from = $null
    foreach ($e in @($PowerEvents | Sort-Object At)) {
        if ($e.Id -in 42,506) { if ($null -eq $from) { $from = $e.At } }
        elseif ($e.Id -in 107,507) {
            if ($null -ne $from) { $asleep.Add(@{ From = $from; To = $e.At.AddMinutes($GraceMinutes) }); $from = $null }
        }
    }
    if ($null -ne $from) { $asleep.Add(@{ From = $from; To = [datetime]::MaxValue }) }
    $r = @{ Failed = 0; FailedNear = 0; Completed = 0; CompletedNear = 0 }
    foreach ($run in @($Runs)) {
        $near = $false
        foreach ($a in $asleep) { if ($run.Start -le $a.To -and $run.End -ge $a.From) { $near = $true; break } }
        if ($run.Result -eq 'Completed') { $r.Completed++; if ($near) { $r.CompletedNear++ } }
        elseif ($run.Result -ne 'Unconfirmed') { $r.Failed++; if ($near) { $r.FailedNear++ } }
    }
    return $r
}

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    # Show the new report in Explorer (selected), so it is easy to find and send.
    # Never in -Json runs, with -NoOpen, off Windows or without a desktop session.
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

function Add-BackupRow ($Label, $Status, [int]$Count = 1) {
    $rows.Add([pscustomobject]@{ Check=$Label; Status=$Status; Count=$Count })
    if (!$Json) {
        $color = @{ PASS='Green'; FAIL='Red'; WARN='Yellow'; SKIP='DarkGray'; INFO='Cyan' }
        Write-Host ('  [{0,-4}]  {1,-46} {2,5}' -f $Status,$Label,$Count) -ForegroundColor $color[$Status]
    }
}

function Get-BackupStatus ($Passed) {
    if ($Passed) { return 'PASS' }
    return 'FAIL'
}

function Invoke-BackupProbe {
    $addresses = @()
    try { $addresses = @([Net.Dns]::GetHostAddresses($Server)) }
    catch { $addresses = @() }
    Add-BackupRow 'Name resolution' (Get-BackupStatus ($addresses.Count -gt 0)) $addresses.Count
    foreach ($family in 'InterNetwork','InterNetworkV6') {
        $group = @($addresses | Where-Object { $_.AddressFamily.ToString() -eq $family })
        $label = if ($family -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }
        if (!$group.Count) { Add-BackupRow "TCP 445 / resolved $label" SKIP 0 }
        foreach ($address in $group) {
            Add-BackupRow "TCP 445 / resolved $label" (Get-BackupStatus (Test-BackupPort $address))
        }
    }
    $direct = Test-BackupPort ([ipaddress]$IPv4)
    Add-BackupRow 'TCP 445 / supplied IPv4' (Get-BackupStatus $direct)
    if (!$addresses.Count -and $direct) { Add-BackupRow 'Name failed while IPv4 port responded' WARN }
    $matched = $IPv4 -in @($addresses | ForEach-Object { $_.ToString() })
    if (!$matched) {
        Add-BackupRow 'Expected IPv4 missing from resolver results' WARN
        Add-BackupRow 'Share metadata / current account' SKIP 0
    } else {
        try {
            $ok = Test-Path -LiteralPath "\\$Server\$Share" -PathType Container -ErrorAction Stop
            Add-BackupRow 'Share metadata / current account' (Get-BackupStatus $ok)
        } catch { Add-BackupRow 'Share metadata / current account' FAIL }
    }
    try {
        $sessions = @(Get-SmbConnection -ErrorAction Stop | Where-Object {
            $_.ServerName -in @($Server,$IPv4) -and $_.ShareName -eq $Share
        })
        Add-BackupRow 'Matching SMB sessions' INFO $sessions.Count
    } catch { Add-BackupRow 'SMB sessions unavailable' SKIP 0 }
}

function Read-BackupHistory ($Since, $Until) {
    $pattern = '(?<![\w.-])(?:' + [regex]::Escape($Server) + '|' + [regex]::Escape($IPv4) + ')(?![\w.-])'
    $events = @()
    $power = @()
    $known = $false
    $queries = @(
        @{ Log='Microsoft-Windows-SMBClient/Connectivity'; Ids=@(30800,30804,30806,30808); Match=$pattern; Label='SMB connectivity' }
        @{ Log='Microsoft-Windows-SMBClient/Security'; Ids=@(31001); Match=$pattern; Label='SMB authentication' }
        @{ Log='Application'; Ids=@(1000); Match='mms_mini\.exe'; Label='Acronis service crashes / PC' }
        @{ Log='System'; Ids=@(42,107,506,507); Match='Microsoft-Windows-Kernel-Power'; Label='Power transitions / PC' }
    )
    foreach ($q in $queries) {
        try {
            $found = @(Get-BackupEvents $q.Log $q.Ids $Since $Until $q.Match)
            if (30800 -in $q.Ids) { $events = $found; $known = $true }
            if (42 -in $q.Ids) { $power = $found }
            foreach ($id in $q.Ids) {
                $n = @($found | Where-Object Id -eq $id).Count
                $status = if ($n -and $id -in @(30800,30804,31001,1000)) { 'WARN' } else { 'INFO' }
                Add-BackupRow "$($q.Label) / $id" $status $n
            }
        } catch { Add-BackupRow "$($q.Label) unavailable" SKIP 0 }
    }
    $total = 0
    $bad = 0
    $paired = 0
    $runWindows = [Collections.Generic.List[object]]::new()
    try {
        $root = Join-Path $env:ProgramData 'Acronis\TrueImageHome\Logs\ti_demon'
        $workerRoot = Join-Path $env:ProgramData 'Acronis\TrueImageHome\Logs\backup_worker'
        $workers = @()
        try {
            $workerFiles = Get-ChildItem -LiteralPath $workerRoot -File -Filter 'backup_worker_*.log' -ErrorAction Stop
            foreach ($worker in $workerFiles) {
                if ($worker.LastWriteTime -lt $Since -or $worker.LastWriteTime -gt $Until) { continue }
                $body = [IO.File]::ReadAllText($worker.FullName)
                $stamp = [regex]::Match($body,'(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')
                if (!$stamp.Success) { continue }
                $target = (Test-BackupMatch $body $Server $Share) -or (Test-BackupMatch $body $IPv4 $Share)
                $workers += @{ At=[datetime]::Parse($stamp.Value); Target=$target }
                if ($target -and $body -match "returned error = '67'") { Add-BackupRow 'Worker / network name error 67' WARN }
            }
        } catch { Add-BackupRow 'Worker history incomplete' SKIP 0 }
        $files = @(Get-ChildItem -LiteralPath $root -File -Filter 'ti_demon_*.log' -ErrorAction Stop |
            Where-Object { $_.LastWriteTime -ge $Since -and $_.LastWriteTime -le $Until } |
            Sort-Object LastWriteTime)
        foreach ($file in $files) {
            try {
                $text = [IO.File]::ReadAllText($file.FullName)
                $times = [regex]::Matches($text,'(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')
                $link = 'direct'
                if (!(Test-BackupMatch $text $Server $Share) -and !(Test-BackupMatch $text $IPv4 $Share)) {
                    if (!$times.Count) { continue }
                    $first = [datetime]::Parse($times[0].Value)
                    $last = [datetime]::Parse($times[$times.Count-1].Value)
                    $near = @($workers | Where-Object { $_.At -ge $first -and $_.At -le $last -and $_.At -le $first.AddMinutes(2) })
                    if ($near.Count -ne 1 -or !$near[0].Target) { continue }
                    $link = 'inferred'
                }
                $total++
                $result = Get-BackupResult $text
                if ($times.Count) {
                    $runWindows.Add(@{ Result = $(if ($result -eq 'Completed') { 'Completed' } elseif ($result -eq 'Unconfirmed') { 'Unconfirmed' } else { 'Failed' })
                        Start = [datetime]::Parse($times[0].Value); End = [datetime]::Parse($times[$times.Count-1].Value) })
                }
                $age = ($Until.Date - $file.LastWriteTime.Date).Days
                $status = switch ($result) {
                    Completed { 'PASS' }
                    Unconfirmed { 'WARN' }
                    default { 'FAIL' }
                }
                Add-BackupRow "Run $total / D-$age / $result / $link" $status
                if ($result -eq 'NetworkPathFailed') {
                    $bad++
                    if ($known -and $times.Count) {
                        $start = [datetime]::Parse($times[0].Value)
                        $end = [datetime]::Parse($times[$times.Count-1].Value)
                        if (Test-BackupOverlap $events $start $end) { $paired++ }
                    } else { Add-BackupRow 'Correlation unavailable' SKIP 0 }
                }
            } catch { Add-BackupRow 'Log analysis incomplete' SKIP 0 }
        }
    } catch { Add-BackupRow 'Backup logs unavailable' SKIP 0 }
    if (!$total) { Add-BackupRow 'No matching runs' SKIP 0 }
    if ($total -and $power.Count -and $runWindows.Count) {
        $o = Measure-BackupSleepOverlap $runWindows.ToArray() $power
        Add-BackupRow 'Failed runs during sleep or right after wake' INFO $o.FailedNear
        Add-BackupRow 'Completed runs during sleep or right after wake' INFO $o.CompletedNear
    }
    if ($known -and $bad) { Add-BackupRow "Path failures with name errors / $bad" INFO $paired }
}

function Invoke-BackupDiagnostic {
    param($Server, $Share, $IPv4, $Days, $Samples, $IntervalSeconds, $Report, $Json, $PreflightOnly, $NoRollback, $NoOpen = $false)
    $rows = [Collections.Generic.List[object]]::new()
    $until = Get-Date
    $Server = ConvertTo-BackupServer $Server
    $given = $Share
    $Share = ConvertTo-BackupShare $Share $Server
    $Report = Resolve-BackupReport $Report
    $valid = Test-BackupTarget $Server $Share $IPv4
    $windows = Test-PCWatchWindows
    $summary = @{ Live=$true; History=$true }
    $checks = @(
        @{ State=[BackupState]::Windows; Phase='Preflight'; Test={ $windows }.GetNewClosure() }
        @{ State=[BackupState]::ValidTarget; Phase='Preflight'; Test={ $valid }.GetNewClosure() }
        @{ State=[BackupState]::LiveChecks; Phase='Post'; Test={ $summary.Live }.GetNewClosure() }
        @{ State=[BackupState]::History; Phase='Post'; Test={ $summary.History }.GetNewClosure() }
    )
    Add-BackupRow 'Windows' (Get-BackupStatus $windows)
    Add-BackupRow 'Target parameters' (Get-BackupStatus $valid)
    if ($valid -and $given -ne $Share) { Add-BackupRow 'Share given as full path; using the share name only' INFO 0 }
    if (!$valid) {
        # Name only the failing part, never the value that was typed.
        if (!(Test-BackupName $Server)) { Add-BackupRow 'Server: DNS name missing or invalid (-Server)' FAIL 0 }
        if (!(Test-BackupShare $Share)) { Add-BackupRow 'Share: share name only missing or invalid (-Share)' FAIL 0 }
        if (!(Test-BackupAddress $IPv4)) { Add-BackupRow 'IPv4: address missing or invalid (-IPv4)' FAIL 0 }
        Add-BackupRow 'Example: -Server <dns> -Share <share> -IPv4 <ip>; see README' INFO 0
    }
    if ($valid -and $windows -and !$PreflightOnly -and !$WhatIfPreference) {
        try {
            Read-BackupHistory $until.AddDays(-$Days) $until
            $summary.History = !@($rows | Where-Object { $_.Status -in @('FAIL','SKIP','WARN') }).Count
            $before = $rows.Count
            try {
                $wanted = @('AcrSch2Svc','mmsminisrv')
                $up = 0
                foreach ($svc in $wanted) {
                    $found = @(Get-Service -Name $svc -ErrorAction SilentlyContinue)
                    if (!$found.Count) { Add-BackupRow "Service not found / $svc" WARN 0 }
                    elseif ($found[0].Status -ne 'Running') { Add-BackupRow "Service not running / $svc" WARN 0 }
                    else { $up++ }
                }
                Add-BackupRow 'Scheduler and managed service running' (Get-BackupStatus ($up -eq $wanted.Count)) $up
            } catch { Add-BackupRow 'Service query unavailable' WARN 0 }
            for ($i=1; $i -le $Samples; $i++) {
                if ($i -gt 1) { Start-Sleep -Seconds $IntervalSeconds }
                Add-BackupRow "Sample $i / $Samples" INFO
                Invoke-BackupProbe
            }
            $summary.Live = !@($rows | Select-Object -Skip $before | Where-Object { $_.Status -in @('FAIL','WARN') }).Count
        } catch {
            Add-BackupRow 'Collection incomplete' FAIL
            $summary.Live = $false
            $summary.History = $false
        }
    }
    $ctx = New-PCWatchContext -StateType ([BackupState]) -Checks $checks
    $ctx.Json = $true
    $only = $PreflightOnly -or $WhatIfPreference
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback:$NoRollback -WhatIf:$WhatIfPreference
    $result = [ordered]@{
        Version=$script:Version; PreflightOnly=$only; ExitCode=$ctx.ExitCode
        Mask=[long]$ctx.State; Days=$Days; Checks=$rows.ToArray()
    }
    $written = $false
    if ($windows -and $Report -and !$WhatIfPreference -and !$PreflightOnly) {
        try {
            if (![IO.Path]::IsPathRooted($Report) -or $Report -notmatch '^([a-zA-Z]:[\\/]|/).+\.json$') { throw 'Invalid report path' }
            $stream = [IO.File]::Open($Report,'CreateNew','Write','None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes(($result | ConvertTo-Json -Depth 5))
                $stream.Write($bytes,0,$bytes.Length)
                $written = $true
            } finally { $stream.Dispose() }
        } catch {
            Add-BackupRow 'Cannot create report; use a new local JSON path' FAIL
            $result.Checks = $rows.ToArray()
            if (!$result.ExitCode) { $result.ExitCode = 40 }
        }
    }
    if ($Json) { $result | ConvertTo-Json -Depth 5 }
    else {
        Write-Host ('  ----  Exit {0}  |  Mask {1}  |  {2} checks' -f $result.ExitCode,$result.Mask,$rows.Count)
        if ($written) { Write-Host "  Report: $Report"; Open-ReportFolder $Report $NoOpen }
    }
    $script:BackupExit = $result.ExitCode
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BackupDiagnostic $Server $Share $IPv4 $Days $Samples $IntervalSeconds $Report $Json $PreflightOnly $NoRollback $NoOpen
    exit $script:BackupExit
}
