#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Checks whether the ElsterAuthenticator is installed cleanly and explains what is wrong if not.
.DESCRIPTION
    Read-only and on demand. Looks at everything an ElsterAuthenticator installation leaves on a
    Windows PC: the entries under installed programs, the program files and their signature, second
    or half-removed installations, shortcuts and autostart entries that lead nowhere, the running
    program and its local port 24848, the Windows smart card service and the program's own log.
    Every point gets OK, INFO, HINT or PROBLEM and, where needed, what to do.

    The program's log (elster-authenticator.log) is anonymised in memory before anything is
    counted, shown or written: names, accounts, computers, addresses, tax and serial numbers,
    certificate data, passwords and keys become placeholders such as <NAME-1>. If that cannot be
    done completely, no log text is written at all. The original log is never changed or copied.

    The result goes to one new log file (report plus anonymised program log) and the Explorer
    opens with it selected. Nothing is changed on the PC and nothing is sent anywhere.
.PARAMETER Days
    How many days back the program's log is counted (1-90). Default 14.
.PARAMETER LogPath
    Read these log files instead of the ones in the profile of the current user.
.PARAMETER LogOnly
    Only anonymise and read the program's log, do not look at the installation. Works with -LogPath on
    macOS and Linux too, for a log that came from another PC.
.PARAMETER Redact
    More names or words to mask, for example the name in a certificate file. Names of the current
    user, the accounts on this PC and the computer are known without this.
.PARAMETER ReportDir
    Folder for the log. Default: %LOCALAPPDATA%\ElsterAuthDoctor. A new file per run.
.PARAMETER NoOpen
    Do not open the folder of the new log in the Explorer.
.PARAMETER NoLog
    Do not write a log file and do not open the Explorer.
.PARAMETER Json
    Print one JSON object instead of the screen.
.PARAMETER PreflightOnly
    Only check that this is Windows.
.PARAMETER NoRollback
    Kept for the common interface; nothing is changed, so there is nothing to roll back.
.OUTPUTS
    Exit code 0 clean, 10 preflight, 40 not installed, problems or hints to review.
.EXAMPLE
    .\Invoke-ElsterAuthDoctor.ps1
.EXAMPLE
    .\Invoke-ElsterAuthDoctor.ps1 -Redact 'Mara Muster' -NoOpen
.EXAMPLE
    ./Invoke-ElsterAuthDoctor.ps1 -LogOnly -LogPath ./elster-authenticator.log -Redact 'Mara Muster','LAB-PC01'
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script parameters are read inside the functions, which the rule does not follow.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(1,90)][int]$Days = 14,
    [string[]]$LogPath, [switch]$LogOnly, [string[]]$Redact, [string]$ReportDir,
    [switch]$Json, [switch]$PreflightOnly, [switch]$NoRollback, [switch]$NoOpen, [switch]$NoLog
)
$script:Version = '1.0.0'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../modules/PCWatch.Core/PCWatch.Core.psd1') -ErrorAction Stop

[Flags()] enum ElsterState {
    None = 0
    Runnable = 1        # Windows, or -LogOnly
    Analysed = 2
    Installed = 4
    Clean = 8           # no PROBLEM and no HINT
    LogAnonymised = 16  # nothing readable was left over (or there is no log)
}

$script:Port = 24848                    # the program's standard port on localhost (user manual)
$script:MaxLogBytes = 2MB               # the newest part of each log file
$script:ProgramName = '^Elster[ -]?Authenticator'
# Hosts and numbers that say something about a fault and nothing about a person.
$script:KeepHosts = '(?i)(?:^|\.)elster\.de$'
$script:KeepNumbers = '^610\d{6}$'      # result codes of the tax software (ERiC)

# Java exceptions worth explaining: name (without package) -> meaning, what to do.
$script:KnownErrors = [ordered]@{
    BindException            = @('the local port was already taken', 'Another program or a second instance uses port 24848. Close it and start the ElsterAuthenticator again.')
    CardException            = @('the smart card or security stick did not answer', 'Unplug the stick, plug it in directly (no hub) and use only one stick at a time.')
    CardNotPresentException  = @('no card or stick was found', 'Plug the stick in before starting the login.')
    PKCS11Exception          = @('the driver of the stick or card reported an error', 'Reinstall the stick or card driver; the code after the name says which error it was.')
    LoginException           = @('the login at the stick, card or certificate failed', 'Check the PIN. Do not guess: a stick locks itself after a few wrong tries.')
    UnknownHostException     = @('a server name could not be resolved', 'Check the internet connection and the proxy settings of the ElsterAuthenticator.')
    ConnectException         = @('a connection was refused', 'Check firewall, virus scanner and proxy settings.')
    SocketTimeoutException   = @('a server did not answer in time', 'Try again later; check the proxy settings.')
    SSLHandshakeException    = @('the encrypted connection was refused', 'Often a virus scanner or proxy that opens encrypted traffic. Check the clock of the PC too.')
    AccessDeniedException    = @('a file could not be written or read', 'Check the rights on the program folder and on .elster-authenticator in the profile.')
    OutOfMemoryError         = @('the program ran out of memory', 'Restart the PC; if it stays, reinstall the program.')
    NoClassDefFoundError     = @('program files are missing', 'The installation is damaged: uninstall and install again.')
    ClassNotFoundException   = @('program files are missing', 'The installation is damaged: uninstall and install again.')
    UnsatisfiedLinkError     = @('a system library is missing', 'The installation is damaged: uninstall and install again.')
}

# === I/O: every system access goes through these, so Pester can mock them ====

function Get-ElsterOs {
    try {
        $o = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        return [pscustomobject]@{ Build = [int]$o.BuildNumber; Server = ([int]$o.ProductType -ne 1) }
    } catch { return $null }
}

# "Installed programs": the machine (64 and 32 bit) and the current user.
$script:UninstallKeys = [ordered]@{
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'             = 'all users'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' = 'all users (32 bit)'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'             = 'this user'
}

function Get-ElsterUninstallEntries ($Places = $script:UninstallKeys) {
    foreach ($root in $Places.Keys) {
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $name = [string]$key.GetValue('DisplayName')
            if ($name -notmatch $script:ProgramName) { continue }
            [pscustomobject]@{
                Name = $name; Version = [string]$key.GetValue('DisplayVersion'); Scope = $Places[$root]
                InstallLocation = [string]$key.GetValue('InstallLocation'); UninstallString = [string]$key.GetValue('UninstallString')
            }
        }
    }
}

function Get-ElsterDefaultFolders {
    # Where the installer puts the program unless told otherwise, and the folder of the manual's example.
    $out = @()
    if ($env:LOCALAPPDATA) { $out += (Join-Path $env:LOCALAPPDATA 'ElsterAuthenticator'), (Join-Path $env:LOCALAPPDATA 'Programs\ElsterAuthenticator') }
    foreach ($p in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($p) { $out += Join-Path $p 'ElsterAuthenticator' } }
    if ($env:SystemDrive) { $out += Join-Path "$env:SystemDrive\" 'ElsterAuthenticator' }
    return @($out | Select-Object -Unique)
}

function Get-ElsterFolder ([string]$Dir) {
    $r = [ordered]@{ Dir = $Dir; Exists = $false; HasFiles = $false; Exe = $false; ExeVersion = ''; Uninstaller = $false; Metadata = $false; Signature = ''; Signer = '' }
    if (!$Dir -or !(Test-Path -LiteralPath $Dir -PathType Container)) { return [pscustomobject]$r }
    $r.Exists = $true
    $r.HasFiles = @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue | Select-Object -First 1).Count -gt 0
    $r.Uninstaller = Test-Path -LiteralPath (Join-Path $Dir 'uninstall.exe') -PathType Leaf
    $r.Metadata = Test-Path -LiteralPath (Join-Path $Dir '.install4j') -PathType Container
    $exe = Join-Path $Dir 'ElsterAuthenticator.exe'
    if (Test-Path -LiteralPath $exe -PathType Leaf) {
        $r.Exe = (Get-Item -LiteralPath $exe -Force).Length -gt 0
        try { $r.ExeVersion = [string](Get-Item -LiteralPath $exe -Force).VersionInfo.FileVersion } catch { $r.ExeVersion = '' }
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
            $r.Signature = [string]$sig.Status
            if ($sig.SignerCertificate) { $r.Signer = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
        } catch { $r.Signature = 'Unknown' }
    }
    return [pscustomobject]$r
}

function Get-ElsterShortcuts {
    # Autostart (registry and startup folders), start menu and desktop: what points to the program, and does it exist?
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
                   'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
        $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if (!$item) { continue }
        foreach ($n in $item.GetValueNames()) {
            $target = Get-ElsterCommandPath ([string]$item.GetValue($n))
            if ($target -match 'Elster[ -]?Authenticator[^\\/]*\.exe$') {
                [pscustomobject]@{ Kind = 'Autostart'; Target = $target; TargetExists = (Test-Path -LiteralPath $target -PathType Leaf) }
            }
        }
    }
    try { $shell = New-Object -ComObject WScript.Shell } catch { return }
    foreach ($f in @(@('Startup', 'Autostart'), @('CommonStartup', 'Autostart'), @('Programs', 'Start menu'), @('CommonPrograms', 'Start menu'),
                     @('DesktopDirectory', 'Desktop'), @('CommonDesktopDirectory', 'Desktop'))) {
        $dir = [Environment]::GetFolderPath($f[0])
        if (!$dir) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $dir -Filter '*.lnk' -File -Recurse:($f[1] -eq 'Start menu') -ErrorAction SilentlyContinue)) {
            if ($f[1] -eq 'Start menu' -and $lnk.DirectoryName -match '[\\/](?:Startup|Autostart)$') { continue }   # already counted
            try { $target = [string]$shell.CreateShortcut($lnk.FullName).TargetPath } catch { continue }
            if ($target -match 'Elster[ -]?Authenticator[^\\/]*[\\/][^\\/]+$') {
                [pscustomobject]@{ Kind = $f[1]; Target = $target; TargetExists = (Test-Path -LiteralPath $target -PathType Leaf) }
            }
        }
    }
}

function Get-ElsterProcesses {
    @(Get-Process -Name 'ElsterAuthenticator' -ErrorAction SilentlyContinue | ForEach-Object {
        $path = try { [string]$_.Path } catch { '' }
        [pscustomobject]@{ Id = $_.Id; Path = $path } })
}

function Get-ElsterPortOwner {
    # Process id and name of who listens on the port; $null = nobody; Name '' = cannot be read.
    try { $c = @(Get-NetTCPConnection -LocalPort $script:Port -State Listen -ErrorAction Stop)[0] } catch { return $null }
    $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    return [pscustomobject]@{ Id = [int]$c.OwningProcess; Name = $(if ($p) { $p.ProcessName } else { '' }) }
}

function Get-ElsterCardService {
    try {
        $s = Get-CimInstance Win32_Service -Filter "Name='SCardSvr'" -ErrorAction Stop
        if (!$s) { return $null }
        return [pscustomobject]@{ Running = ($s.State -eq 'Running'); Disabled = ($s.StartMode -eq 'Disabled') }
    } catch { return $null }
}

function Get-ElsterUserFolder { return (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.elster-authenticator') }

function Get-ElsterLogFiles ([string[]]$Paths) {
    if ($Paths) { return @($Paths | ForEach-Object { Get-Item -LiteralPath $_ -ErrorAction Stop }) }
    $dir = Get-ElsterUserFolder
    if (!(Test-Path -LiteralPath $dir -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $dir -File -Filter 'elster-authenticator*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '\.log(?:[.-]?\d+)?$' } | Sort-Object LastWriteTime -Descending | Select-Object -First 5)
}

function Read-ElsterLog ([string]$Path) {
    # The newest part, also while the program has the file open. UTF-8, else Latin-1 (older Java).
    $s = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $cut = $s.Length -gt $script:MaxLogBytes
        if ($cut) { $null = $s.Seek(-$script:MaxLogBytes, 'End') }
        $m = [IO.MemoryStream]::new()
        $s.CopyTo($m)
        $bytes = $m.ToArray()
    } finally { $s.Dispose() }
    if ($cut) {      # start with a whole line (this also never splits a character)
        $nl = [Array]::IndexOf($bytes, [byte]10)
        if ($nl -ge 0) { $rest = [byte[]]::new($bytes.Length - $nl - 1); [Array]::Copy($bytes, $nl + 1, $rest, 0, $rest.Length); $bytes = $rest }
    }
    try { $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) } catch { $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes) }
    return [pscustomobject]@{ Text = $text.TrimStart([char]0xFEFF); Cut = $cut }
}

function Get-ElsterKnownNames {
    # Everything Windows knows about the people and the computer, so it can be masked in the log.
    $names = [Collections.Generic.List[string]]::new()
    $hosts = [Collections.Generic.List[string]]::new()
    foreach ($n in $env:USERNAME, $env:USER, [Environment]::UserName) { if ($n) { $names.Add($n) } }
    foreach ($h in $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERDNSDOMAIN, [Environment]::MachineName) { if ($h) { $hosts.Add($h) } }
    if (Test-PCWatchWindows) {
        try { foreach ($u in @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE AND Disabled=FALSE' -ErrorAction Stop)) { $names.Add([string]$u.Name); $names.Add([string]$u.FullName) } } catch { Write-Verbose 'local accounts not readable' }
        $users = Split-Path -Parent ([Environment]::GetFolderPath('UserProfile'))
        foreach ($d in @(Get-ChildItem -LiteralPath $users -Directory -ErrorAction SilentlyContinue)) { if ($d.Name -notin 'Public', 'Default', 'All Users', 'Default User') { $names.Add($d.Name) } }
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        foreach ($p in 'RegisteredOwner', 'RegisteredOrganization') { if ($cv -and $cv.PSObject.Properties[$p]) { $names.Add([string]$cv.$p) } }
    }
    return [pscustomobject]@{ Names = @($names | Where-Object { $_ } | Select-Object -Unique); Hosts = @($hosts | Where-Object { $_ } | Select-Object -Unique) }
}

function Test-DesktopSession { return [Environment]::UserInteractive }

function Open-ReportFolder ($Path, $Disabled) {
    # Show the new log in Explorer (selected). Never in -Json runs, with -NoOpen, off Windows
    # or without a desktop session.
    if ($Disabled -or !$Path -or !(Test-PCWatchWindows) -or !(Test-DesktopSession)) { return }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path) } catch { return }
}

function Get-ElsterFacts {
    $entries = @(Get-ElsterUninstallEntries | ForEach-Object {
        $_ | Add-Member -NotePropertyName Dir -NotePropertyValue (Get-ElsterEntryFolder $_) -PassThru })
    $dirs = @(@($entries | ForEach-Object { $_.Dir }) + @(Get-ElsterDefaultFolders) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\', '/') } | Select-Object -Unique)
    return [pscustomobject]@{
        Os = Get-ElsterOs
        Entries = $entries
        Folders = @($dirs | ForEach-Object { Get-ElsterFolder $_ } | Where-Object { $_.HasFiles })
        Shortcuts = @(Get-ElsterShortcuts)
        Processes = @(Get-ElsterProcesses)
        PortOwner = Get-ElsterPortOwner
        CardService = Get-ElsterCardService
        UserFolder = (Test-Path -LiteralPath (Get-ElsterUserFolder) -PathType Container)
    }
}

# === Pure logic (no I/O) ====================================================

function Get-ElsterCommandPath ([string]$Command) {
    # The program of a command line, with or without quotes and arguments.
    $c = $Command.Trim()
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.exe)(?:\s|$)') { return $Matches[1] }
    return $c
}

function Get-ElsterParent ([string]$Path) {
    # Split-Path without a look at the drive, for Windows paths on any system.
    $i = $Path.LastIndexOfAny([char[]]'\/')
    if ($i -le 0) { return '' }
    return $Path.Substring(0, $i)
}

function Get-ElsterEntryFolder ($Entry) {
    if ($Entry.InstallLocation.Trim('"', ' ')) { return $Entry.InstallLocation.Trim('"', ' ').TrimEnd('\', '/') }
    if ($Entry.UninstallString) { return (Get-ElsterParent (Get-ElsterCommandPath $Entry.UninstallString)) }
    return ''
}

function Test-ElsterSameFolder ([string]$A, [string]$B) { return ($A.TrimEnd('\', '/') -replace '/', '\') -ieq ($B.TrimEnd('\', '/') -replace '/', '\') }

function New-ElsterRow ([string]$Area, [string]$Level, [string]$Text, [string[]]$Actions = @()) {
    return [pscustomobject]@{ Area = $Area; Level = $Level; Text = $Text; Actions = @($Actions) }
}

function Get-ElsterInstallRows ($F) {
    $rows = [Collections.Generic.List[object]]::new()
    $reinstall = 'Uninstall the ElsterAuthenticator under Settings > Apps, restart the PC and install the current version from Mein ELSTER.'
    $entries = @($F.Entries)
    $folders = @($F.Folders)
    $good = @()

    # 1. installed at all, and only once
    if (!$entries.Count) {
        $programs = @($folders | Where-Object { $_.Exe })
        if ($programs.Count) { $rows.Add((New-ElsterRow 'Installation' 'PROBLEM' ('Program files exist, but Windows does not list the program as installed: {0}' -f (@($programs | ForEach-Object { $_.Dir }) -join ', ')) @('Install the current version from Mein ELSTER into the same folder; that registers it again.'))) }
        else { $rows.Add((New-ElsterRow 'Installation' 'PROBLEM' 'The ElsterAuthenticator is not installed (not for this user and not for all users).' @('Download it from Mein ELSTER and install it. It is only needed for a security stick or signature card.'))) }
    }
    elseif ($entries.Count -eq 1) { $rows.Add((New-ElsterRow 'Installation' 'OK' ('Installed once: {0}, for {1}' -f $(if ($entries[0].Version) { 'version ' + $entries[0].Version } else { $entries[0].Name }), $entries[0].Scope))) }
    else {
        $rows.Add((New-ElsterRow 'Installation' 'PROBLEM' ('Installed {0} times: {1}' -f $entries.Count, (@($entries | ForEach-Object { '{0} for {1}' -f $(if ($_.Version) { $_.Version } else { $_.Name }), $_.Scope }) -join '; ')) `
            @('The manual advises against more than one installation. Uninstall all of them, restart the PC and install the current version once.')))
    }

    # 2. the files behind every entry
    foreach ($e in $entries) {
        $d = @($folders | Where-Object { $e.Dir -and (Test-ElsterSameFolder $_.Dir $e.Dir) })
        if (!$d.Count) { $rows.Add((New-ElsterRow 'Files' 'PROBLEM' ('The entry for {0} leads nowhere: its folder is missing or empty.' -f $e.Scope) @('Install the current version once over it, then uninstall it if you do not need it.'))); continue }
        $d = $d[0]
        $missing = @()
        if (!$d.Exe) { $missing += 'ElsterAuthenticator.exe' }
        if (!$d.Uninstaller) { $missing += 'uninstall.exe' }
        if (!$d.Metadata) { $missing += '.install4j (data of the uninstaller)' }
        if ($missing.Count) { $rows.Add((New-ElsterRow 'Files' $(if ($d.Exe) { 'HINT' } else { 'PROBLEM' }) ('Missing in {0}: {1}' -f $d.Dir, ($missing -join ', ')) @('Install the current version again into the same folder.'))) }
        else { $rows.Add((New-ElsterRow 'Files' 'OK' ('Program and uninstaller are complete: {0}' -f $d.Dir))) }
        if ($d.Exe) {
            $good += $d
            switch ($d.Signature) {
                'Valid'        { $rows.Add((New-ElsterRow 'Signature' 'OK' ('The program is signed and unchanged. Signed by: {0}' -f $d.Signer))) }
                'HashMismatch' { $rows.Add((New-ElsterRow 'Signature' 'PROBLEM' 'The program file was changed after it was signed (damaged or manipulated).' @('Do not start it. Scan the PC for malware.', $reinstall))) }
                'NotSigned'    { $rows.Add((New-ElsterRow 'Signature' 'HINT' 'The program file has no signature, so its origin cannot be checked.' @('If you did not download it from elster.de yourself: uninstall it and install the version from there.'))) }
                default        { $rows.Add((New-ElsterRow 'Signature' 'HINT' ('The signature could not be confirmed ({0}).' -f $(if ($d.Signature) { $d.Signature } else { 'not checked' })) @('Check the clock and the internet connection, then run this again.'))) }
            }
        }
    }

    # 3. what earlier installations left behind
    $left = @($folders | Where-Object { $x = $_; !@($entries | Where-Object { $_.Dir -and (Test-ElsterSameFolder $_.Dir $x.Dir) }).Count })
    if ($left.Count -and $entries.Count) { $rows.Add((New-ElsterRow 'Leftovers' 'HINT' ('Folder(s) of an earlier installation: {0}' -f (@($left | ForEach-Object { $_.Dir }) -join ', ')) @('Close the ElsterAuthenticator, look into the folder and delete it if it holds nothing of your own.'))) }
    elseif ($left.Count -and !@($left | Where-Object { $_.Exe }).Count) { $rows.Add((New-ElsterRow 'Leftovers' 'HINT' ('Remains of an uninstalled version: {0}' -f (@($left | ForEach-Object { $_.Dir }) -join ', ')) @('Delete the folder if it holds nothing of your own.'))) }
    $broken = @($F.Shortcuts | Where-Object { !$_.TargetExists })
    if ($broken.Count) { $rows.Add((New-ElsterRow 'Leftovers' 'HINT' ('{0} shortcut(s) or autostart entries lead to a missing file: {1}' -f $broken.Count, (@($broken | Group-Object Kind | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Count }) -join ', ')) @('Delete them; the installer creates new ones.'))) }
    if (!$left.Count -and !$broken.Count) { $rows.Add((New-ElsterRow 'Leftovers' 'OK' 'No remains of earlier installations and no dead shortcuts.')) }
    if (!$entries.Count -and $F.UserFolder) { $rows.Add((New-ElsterRow 'Leftovers' 'INFO' 'The settings folder .elster-authenticator is still in the profile (the uninstaller keeps it unless told otherwise).')) }

    # 4. autostart
    $auto = @($F.Shortcuts | Where-Object { $_.Kind -eq 'Autostart' -and $_.TargetExists })
    if ($entries.Count) {
        if ($auto.Count -gt 1) { $rows.Add((New-ElsterRow 'Autostart' 'HINT' ('It is started {0} times at logon.' -f $auto.Count) @('Keep one entry: Task Manager > Startup apps.'))) }
        elseif ($auto.Count -eq 1) { $rows.Add((New-ElsterRow 'Autostart' 'OK' 'Starts at logon.')) }
        else { $rows.Add((New-ElsterRow 'Autostart' 'INFO' 'Does not start at logon. Start it by hand before you log in with a stick or card.')) }
    }

    # 5. running, and is it the installed one?
    $procs = @($F.Processes)
    $strange = @($procs | Where-Object { $p = $_; $p.Path -and !@($good | Where-Object { Test-ElsterSameFolder $_.Dir (Get-ElsterParent $p.Path) }).Count })
    if ($strange.Count) { $rows.Add((New-ElsterRow 'Running' 'PROBLEM' ('It runs from a folder that belongs to no installation: {0}' -f $strange[0].Path) @('Quit it (icon in the notification area) and start the installed one from the start menu.'))) }
    elseif ($procs.Count) { $rows.Add((New-ElsterRow 'Running' 'OK' 'The program is running.')) }
    elseif ($entries.Count) { $rows.Add((New-ElsterRow 'Running' 'INFO' 'The program is not running, so its port could only be checked for other users of it.')) }

    # 6. the local port the browser talks to
    $own = $F.PortOwner
    if ($own -and @($procs | Where-Object { $_.Id -eq $own.Id }).Count) { $rows.Add((New-ElsterRow 'Port' 'OK' ('It answers on port {0}.' -f $script:Port))) }
    elseif ($own -and $own.Name -ne 'ElsterAuthenticator') {
        $who = if ($own.Name) { $own.Name } else { 'another program' }
        $rows.Add((New-ElsterRow 'Port' 'PROBLEM' ('Port {0} is taken by {1}.' -f $script:Port, $who) @("Quit $who or stop its autostart, then start the ElsterAuthenticator again.")))
    }
    elseif ($procs.Count -and !$own) {
        if ($F.Os -and $F.Os.Server) { $rows.Add((New-ElsterRow 'Port' 'INFO' ('Nothing listens on port {0}. On Windows Server each session may use its own port.' -f $script:Port))) }
        else { $rows.Add((New-ElsterRow 'Port' 'HINT' ('The program runs, but nothing listens on port {0}. Mein ELSTER cannot reach it.' -f $script:Port) @('Quit and restart it. Look at the port in its settings; another one there is fine if the browser finds it.'))) }
    }

    # 7. Windows around it
    if ($F.CardService) {
        if ($F.CardService.Disabled) { $rows.Add((New-ElsterRow 'Smart card' 'PROBLEM' 'The Windows smart card service is disabled. Sticks and cards cannot work.' @('services.msc > Smart Card > startup type Automatic, then Start.'))) }
        elseif ($F.CardService.Running) { $rows.Add((New-ElsterRow 'Smart card' 'OK' 'The Windows smart card service is running.')) }
        else { $rows.Add((New-ElsterRow 'Smart card' 'INFO' 'The Windows smart card service is stopped. Windows starts it when a stick or reader is plugged in; run this again with the stick in.')) }
    }
    if ($F.Os) {
        $ok = if ($F.Os.Server) { $F.Os.Build -in 17763, 20348 } else { $F.Os.Build -ge 22000 }
        if ($ok) { $rows.Add((New-ElsterRow 'Windows' 'OK' 'This Windows version is on the list of supported ones.')) }
        else { $rows.Add((New-ElsterRow 'Windows' 'HINT' ('This Windows (build {0}) is not on the list of supported versions (Windows 11, Windows Server 2019 and 2022; manual of version 67.1.0).' -f $F.Os.Build) @('It may still work. Check the current list on elster.de.'))) }
    }
    return $rows.ToArray()
}

function Measure-ElsterLog ([string]$Text, [datetime]$Since) {
    # Counts over an already anonymised log. A line without a date belongs to the line before it;
    # a log without any date counts as a whole.
    $r = [pscustomobject]@{ Lines = 0; Errors = 0; Warnings = 0; Dated = $false; LastEntry = $null; Causes = @{} }
    $in = $true
    foreach ($line in ($Text -split '\r?\n')) {
        if (!$line.Trim()) { continue }
        $m = [regex]::Match($line, '^\W{0,3}(?:(\d{4})-(\d\d)-(\d\d)|(\d\d)\.(\d\d)\.(\d{4}))\b')
        if ($m.Success) {
            $g = $m.Groups
            $iso = if ($g[1].Success) { '{0}-{1}-{2}' -f $g[1].Value, $g[2].Value, $g[3].Value } else { '{0}-{1}-{2}' -f $g[6].Value, $g[5].Value, $g[4].Value }
            $d = [datetime]::MinValue
            if ([datetime]::TryParseExact($iso, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) {
                if (!$r.Dated) { $r.Dated = $true; $r.Lines = 0; $r.Errors = 0; $r.Warnings = 0; $r.Causes = @{} }
                $in = $d -ge $Since.Date
                if ($null -eq $r.LastEntry -or $d -gt $r.LastEntry) { $r.LastEntry = $d }
            }
        }
        if (!$in) { continue }
        $r.Lines++
        if ($line -cmatch '\b(?:FATAL|ERROR|SEVERE|SCHWERWIEGEND)\b') { $r.Errors++ }
        elseif ($line -cmatch '\b(?:WARN|WARNING|WARNUNG)\b') { $r.Warnings++ }
        foreach ($x in [regex]::Matches($line, '(?<![\w$])(?:[a-z][\w$]*\.)+([A-Z][\w$]*(?:Exception|Error))\b(?![.(])')) {
            $n = $x.Groups[1].Value
            $r.Causes[$n] = 1 + [int]$r.Causes[$n]
        }
    }
    return $r
}

function Get-ElsterLogRows ($Log, [int]$Days) {
    # $Log: Found, Anonymised, Unreadable, Stats, Masked
    $rows = [Collections.Generic.List[object]]::new()
    if ($Log.Unreadable) { $rows.Add((New-ElsterRow 'Program log' 'HINT' ('{0} log file(s) could not be read.' -f $Log.Unreadable))) }
    if (!$Log.Found) { if (!$Log.Unreadable) { $rows.Add((New-ElsterRow 'Program log' 'INFO' 'No log of the program in this profile (never started, or run by another user).')) }; return $rows.ToArray() }
    if (!$Log.Anonymised) { $rows.Add((New-ElsterRow 'Program log' 'HINT' 'The log could not be anonymised completely, so none of it was used or written.' @('Look at it yourself: .elster-authenticator in your profile.'))); return $rows.ToArray() }
    $s = $Log.Stats
    $span = if ($s.Dated) { 'in the last {0} days' -f $Days } else { 'in the newest part (no dates in it)' }
    if ($s.Dated -and $s.Lines -eq 0) { $rows.Add((New-ElsterRow 'Program log' 'INFO' ('No entries {0}, the last one is from {1:yyyy-MM-dd}.' -f $span, $s.LastEntry))); return $rows.ToArray() }
    $level = if ($s.Errors) { 'HINT' } else { 'OK' }
    $rows.Add((New-ElsterRow 'Program log' $level ('{0} error(s) and {1} warning(s) {2}.' -f $s.Errors, $s.Warnings, $span)))
    foreach ($n in @($s.Causes.Keys | Sort-Object { -[int]$s.Causes[$_] }, { $_ } | Select-Object -First 5)) {
        if ($script:KnownErrors.Contains($n)) { $rows.Add((New-ElsterRow 'Program log' $level ('{0} x {1}: {2}.' -f $s.Causes[$n], $n, $script:KnownErrors[$n][0]) @($script:KnownErrors[$n][1]))) }
        else { $rows.Add((New-ElsterRow 'Program log' 'INFO' ('{0} x {1}' -f $s.Causes[$n], $n))) }
    }
    return $rows.ToArray()
}

function Get-ElsterVerdict ($Rows, [bool]$NotInstalled) {
    if ($NotInstalled) { return 'NOT INSTALLED' }
    if (@($Rows | Where-Object Level -eq 'PROBLEM').Count) { return 'PROBLEM' }
    if (@($Rows | Where-Object Level -eq 'HINT').Count) { return 'ATTENTION' }
    return 'CLEAN'
}

function Format-ElsterMasked ($Counts) {
    $label = @{ NAME = 'names'; HOST = 'computers'; IP = 'addresses'; MAIL = 'mail addresses'; NUMBER = 'numbers'; ID = 'identifiers'; DN = 'certificate fields'
                FILE = 'certificate files'; SECRET = 'secrets'; BLOB = 'keys'; QUERY = 'link parameters'; TEXT = 'XML values' }
    $all = [int](($Counts.Values | Measure-Object -Sum).Sum)
    if (!$all) { return 'nothing to mask was found' }
    return '{0} places: {1}' -f $all, (@($Counts.Keys | Sort-Object { -[int]$Counts[$_] }, { $_ } | ForEach-Object { '{0} {1}' -f $Counts[$_], $label[$_] }) -join ', ')
}

function Get-ElsterReportLines ($Rows, [string]$Verdict, $Log, [bool]$OnlyLog, [int]$Days) {
    # The report as { Text; Color } lines: printed in colour on screen, plain text in the log.
    $L = [Collections.Generic.List[object]]::new()
    $add = { param($t, $c = 'Gray') $L.Add([pscustomobject]@{ Text = $t; Color = $c }) }
    $col = @{ OK = 'Green'; INFO = 'Cyan'; HINT = 'Yellow'; PROBLEM = 'Red' }
    & $add ('ELSTER AUTH DOCTOR {0}  -  {1}' -f $script:Version, $(if ($OnlyLog) { 'what does the log say?' } else { 'is the ElsterAuthenticator installed cleanly?' })) 'Cyan'
    & $add ('Run {0:yyyy-MM-dd HH:mm}, program log of the last {1} day(s)' -f (Get-Date), $Days) 'DarkGray'
    & $add ''
    & $add ('VERDICT  {0}' -f $Verdict) $(if ($Verdict -eq 'CLEAN') { 'Green' } elseif ($Verdict -eq 'ATTENTION') { 'Yellow' } else { 'Red' })
    & $add ''
    foreach ($r in $Rows) {
        & $add ('[{0,-7}] {1,-12} {2}' -f $r.Level, $r.Area, $r.Text) $col[$r.Level]
        foreach ($a in $r.Actions) { & $add ('           {0,-12} -> {1}' -f '', $a) 'White' }
    }
    if ($Log.Found -and $Log.Anonymised) { & $add ''; & $add ('Anonymised: {0}' -f (Format-ElsterMasked $Log.Masked)) 'DarkGray' }
    return $L.ToArray()
}

# === One run =================================================================

function Get-ElsterLogResult ([string[]]$Paths, $Anonymizer, [int]$Days) {
    # Reads and anonymises. The readable text never leaves this function.
    $out = [pscustomobject]@{ Found = 0; Unreadable = 0; Anonymised = $true; Text = ''; Stats = $null; Masked = $Anonymizer.Counts }
    $files = @()
    try { $files = @(Get-ElsterLogFiles $Paths) } catch { $out.Unreadable = 1 }
    $raw = [Text.StringBuilder]::new()
    $n = 0
    foreach ($f in $files) {
        try { $r = Read-ElsterLog $f.FullName } catch { $out.Unreadable++; continue }
        $n++
        $null = $raw.Append(("=== program log {0}, last changed {1:yyyy-MM-dd}{2} ===`n" -f $n, $f.LastWriteTime, $(if ($r.Cut) { ', only the newest part' } else { '' })))
        $null = $raw.Append($r.Text.TrimEnd()).Append("`n`n")
    }
    $out.Found = $n
    if (!$n) { return $out }
    try {
        $out.Text = ConvertTo-PCWatchAnonymousText -Anonymizer $Anonymizer -Text $raw.ToString()
        $out.Stats = Measure-ElsterLog $out.Text (Get-Date).AddDays(-$Days)
    } catch { $out.Anonymised = $false; $out.Text = ''; $out.Stats = $null }
    return $out
}

function Invoke-ElsterAuthDoctor {
    param($Days, $LogPath, $LogOnly, $Redact, $ReportDir, $Json, $PreflightOnly, $NoOpen = $false, $NoLog = $false)
    $appLogs = $LogPath
    $onlyLog = [bool]$LogOnly
    $runnable = (Test-PCWatchWindows) -or $onlyLog
    $state = @{ Done = $false; Installed = $false; Clean = $false; Safe = $false }
    $checks = @(
        @{ State = [ElsterState]::Runnable; Phase = 'Preflight'; Test = { $runnable }.GetNewClosure() }
        @{ State = [ElsterState]::Analysed; Phase = 'Post'; Test = { $state.Done }.GetNewClosure() }
        @{ State = [ElsterState]::Installed; Phase = 'Post'; Optional = $onlyLog; Test = { $state.Installed }.GetNewClosure() }
        @{ State = [ElsterState]::Clean; Phase = 'Post'; Test = { $state.Clean }.GetNewClosure() }
        @{ State = [ElsterState]::LogAnonymised; Phase = 'Post'; Test = { $state.Safe }.GetNewClosure() }
    )
    $only = $PreflightOnly -or $WhatIfPreference
    $rows = @()
    $lines = @()
    $verdict = 'NOT CHECKED'
    $log = $null
    $logPath = $null
    if ($runnable -and !$only) {
        try {
            $known = Get-ElsterKnownNames
            $anon = New-PCWatchAnonymizer -Names (@($known.Names) + @($Redact | Where-Object { $_ })) -Hosts $known.Hosts -KeepHosts $script:KeepHosts -KeepNumbers $script:KeepNumbers
            if (!$Json) { Write-Host '  [1/2] Reading and anonymising the program log ...' -ForegroundColor Cyan }
            $log = Get-ElsterLogResult $appLogs $anon $Days
            $notInstalled = $false
            if (!$onlyLog) {
                if (!$Json) { Write-Host '  [2/2] Checking the installation ...' -ForegroundColor Cyan }
                $facts = Get-ElsterFacts
                $state.Installed = @($facts.Entries).Count -gt 0
                $notInstalled = !$state.Installed -and !@($facts.Folders | Where-Object { $_.Exe }).Count
                $rows += @(Get-ElsterInstallRows $facts)
            }
            $rows += @(Get-ElsterLogRows $log $Days)
            # Paths in the report hold the account name as well. Its own counters: the log's numbers stay the log's.
            $own = New-PCWatchAnonymizer -Names @($known.Names) -Hosts $known.Hosts -KeepHosts $script:KeepHosts -KeepNumbers $script:KeepNumbers
            foreach ($r in @($rows | Where-Object { $_.Text.Contains('\') })) { $r.Text = ConvertTo-PCWatchAnonymousText -Anonymizer $own -Text $r.Text }
            $verdict = Get-ElsterVerdict $rows $notInstalled
            $lines = @(Get-ElsterReportLines $rows $verdict $log $onlyLog $Days)
            $state.Safe = $log.Anonymised
            $state.Clean = $verdict -eq 'CLEAN'
            $state.Done = $true
        } catch {
            $verdict = 'NOT CHECKED'
            $rows = @(New-ElsterRow 'Run' 'HINT' 'The run could not be completed.' @('Run again; if it repeats, note the exit code and mask shown below.'))
        }
    }
    $ctx = New-PCWatchContext -StateType ([ElsterState]) -Checks $checks -Tasks @()
    $ctx.Json = $true
    $null = Invoke-PCWatchRun -Ctx $ctx -PreflightOnly:$only -NoRollback -WhatIf:$WhatIfPreference
    $exit = $ctx.ExitCode
    if ($state.Done -and !$NoLog) {
        try {
            if (!$ReportDir) { $ReportDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ElsterAuthDoctor' }
            if (!(Test-Path -LiteralPath $ReportDir)) { $null = New-Item -ItemType Directory -Path $ReportDir -ErrorAction Stop }
            $name = 'ElsterAuthDoctor-{0}-{1}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 6))
            $logPath = Join-Path $ReportDir $name
            $text = (($lines | ForEach-Object { $_.Text }) -join "`n") + "`n"
            if ($log.Text) { $text += "`nThe program log below was anonymised automatically. Look through it before you pass it on.`n`n" + $log.Text }
            $stream = [IO.File]::Open($logPath, 'CreateNew', 'Write', 'None')
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes(($text -replace '\r?\n', "`r`n"))
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        } catch { $logPath = $null }
    }
    if ($Json) {
        [ordered]@{
            Version = $script:Version; PreflightOnly = [bool]$only; ExitCode = $exit; Mask = [long]$ctx.State; Verdict = $verdict
            Checks = @($rows | ForEach-Object { [ordered]@{ Area = $_.Area; Level = $_.Level; Text = $_.Text; Actions = @($_.Actions) } })
            Masked = $(if ($log) { $log.Masked } else { @{} }); Log = $logPath
        } | ConvertTo-Json -Depth 6
    }
    elseif ($state.Done) {
        Write-Host ''
        foreach ($l in $lines) { Write-Host ('  ' + $l.Text) -ForegroundColor $l.Color }
        Write-Host ''
        if ($logPath) {
            Write-Host "  Log: $logPath" -ForegroundColor DarkGray
            if ($log.Text) { Write-Host '  It holds the anonymised program log too. Look through it before you pass it on.' -ForegroundColor DarkGray }
            Open-ReportFolder $logPath $NoOpen
        }
        elseif (!$NoLog) { Write-Host '  The log file could not be written.' -ForegroundColor Yellow }
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, [long]$ctx.State) -ForegroundColor DarkGray
    } else {
        $what = if (!$runnable) { 'This script needs Windows (or -LogOnly with -LogPath).' } elseif ($only) { 'Preflight passed.' } else { 'The run could not be completed. Run it again.' }
        Write-Host "  $what" -ForegroundColor Yellow
        Write-Host ('  ----  Exit {0}  |  Mask {1}' -f $exit, [long]$ctx.State)
    }
    $script:DoctorExit = $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-ElsterAuthDoctor $Days $LogPath $LogOnly $Redact $ReportDir $Json $PreflightOnly $NoOpen $NoLog
    exit $script:DoctorExit
}
