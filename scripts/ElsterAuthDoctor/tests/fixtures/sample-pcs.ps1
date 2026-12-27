# SPDX-License-Identifier: MIT
# Invented PCs for the tests and the demo: the same shape as Get-ElsterFacts returns.
$user = 'C:\Users\mara.muster\AppData\Local\ElsterAuthenticator'
$all  = 'C:\Program Files\ElsterAuthenticator'
function New-SampleFolder ($Dir, $Signature = 'Valid', $Exe = $true, $Uninstaller = $true) {
    [pscustomobject]@{ Dir = $Dir; Exists = $true; HasFiles = $true; Exe = $Exe; ExeVersion = '67.1.0'; Uninstaller = $Uninstaller; Metadata = $Uninstaller
        Signature = $(if ($Exe) { $Signature } else { '' }); Signer = $(if ($Exe -and $Signature -eq 'Valid') { 'Sample Publisher' } else { '' }) }
}
function New-SampleEntry ($Dir, $Scope, $Version = '67.1.0') {
    [pscustomobject]@{ Name = "ElsterAuthenticator $Version"; Version = $Version; Scope = $Scope; InstallLocation = $Dir; UninstallString = "`"$Dir\uninstall.exe`""; Dir = $Dir }
}
$win11 = [pscustomobject]@{ Build = 26100; Server = $false }
$card  = [pscustomobject]@{ Running = $true; Disabled = $false }
@{
    Clean = [pscustomobject]@{
        Os = $win11; Entries = @(New-SampleEntry $user 'this user'); Folders = @(New-SampleFolder $user)
        Shortcuts = @([pscustomobject]@{ Kind = 'Autostart'; Target = "$user\ElsterAuthenticator.exe"; TargetExists = $true })
        Processes = @([pscustomobject]@{ Id = 4711; Path = "$user\ElsterAuthenticator.exe" })
        PortOwner = [pscustomobject]@{ Id = 4711; Name = 'ElsterAuthenticator' }; CardService = $card; UserFolder = $true
    }
    Messy = [pscustomobject]@{
        Os = [pscustomobject]@{ Build = 19045; Server = $false }
        Entries = @((New-SampleEntry $all 'all users' '60.0.0'), (New-SampleEntry $user 'this user'))
        Folders = @((New-SampleFolder $user), (New-SampleFolder 'C:\ElsterAuthenticator' 'NotSigned'))
        Shortcuts = @([pscustomobject]@{ Kind = 'Autostart'; Target = "$all\ElsterAuthenticator.exe"; TargetExists = $false }
                      [pscustomobject]@{ Kind = 'Desktop'; Target = "$all\ElsterAuthenticator.exe"; TargetExists = $false })
        Processes = @([pscustomobject]@{ Id = 4712; Path = 'C:\ElsterAuthenticator\ElsterAuthenticator.exe' })
        PortOwner = [pscustomobject]@{ Id = 99; Name = 'OtherProgram' }
        CardService = [pscustomobject]@{ Running = $false; Disabled = $true }; UserFolder = $true
    }
    Missing = [pscustomobject]@{
        Os = $win11; Entries = @(); Folders = @(); Shortcuts = @(); Processes = @(); PortOwner = $null; CardService = $card; UserFolder = $false
    }
    HalfRemoved = [pscustomobject]@{
        Os = $win11; Entries = @(); Folders = @(New-SampleFolder $user -Exe $false -Uninstaller $false)
        Shortcuts = @([pscustomobject]@{ Kind = 'Start menu'; Target = "$user\ElsterAuthenticator.exe"; TargetExists = $false })
        Processes = @(); PortOwner = $null; CardService = $card; UserFolder = $true
    }
}
