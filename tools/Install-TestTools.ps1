#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 r4d1um
<#
.SYNOPSIS
    Puts the pinned test tools (tools/test-tools.psd1) into .tools/Modules - only what is missing.
.DESCRIPTION
    Every module listed in tools/test-tools.psd1 is saved with Save-Module into
    <repo>/.tools/Modules/<Name>/<Version>/ unless that exact version is already there.
    The folder is git-ignored and cached by CI, so a second run downloads nothing.
    The folder is then put first on PSModulePath of the current session (and of later CI
    steps via GITHUB_ENV), so Import-Module picks the pinned versions, not whatever the
    machine has installed.
.PARAMETER ToolsDir
    Where the modules go. Default: <repo>/.tools/Modules.
.EXAMPLE
    . ./tools/Install-TestTools.ps1     # dot-source: PSModulePath is set in your session
    Invoke-Pester -Path scripts -Output Detailed
#>
[CmdletBinding()]
param(
    [string]$ToolsDir = (Join-Path (Split-Path -Parent $PSScriptRoot) '.tools/Modules')
)

$ErrorActionPreference = 'Stop'
$pins = (Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'test-tools.psd1')).Modules
New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null

$missing = @($pins | Where-Object { -not (Test-Path -LiteralPath (Join-Path $ToolsDir "$($_.Name)/$($_.Version)")) })
if ($missing.Count -gt 0 -and $PSVersionTable.PSVersion.Major -lt 6) {
    # Windows PowerShell 5.1 needs the NuGet provider and TLS 1.2 to reach the gallery
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue |
              Where-Object { $_.Version -ge [version]'2.8.5.201' })) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser | Out-Null
    }
}

foreach ($m in $pins) {
    $target = Join-Path $ToolsDir "$($m.Name)/$($m.Version)"
    if (Test-Path -LiteralPath $target) {
        Write-Host ("  [ OK ] {0,-18} {1,-8} cached" -f $m.Name, $m.Version) -ForegroundColor Green
        continue
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Save-Module -Name $m.Name -RequiredVersion $m.Version -Path $ToolsDir -Repository PSGallery -Force
    Write-Host ("  [ GET] {0,-18} {1,-8} downloaded in {2:N1} s" -f $m.Name, $m.Version, $sw.Elapsed.TotalSeconds) -ForegroundColor Yellow
}

$full = (Resolve-Path -LiteralPath $ToolsDir).Path
if (($env:PSModulePath -split [IO.Path]::PathSeparator) -notcontains $full) {
    $env:PSModulePath = $full + [IO.Path]::PathSeparator + $env:PSModulePath
}
if ($env:GITHUB_ENV) {
    Add-Content -LiteralPath $env:GITHUB_ENV -Value "PSModulePath=$env:PSModulePath"
}
