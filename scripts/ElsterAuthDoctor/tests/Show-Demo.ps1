# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Runs ElsterAuthDoctor against an invented PC and the invented log. Works on any system.
.EXAMPLE
    ./Show-Demo.ps1 -Pc Messy
#>
[CmdletBinding()]
param([ValidateSet('Clean', 'Messy', 'Missing', 'HalfRemoved')][string]$Pc = 'Messy', [string]$OutDir)
# $OutDir, not $ReportDir: dot-sourcing the script below would reset a variable of that name
$pcs = & (Join-Path $PSScriptRoot 'fixtures/sample-pcs.ps1')
$sample = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/elster-authenticator.log') -Raw
if ($Pc -eq 'Clean') { $sample = @($sample -split "`n" | Where-Object { $_ -notmatch 'WARN|ERROR|^\s+at ' }) -join "`n" }
$sample = $sample.Replace('2026-01-10', (Get-Date -Format 'yyyy-MM-dd'))
$file = Join-Path ([IO.Path]::GetTempPath()) ('elster-demo-' + [guid]::NewGuid().ToString('N') + '.log')
[IO.File]::WriteAllText($file, $sample)
. (Join-Path $PSScriptRoot '../Invoke-ElsterAuthDoctor.ps1')
# stand-ins for the functions that read the system
function Test-PCWatchWindows { $true }
function Get-ElsterFacts { $pcs[$Pc] }
function Get-ElsterLogFiles { if ($Pc -in 'Clean', 'Messy') { Get-Item -LiteralPath $file } }
function Get-ElsterKnownNames { [pscustomobject]@{ Names = @('mara.muster', 'Mara Muster'); Hosts = @('LAB-PC01') } }
try { Invoke-ElsterAuthDoctor -Days 14 -ReportDir $OutDir -NoOpen $true -NoLog (!$OutDir) } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
