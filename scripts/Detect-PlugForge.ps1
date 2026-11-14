<#
.SYNOPSIS
    Intune / SCCM detection rule: exit 0 with output when PlugForge is installed (and hardened), exit 1 with no output otherwise.

.DESCRIPTION
    Intune treats "exit code 0 AND something written to STDOUT" as detected. This script checks:
      * %ProgramFiles%\PlugForge\plugforge.exe exists and its product version is >= -MinimumVersion
      * %ProgramData%\PlugForge is hardened: `plugforge policy` does not report an UNTRUSTED (user-writable) policy file, and the
        audit log hash chain verifies (`plugforge audit-verify`)
    It never changes anything.

.PARAMETER MinimumVersion
    Lowest acceptable version (compared as [version]).

.PARAMETER InstallDir
    Expected install folder.

.PARAMETER SkipHardeningCheck
    Only check the files and the version.

.EXAMPLE
    .\Detect-PlugForge.ps1 -MinimumVersion 1.0.0
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [version]$MinimumVersion = '1.0.0',
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'PlugForge'),
    [switch]$SkipHardeningCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $exe = Join-Path $InstallDir 'plugforge.exe'
    if (-not (Test-Path -LiteralPath $exe)) { exit 1 }

    $raw = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    # "1.0.0+abcdef" / "1.0.0-beta" -> 1.0.0
    $clean = ($raw -split '[+\-]')[0]
    $installed = [version]$clean
    if ($installed -lt $MinimumVersion) { exit 1 }

    if (-not $SkipHardeningCheck) {
        $policy = & $exe policy 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or $policy -match 'UNTRUSTED') { exit 1 }
        & $exe audit-verify *> $null
        if ($LASTEXITCODE -ne 0) { exit 1 }
    }

    Write-Output "PlugForge $installed detected in $InstallDir"
    exit 0
} catch {
    exit 1
}
