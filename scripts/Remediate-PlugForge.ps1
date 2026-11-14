#Requires -Version 5.1
<#
.SYNOPSIS
    Intune Proactive Remediation / MDE detection+remediation pair for PlugForge, built on `plugforge status`.

.DESCRIPTION
    -Mode Detect   : exit 0 when the machine is compliant (installed at the expected version, trusted policy, hardened data folder,
                     intact audit chain), exit 1 otherwise. Prints one JSON line for the Intune "pre-remediation detection output".
    -Mode Remediate: fixes what can be fixed non-destructively (`plugforge harden --yes`), then re-checks and exits 0/1.
                     It never changes drivers, never installs certificates and never removes anything.

    Optional pins: -ExpectedVersion, -ExpectedPolicySha256 (from `plugforge status --json` on a reference machine) and
    -ExpectedSigner (certificate thumbprint of the release signer) are passed to `plugforge status --expect-*`.

    Run as SYSTEM (Intune) or from an elevated prompt. -WhatIf is supported for the remediation step.

.EXAMPLE
    .\Remediate-PlugForge.ps1 -Mode Detect -ExpectedVersion 1.2.3.0
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Detect', 'Remediate')]
    [string]$Mode,

    [string]$InstallDir = (Join-Path $env:ProgramFiles 'PlugForge'),
    [string]$ExpectedVersion,
    [string]$ExpectedPolicySha256,
    [string]$ExpectedSigner
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$exe = Join-Path $InstallDir 'plugforge.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    Write-Output (@{ compliant = $false; problems = @("plugforge.exe not found in $InstallDir") } | ConvertTo-Json -Compress)
    exit 1
}

function Get-Status {
    $args = @('status', '--json')
    if ($ExpectedVersion)      { $args += @('--expect-version', $ExpectedVersion) }
    if ($ExpectedPolicySha256) { $args += @('--expect-policy-sha256', $ExpectedPolicySha256) }
    if ($ExpectedSigner)       { $args += @('--expect-signer', $ExpectedSigner) }
    $json = & $exe @args 2>$null
    try { return ($json | ConvertFrom-Json) } catch { return $null }
}

$status = Get-Status
if ($null -eq $status) {
    Write-Output (@{ compliant = $false; problems = @('plugforge status produced no JSON') } | ConvertTo-Json -Compress)
    exit 1
}

if ($Mode -eq 'Detect') {
    Write-Output ($status.data | ConvertTo-Json -Compress -Depth 6)
    if ($status.success) { exit 0 } else { exit 1 }
}

# Remediate: only the non-destructive, always-safe fix.
if (-not $status.success -and $status.data.hardened -eq $false) {
    if ($PSCmdlet.ShouldProcess("$env:ProgramData\PlugForge", 'plugforge harden --yes')) {
        & $exe harden --yes | Out-Null
    }
}
$after = Get-Status
Write-Output ($after.data | ConvertTo-Json -Compress -Depth 6)
if ($after.success) { exit 0 } else { exit 1 }
