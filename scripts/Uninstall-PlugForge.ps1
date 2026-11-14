<#
.SYNOPSIS
    Removes PlugForge and, optionally, the machine-wide trust it created.

.DESCRIPTION
    Order matters: the no-UAC runner and the certificates are removed with the installed plugforge.exe BEFORE the files go.
      1. `plugforge elevated remove`            (scheduled task + request directory) when it is installed
      2. `plugforge cert-cleanup --all --yes`   with -RemoveCertificates (self-signed certificates PlugForge/libwdi trusted machine-wide)
      3. removes the install folder and its PATH entry
      4. with -RemoveData also deletes %ProgramData%\PlugForge (policy and AUDIT LOG; keep it if you need the audit trail)
    Devices keep the drivers they were given. To put a device back on its default driver, run
    `plugforge restore -v VVVV -p PPPP [-i N]` for each one BEFORE uninstalling (this script cannot know which devices you changed).
    Supports -WhatIf / -Confirm. Exit codes: 0 success; 1 failure.

.PARAMETER InstallDir
    Folder PlugForge was installed to.

.PARAMETER RemoveCertificates
    Also remove the self-signed certificates from the machine Root / Trusted Publisher stores (only ones carrying PlugForge's marker).

.PARAMETER RemoveData
    Also delete %ProgramData%\PlugForge (policy, audit log, install log).

.EXAMPLE
    .\Uninstall-PlugForge.ps1 -RemoveCertificates -WhatIf
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'PlugForge'),
    [switch]$RemoveCertificates,
    [switch]$RemoveData,
    [string]$LogPath = (Join-Path $env:TEMP 'PlugForge-uninstall.log')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    Write-Host $line
    try { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 } catch { }
}

function Invoke-PlugForge {
    param([string[]]$Arguments, [switch]$IgnoreFailure)
    $exe = Join-Path $InstallDir 'plugforge.exe'
    Write-Log ("plugforge " + ($Arguments -join ' '))
    $output = & $exe @Arguments 2>&1
    $code = $LASTEXITCODE
    foreach ($o in @($output)) { Write-Log ([string]$o) }
    if ($code -ne 0 -and -not $IgnoreFailure) { throw "plugforge $($Arguments -join ' ') failed with exit code $code" }
}

try {
    $exe = Join-Path $InstallDir 'plugforge.exe'
    $haveExe = Test-Path -LiteralPath $exe

    if ($haveExe) {
        # 1. runner (exit code 5 = was not installed: fine)
        if ($PSCmdlet.ShouldProcess('PlugForge Elevated Runner', 'Remove scheduled task')) {
            Invoke-PlugForge @('elevated', 'remove') -IgnoreFailure
        }
        # 2. certificates
        if ($RemoveCertificates -and $PSCmdlet.ShouldProcess('Machine Root / Trusted Publisher stores', 'Remove PlugForge self-signed certificates')) {
            Invoke-PlugForge @('cert-cleanup', '--all', '--yes')
        }
    } else {
        Write-Log "plugforge.exe not found in '$InstallDir'; skipping runner/certificate cleanup" 'WARN'
    }

    # 3. files + PATH
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $parts = @($machinePath -split ';' | Where-Object { $_ })
    if ($parts -contains $InstallDir -and $PSCmdlet.ShouldProcess('Machine PATH', "Remove '$InstallDir'")) {
        [Environment]::SetEnvironmentVariable('Path', (($parts | Where-Object { $_ -ne $InstallDir }) -join ';'), 'Machine')
    }
    if ((Test-Path -LiteralPath $InstallDir) -and $PSCmdlet.ShouldProcess($InstallDir, 'Delete install folder')) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Log 'Install folder removed'
    }

    # 4. data
    $dataDir = Join-Path $env:ProgramData 'PlugForge'
    if ($RemoveData -and (Test-Path -LiteralPath $dataDir) -and $PSCmdlet.ShouldProcess($dataDir, 'Delete policy and audit log')) {
        Remove-Item -LiteralPath $dataDir -Recurse -Force
        Write-Log 'Data folder removed'
    }
    Write-Log 'PlugForge uninstalled'
    exit 0
} catch {
    Write-Log ("Uninstall failed: " + $_.Exception.Message) 'ERROR'
    exit 1
}
