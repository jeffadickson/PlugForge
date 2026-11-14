<#
.SYNOPSIS
    Installs PlugForge machine-wide (Program Files), hardens its data directory and optionally enables the no-UAC runner.

.DESCRIPTION
    Intended for Intune (Win32 app, run as SYSTEM), SCCM or a manual administrator install.
      1. Copies a PUBLISHED build (the folder containing plugforge.exe) to %ProgramFiles%\PlugForge.
      2. Optionally installs a policy file as %ProgramData%\PlugForge\policy.json (before hardening).
      3. Runs `plugforge harden --yes`: %ProgramData%\PlugForge becomes administrator-owned; users can only read the policy and
         append to the audit log.
      4. With -EnableRunner also runs `plugforge elevated setup` (user-scoped, see docs\DEPLOYMENT.md: it does NOT work when this
         script runs as SYSTEM, because the runner belongs to an interactive user).
      5. Optionally adds the install folder to the machine PATH.
    Everything is logged to %ProgramData%\PlugForge\install.log. Supports -WhatIf / -Confirm.

.PARAMETER SourcePath
    Folder with the published build (must contain plugforge.exe), e.g. the extracted release zip.

.PARAMETER InstallDir
    Target folder. Must be administrator-writable only (the default under Program Files is).

.PARAMETER PolicyFile
    Optional policy.json to install (see docs\policy.sample.json). Validated with `plugforge policy --policy` before it is used.

.PARAMETER EnableRunner
    Also run `plugforge elevated setup` for the CURRENT user.

.PARAMETER AddToPath
    Add InstallDir to the machine PATH.

.EXAMPLE
    .\Install-PlugForge.ps1 -SourcePath .\publish -PolicyFile .\policy.json -WhatIf

.NOTES
    Exit codes: 0 success; 1 failure (see the log); 2 bad parameters.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SourcePath,

    [string]$InstallDir = (Join-Path $env:ProgramFiles 'PlugForge'),

    [string]$PolicyFile,

    [switch]$EnableRunner,

    [switch]$AddToPath,

    # Optional integrity manifest (SHA256SUMS.txt shipped with the release: "<sha256>  <relative path>" per line). When given,
    # every listed file in -SourcePath must match before anything is copied, and the install is refused otherwise.
    [string]$ManifestPath,

    # Refuse to install unless plugforge.exe carries a valid Authenticode signature (use for signed releases).
    [switch]$RequireSignature,

    [string]$LogPath = (Join-Path $env:ProgramData 'PlugForge\install.log')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    Write-Verbose $line
    Write-Host $line
    try {
        $dir = Split-Path -Parent $LogPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    } catch {
        # logging must never break the install
    }
}

function Invoke-PlugForge {
    param([string[]]$Arguments)
    $exe = Join-Path $InstallDir 'plugforge.exe'
    Write-Log ("plugforge " + ($Arguments -join ' '))
    $output = & $exe @Arguments 2>&1
    $code = $LASTEXITCODE
    foreach ($o in @($output)) { Write-Log ([string]$o) }
    if ($code -ne 0) { throw "plugforge $($Arguments -join ' ') failed with exit code $code" }
}

try {
    $source = (Resolve-Path -LiteralPath $SourcePath).Path
    if (-not (Test-Path -LiteralPath (Join-Path $source 'plugforge.exe'))) {
        Write-Log "plugforge.exe not found in '$source'" 'ERROR'
        exit 2
    }
    if ($PolicyFile -and -not (Test-Path -LiteralPath $PolicyFile)) {
        Write-Log "Policy file '$PolicyFile' not found" 'ERROR'
        exit 2
    }

    $dataDir = Join-Path $env:ProgramData 'PlugForge'

    # 0. integrity: verify the payload against the release manifest before touching the machine
    if (-not $ManifestPath -and (Test-Path -LiteralPath (Join-Path $source 'SHA256SUMS.txt'))) { $ManifestPath = Join-Path $source 'SHA256SUMS.txt'; Write-Log 'Using the SHA256SUMS.txt shipped in the package' }
    if ($ManifestPath) {
        if (-not (Test-Path -LiteralPath $ManifestPath)) { Write-Log "Manifest '$ManifestPath' not found" 'ERROR'; exit 2 }
        $bad = @()
        foreach ($line in Get-Content -LiteralPath $ManifestPath) {
            if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') { continue }
            $expected = $Matches[1].ToLowerInvariant(); $rel = $Matches[2].Trim()
            $file = Join-Path $source $rel
            if (-not (Test-Path -LiteralPath $file)) { $bad += "missing: $rel"; continue }
            $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) { $bad += "hash mismatch: $rel" }
        }
        if ($bad.Count -gt 0) { $bad | ForEach-Object { Write-Log $_ 'ERROR' }; Write-Log 'Integrity check failed - nothing was installed' 'ERROR'; exit 3 }
        Write-Log 'Integrity check passed'
    } else {
        Write-Log 'No -ManifestPath given: payload integrity was NOT verified' 'WARN'
    }

    if ($RequireSignature) {
        # every executable and script of the package, not just plugforge.exe (Microsoft-signed runtime DLLs are accepted as signed too)
        $unsigned = @(Get-ChildItem -LiteralPath $source -Recurse -File -Include *.exe, *.dll, *.ps1 | Where-Object { (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status -ne 'Valid' })
        if ($unsigned.Count -gt 0) { $unsigned | ForEach-Object { Write-Log "not validly signed: $($_.FullName.Substring($source.Length + 1))" 'ERROR' }; Write-Log 'Signature check failed - nothing was installed (-RequireSignature)' 'ERROR'; exit 4 }
        $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $source 'plugforge.exe')
        if ($sig.Status -ne 'Valid') { Write-Log "plugforge.exe signature status is '$($sig.Status)' - refusing to install (-RequireSignature)" 'ERROR'; exit 4 }
        Write-Log "Signature valid: $($sig.SignerCertificate.Subject)"
    }

    Write-Log "Installing PlugForge from '$source' to '$InstallDir'"

    # 1. program files (administrator-only location: the elevated runner refuses anything else)
    if ($PSCmdlet.ShouldProcess($InstallDir, 'Copy PlugForge files')) {
        if (Test-Path -LiteralPath $InstallDir) {
            # start clean so no stale DLLs from an older version survive an upgrade
            Get-ChildItem -LiteralPath $InstallDir -Force | Remove-Item -Recurse -Force
        } else {
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        }
        Copy-Item -Path (Join-Path $source '*') -Destination $InstallDir -Recurse -Force
        Write-Log 'Files copied'
    }

    # 2. policy (must be in place BEFORE hardening, because hardening makes the folder read-only for users)
    if ($PolicyFile) {
        if ($PSCmdlet.ShouldProcess((Join-Path $dataDir 'policy.json'), 'Install policy file')) {
            # refuse to install a policy PlugForge cannot load: it would make every command fail closed
            Invoke-PlugForge @('policy', '--policy', (Resolve-Path -LiteralPath $PolicyFile).Path)
            if (-not (Test-Path -LiteralPath $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
            Copy-Item -LiteralPath $PolicyFile -Destination (Join-Path $dataDir 'policy.json') -Force
            Write-Log 'Policy installed'
        }
    }

    # 3. harden %ProgramData%\PlugForge
    if ($PSCmdlet.ShouldProcess($dataDir, 'Harden data directory (policy read-only, audit append-only)')) {
        Invoke-PlugForge @('harden', '--yes')
    }

    # 4. optional no-UAC runner (user-scoped)
    if ($EnableRunner) {
        if ($PSCmdlet.ShouldProcess('PlugForge Elevated Runner', 'Register scheduled task for the current user')) {
            Invoke-PlugForge @('elevated', 'setup')
        }
    }

    # 5. PATH
    if ($AddToPath) {
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $parts = @($machinePath -split ';' | Where-Object { $_ })
        if ($parts -notcontains $InstallDir) {
            if ($PSCmdlet.ShouldProcess('Machine PATH', "Add '$InstallDir'")) {
                [Environment]::SetEnvironmentVariable('Path', (($parts + $InstallDir) -join ';'), 'Machine')
                Write-Log 'Added to machine PATH'
            }
        }
    }

    if ($PSCmdlet.ShouldProcess($InstallDir, 'Verify installation')) {
        Invoke-PlugForge @('info')
        Invoke-PlugForge @('audit-verify')
    }
    Write-Log 'PlugForge installed'
    exit 0
} catch {
    Write-Log ("Install failed: " + $_.Exception.Message) 'ERROR'
    exit 1
}
