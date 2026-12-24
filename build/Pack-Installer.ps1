<#
.SYNOPSIS
    Builds the PlugForge installer (.msi) and the update package for one version, with Velopack.

.DESCRIPTION
    Puts the GUI and the CLI (self-contained, win-x64) in one folder and packs it. The output folder then holds everything a GitHub
    release needs for `plugforge update`: the .msi, PlugForge.App-<version>-win-x64-full.nupkg and releases.win-x64.json.
    The installer is per-machine: PlugForge belongs in an administrator-only folder (%ProgramFiles%\PlugForge.App).
    Used by .github\workflows\release.yml and upgrade-test.yml.

.PARAMETER UpdateSource
    Where the installed program looks for updates: https://github.com/OWNER/REPO, or a folder for tests.

.PARAMETER CertificateThumbprint
    Code-signing certificate in Cert:\CurrentUser\My. Without it nothing is signed.

.EXAMPLE
    .\build\Pack-Installer.ps1 -Version 1.2.0 -UpdateSource https://github.com/OWNER/REPO -OutputDir out
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$UpdateSource,
    [Parameter(Mandatory = $true)][string]$OutputDir,
    [string]$StagingDir = (Join-Path ([IO.Path]::GetTempPath()) "PlugForge-pack-$Version"),
    [string]$CertificateThumbprint,
    # Write a portable .zip instead of the installer: for trying an update without installing anything. Not for releases.
    [switch]$Portable
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$rid = 'win-x64'      # the GUI is x64 only

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

# Relative paths mean the caller's folder, also after the Push-Location below.
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
$StagingDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StagingDir)
$app = Join-Path $StagingDir 'app'
if (Test-Path -LiteralPath $StagingDir) { throw "The staging folder '$StagingDir' already exists; remove it or pass another -StagingDir" }
New-Item -ItemType Directory -Force $app, $OutputDir | Out-Null

Push-Location $repo        # the vpk version is pinned in .config\dotnet-tools.json
try {
    foreach ($project in 'PlugForge.Cli', 'PlugForge.Gui') {
        $out = Join-Path $StagingDir $project
        Invoke-Checked "publish $project" { dotnet publish "src/$project" -c Release -r $rid --self-contained "-p:Version=$Version" "-p:PlugForgeUpdateSource=$UpdateSource" -o $out --nologo -v q }
        # Both programs share one folder, so a file they both bring must be the same file.
        foreach ($file in Get-ChildItem -LiteralPath $out -Recurse -File) {
            $target = Join-Path $app $file.FullName.Substring($out.Length + 1)
            if (Test-Path -LiteralPath $target) {
                if ((Get-FileHash -LiteralPath $target).Hash -ne (Get-FileHash -LiteralPath $file.FullName).Hash) { throw "The CLI and the GUI bring different versions of $($file.Name)" }
                continue
            }
            New-Item -ItemType Directory -Force (Split-Path -Parent $target) | Out-Null
            Copy-Item -LiteralPath $file.FullName -Destination $target
        }
    }
    Copy-Item LICENSE, README.md -Destination $app

    # packId is the install folder's name, and Velopack deletes %LocalAppData%\<packId> on uninstall. It must therefore not be "PlugForge":
    # %ProgramFiles%\PlugForge belongs to Install-PlugForge.ps1, and %LocalAppData%\PlugForge holds the user's audit log.
    $pack = @(
        'pack', '--packId', 'PlugForge.App', '--packVersion', $Version, '--packTitle', 'PlugForge', '--packAuthors', 'PlugForge',
        '--packDir', $app, '--mainExe', 'PlugForge.Gui.exe', '--outputDir', $OutputDir, '--channel', $rid, '--runtime', $rid,
        '--delta', 'None', '--shortcuts', 'StartMenuRoot'
    )
    if ($Portable) { $pack += '--noInst' } else { $pack += '--noPortable', '--msi', '--instLocation', 'PerMachine' }
    if ($CertificateThumbprint) { $pack += '--signParams', "/sha1 $CertificateThumbprint /fd sha256 /tr http://timestamp.digicert.com /td sha256" }
    Invoke-Checked 'dotnet tool restore' { dotnet tool restore }
    Invoke-Checked 'vpk pack' { dotnet vpk @pack }
    # Velopack always adds its per-user Setup.exe. That one installs into the user's profile, where PlugForge must not run as administrator.
    Get-ChildItem -LiteralPath $OutputDir -Filter '*-Setup.exe' | Remove-Item
} finally { Pop-Location }

Get-ChildItem -LiteralPath $OutputDir -File | ForEach-Object { '{0,8:N1} MB  {1}' -f ($_.Length / 1MB), $_.Name }
