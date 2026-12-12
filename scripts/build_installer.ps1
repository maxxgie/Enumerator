<#
.SYNOPSIS
  Build the Windows installer for Enumerator with Inno Setup (ISCC.exe).

.DESCRIPTION
  Locates ISCC.exe on PATH or in the standard Inno Setup 6 install
  locations and compiles packaging/Enumerator.iss against a staged app
  directory (produced by build_release.ps1).  Inno Setup is NOT bundled:
  install it from https://jrsoftware.org/isinfo.php and re-run.

.EXAMPLE
  ./scripts/build_installer.ps1
  ./scripts/build_installer.ps1 -SourceDir release/app -Version 1.0.0
#>
[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$OutputDir = "",
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $SourceDir) { $SourceDir = Join-Path $Root "release\app" }
if (-not $OutputDir) { $OutputDir = Join-Path $Root "release" }
if (-not $Version) {
    $Version = (& python -c "from scanner.version import VERSION; print(VERSION)").Trim()
    if (-not $Version) { throw "Could not determine version from scanner/version.py" }
}

function Find-Iscc {
    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe"
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) { return $candidate }
    }
    return $null
}

$iscc = Find-Iscc
if (-not $iscc) {
    throw "ISCC.exe (Inno Setup 6) not found. Install Inno Setup from https://jrsoftware.org/isinfo.php, then re-run this script."
}
if (-not (Test-Path -LiteralPath $SourceDir)) {
    throw "Staged app directory not found: $SourceDir (run build_release.ps1 first)"
}

$iss = Join-Path $Root "packaging\Enumerator.iss"
& $iscc "/DSourceDir=$SourceDir" "/DOutputDir=$OutputDir" "/DMyAppVersion=$Version" $iss
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

$installer = Join-Path $OutputDir "Enumerator-Setup-$Version.exe"
Write-Host "Installer built: $installer"
