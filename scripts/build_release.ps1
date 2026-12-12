<#
.SYNOPSIS
  Reproducible Enumerator release build: GUI + PyInstaller + installer + manifest.

.DESCRIPTION
  1. Verifies that pyproject.toml / gui/package.json / version_info.txt
     agree with scanner/version.py VERSION (or the -Version override).
  2. Builds the React GUI into gui/dist (unless -SkipGuiBuild).
  3. Runs PyInstaller (packaging/Enumerator.spec) producing the
     Enumerator onedir app plus the isolated Updater.exe helper.
  4. Stages release/app with a config/config.yaml template (the
     installer never overwrites an existing config on upgrade).
  5. Builds the portable app zip and, unless -SkipInstaller, the Inno
     Setup installer (requires ISCC.exe; see build_installer.ps1).
  6. Writes release/manifest.json (+ SHA256SUMS.txt).  Pass
     -SigningKeyPath (Ed25519 private key PEM) to also produce a
     detached manifest.json.sig; the matching public key is what
     installed clients trust (config update.manifest_public_key or a
     bundled update_public_key.pem).  Without a key the manifest is
     unsigned and clients fall back to HTTPS + artifact checksums.

.EXAMPLE
  ./scripts/build_release.ps1
  ./scripts/build_release.ps1 -Channel stable -SigningKeyPath C:\keys\release-private.pem
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Channel = "stable",
    [string]$OutputDir = "",
    [string]$SigningKeyPath = "",
    [switch]$SkipGuiBuild,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutputDir) { $OutputDir = Join-Path $Root "release" }
$AppDir = Join-Path $OutputDir "app"
$DistDir = Join-Path $OutputDir "dist"
$WorkDir = Join-Path $OutputDir "build"

Push-Location $Root
try {
    if (-not $Version) {
        $Version = (& python -c "from scanner.version import VERSION; print(VERSION)").Trim()
    }
    Write-Host "== Enumerator release $Version (channel: $Channel) =="

    # Version sources must agree before building anything.
    & python packaging/check_version_sync.py
    if ($LASTEXITCODE -ne 0) { throw "Version out of sync; bump scanner/version.py and propagate (pyproject.toml, gui/package.json)." }
    & python packaging/sync_version_info.py $Version
    if ($LASTEXITCODE -ne 0) { throw "Failed to sync version_info.txt" }

    # GUI bundle (gui_server serves gui/dist).
    if (-not $SkipGuiBuild) {
        $npm = Get-Command "npm" -ErrorAction SilentlyContinue
        if (-not $npm) { throw "npm not found; install Node.js or pass -SkipGuiBuild with a prebuilt gui/dist" }
        Push-Location (Join-Path $Root "gui")
        try {
            if (-not (Test-Path -LiteralPath "node_modules")) {
                & npm ci
                if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
            }
            & npm run build
            if ($LASTEXITCODE -ne 0) { throw "GUI build failed" }
        } finally {
            Pop-Location
        }
    }

    # Frozen app + isolated Updater helper.
    & python -m PyInstaller packaging\Enumerator.spec --noconfirm --clean --distpath $DistDir --workpath $WorkDir
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }

    # Stage the install tree: app binaries + config template.
    if (Test-Path -LiteralPath $AppDir) { Remove-Item -LiteralPath $AppDir -Recurse -Force }
    New-Item -ItemType Directory -Path $AppDir -Force | Out-Null
    Copy-Item -Path (Join-Path $DistDir "Enumerator\*") -Destination $AppDir -Recurse -Force
    New-Item -ItemType Directory -Path (Join-Path $AppDir "config") -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $Root "scanner\config.yaml") -Destination (Join-Path $AppDir "config\config.yaml") -Force
    $trustedKey = Join-Path $Root "update_public_key.pem"
    if (Test-Path -LiteralPath $trustedKey) {
        Copy-Item -LiteralPath $trustedKey -Destination (Join-Path $AppDir "update_public_key.pem") -Force
    }

    # Portable zip artifact.
    $zip = Join-Path $OutputDir "Enumerator-$Version-win64.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $AppDir "*") -DestinationPath $zip -CompressionLevel Optimal

    # Installer (needs Inno Setup; a missing ISCC must not lose the rest
    # of the release, so warn and continue without it).
    if (-not $SkipInstaller) {
        try {
            & (Join-Path $PSScriptRoot "build_installer.ps1") -SourceDir $AppDir -OutputDir $OutputDir -Version $Version
        } catch {
            Write-Warning "Installer build skipped: $($_.Exception.Message)"
        }
    }

    # Manifest over whatever artifacts were produced.
    $manifestArgs = @("packaging/make_manifest.py", "--dir", $OutputDir, "--version", $Version, "--channel", $Channel)
    if ($SigningKeyPath) { $manifestArgs += @("--sign-key", $SigningKeyPath) }
    & python @manifestArgs
    if ($LASTEXITCODE -ne 0) { throw "Manifest generation failed" }

    # SHA256SUMS for out-of-band verification.
    $sums = @()
    Get-ChildItem -LiteralPath $OutputDir -File |
        Where-Object { $_.Name -like "Enumerator-Setup-*.exe" -or $_.Name -like "Enumerator-*-win64.zip" } |
        ForEach-Object {
            $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $sums += "$hash  $($_.Name)"
        }
    $sums | Set-Content -LiteralPath (Join-Path $OutputDir "SHA256SUMS.txt") -Encoding ascii

    Write-Host ""
    Write-Host "Release outputs in $OutputDir :"
    Get-ChildItem -LiteralPath $OutputDir -File | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
} finally {
    Pop-Location
}
