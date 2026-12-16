<#
.SYNOPSIS
    Builds the downloadable release files: a Windows installer and a portable zip, plus SHA256SUMS.txt.

.DESCRIPTION
    Runs scripts/publish.ps1 (locked restore, tests, self-contained publish, self-test), then compiles
    installer/Vault.iss with Inno Setup 6 (https://jrsoftware.org/isinfo.php; `winget install JRSoftware.InnoSetup`).
    Output in artifacts/release:
        Vault-Setup-<arch>.exe              installer (Program Files, Start menu, optional firewall block, uninstaller)
        Vault-portable-win-<arch>.zip       no-install version: unzip and run Vault.exe
        SHA256SUMS.txt                      checksums of the above
    The installer and SHA256SUMS.txt are then copied to the repository's release/ folder. Commit that folder and the
    permanent download link serves the new version:
        https://github.com/sharmaram25/Vault--Secure-Storage/raw/master/release/Vault-Setup-x64.exe
    (Only the x64 installer is kept in the repo; the zip stays in artifacts/release to keep the repository small.)

.EXAMPLE
    ./scripts/build-installer.ps1
    ./scripts/build-installer.ps1 -Arch arm64
#>
[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string] $Arch = 'x64'
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$version = ([xml](Get-Content (Join-Path $root 'Directory.Build.props'))).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
$publishDir = Join-Path $root "artifacts/win-$Arch"
$releaseDir = Join-Path $root 'artifacts/release'

& (Join-Path $PSScriptRoot 'publish.ps1') -Runtime "win-$Arch" -Output $publishDir

$iscc = @(
    $env:ISCC,
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 not found. Install it with: winget install JRSoftware.InnoSetup' }

New-Item -ItemType Directory -Force $releaseDir | Out-Null
Write-Host "==> Installer (Vault $version, $Arch)" -ForegroundColor Cyan
& $iscc /Q "/DAppVersion=$version" "/DArch=$Arch" "/DSourceDir=$publishDir" (Join-Path $root 'installer/Vault.iss')
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed (exit code $LASTEXITCODE)." }

Write-Host '==> Portable zip' -ForegroundColor Cyan
$zip = Join-Path $releaseDir "Vault-portable-win-$Arch.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $publishDir '*') -DestinationPath $zip -CompressionLevel Optimal

Get-ChildItem $releaseDir -File | Where-Object Name -ne 'SHA256SUMS.txt' | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
} | Set-Content (Join-Path $releaseDir 'SHA256SUMS.txt') -Encoding utf8

Get-ChildItem $releaseDir -File | Format-Table Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } -AutoSize

if ($Arch -eq 'x64') {
    $repoRelease = Join-Path $root 'release'
    New-Item -ItemType Directory -Force $repoRelease | Out-Null
    $installer = Join-Path $releaseDir 'Vault-Setup-x64.exe'
    Copy-Item $installer $repoRelease -Force
    "$((Get-FileHash $installer -Algorithm SHA256).Hash.ToLowerInvariant())  Vault-Setup-x64.exe" |
        Set-Content (Join-Path $repoRelease 'SHA256SUMS.txt') -Encoding utf8
    Write-Host "Copied the installer to $repoRelease. Commit and push that folder to update the download link." -ForegroundColor Green
}
