<#
.SYNOPSIS
    Builds a self-contained, offline Vault for Windows and verifies it.

.DESCRIPTION
    1. Restores in locked mode (exact versions + content hashes from packages.lock.json, nuget.org repository
       signatures required by nuget.config).
    2. Runs the full test suite in Release.
    3. Publishes self-contained (bundles the .NET runtime, so nothing needs to be installed or updated online).
    4. Runs the published app's --self-test (process hardening + cryptographic known-answer tests).
    5. Writes SHA256SUMS.txt for the output so copies can be verified later.

    The build needs network access to nuget.org the first time (to fetch packages); the app never does.

.EXAMPLE
    ./scripts/publish.ps1
    ./scripts/publish.ps1 -Runtime win-arm64
#>
[CmdletBinding()]
param(
    [ValidateSet('win-x64', 'win-arm64')]
    [string] $Runtime = 'win-x64',
    [string] $Output
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
if (-not $Output) { $Output = Join-Path $root "artifacts/$Runtime" }

function Invoke-Step([string] $name, [scriptblock] $action) {
    Write-Host "==> $name" -ForegroundColor Cyan
    & $action
    if ($LASTEXITCODE -ne 0) { throw "$name failed (exit code $LASTEXITCODE)." }
}

Invoke-Step 'Locked, signature-verified restore' { dotnet restore "$root/Vault.sln" --locked-mode }
Invoke-Step 'Tests' { dotnet test "$root/Vault.Tests/Vault.Tests.csproj" -c Release --no-restore }

if (Test-Path $Output) { Remove-Item $Output -Recurse -Force }
Invoke-Step "Self-contained publish ($Runtime)" {
    dotnet publish "$root/Vault.Desktop/Vault.Desktop.csproj" -c Release -r $Runtime --self-contained true `
        --no-restore -p:ContinuousIntegrationBuild=true -p:DebugType=none -o $Output
}

$exe = Join-Path $Output 'Vault.exe'
$hostArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
if ($Runtime -eq "win-$hostArch") {
    Write-Host '==> Self-test of the published app' -ForegroundColor Cyan
    $process = Start-Process -FilePath $exe -ArgumentList '--self-test' -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "Self-test failed (exit code $($process.ExitCode))." }
} else {
    Write-Warning "Skipping self-test: cannot run a $Runtime build on this $hostArch machine."
}

$sums = Get-ChildItem $Output -File -Recurse | Sort-Object FullName | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $([System.IO.Path]::GetRelativePath($Output, $_.FullName))"
}
$sums | Set-Content (Join-Path $Output 'SHA256SUMS.txt') -Encoding utf8

Write-Host "Done: $exe" -ForegroundColor Green
Write-Host 'Optional OS-level guarantee: run scripts/Block-VaultNetwork.ps1 (as administrator) against that path.'
