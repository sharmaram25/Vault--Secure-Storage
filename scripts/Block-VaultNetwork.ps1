<#
.SYNOPSIS
    Adds Windows Firewall rules that block all inbound and outbound traffic for the Vault executable.

.DESCRIPTION
    Vault contains no networking code (enforced by the ZeroNetworkTests), so these rules should never match.
    They are an operating-system-level backstop: even if the binary were replaced or a loaded component tried
    to connect, Windows would drop the traffic. Re-run after moving the executable. Requires administrator rights.

.EXAMPLE
    ./scripts/Block-VaultNetwork.ps1 -ExePath 'C:\Tools\Vault\Vault.Desktop.exe'
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ExePath
)

$ErrorActionPreference = 'Stop'
$program = (Resolve-Path $ExePath).Path
$group = 'Vault (offline)'

Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
foreach ($direction in 'Outbound', 'Inbound') {
    New-NetFirewallRule -DisplayName "Vault (offline) - block all $direction" -Group $group `
        -Direction $direction -Program $program -Action Block -Profile Any | Out-Null
}

Get-NetFirewallRule -Group $group | Format-Table DisplayName, Direction, Action, Enabled -AutoSize
