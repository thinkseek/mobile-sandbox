#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Prepares a Windows 10/11 Pro VM to be sealed as a read-only 0444 golden qcow2 backing image.
  Run inside the VM right before shutting down and running `vm-pool.sh seal --id <N> --out <golden.qcow2>`.
#>
param(
    [string]$SentinelPath = "C:\ProgramData\vm-pool\instance-id.txt"
)
$ErrorActionPreference = "Continue"

# 1. Disable LSO on all adapters before sealing
Get-NetAdapter | ForEach-Object {
    Disable-NetAdapterLso -Name $_.Name -IPv4 -IPv6 -ErrorAction SilentlyContinue
}

# 2. Remove unique identity artifacts (regenerated on first clone boot by win-firstboot.ps1)
Stop-Service sshd -ErrorAction SilentlyContinue
Remove-Item -Force "C:\ProgramData\ssh\ssh_host_*" -ErrorAction SilentlyContinue
Get-ChildItem "Cert:\LocalMachine\Remote Desktop" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
Remove-Item -Force $SentinelPath -ErrorAction SilentlyContinue

# 3. Clear Windows event logs & temp files
wevtutil el | ForEach-Object { wevtutil cl "$_" 2>$null }
Remove-Item -Recurse -Force "$env:TEMP\*", "C:\Windows\Temp\*" -ErrorAction SilentlyContinue

# 4. ReTrim volume so qcow2 compression shrinks 250G disk down to ~9-12G
Optimize-Volume -DriveLetter C -ReTrim -Verbose

Write-Host "Golden seal prep complete. Shutting down..."
Stop-Computer -Force
