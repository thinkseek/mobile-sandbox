#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Windows 10/11 golden-clone SYSTEM first-boot initializer (runs via Scheduled Task at Startup).
  Reads SMBIOS Type 11 OEM strings (`hostname=...`, `id=...`) without altering SMBIOS UUID,
  and applies all 5 KVM+slirp production mitigations:
    1. Disable IPv4/IPv6 Large Send Offload (LSO) on e1000e (fixes slirp upload stall).
    2. Disable sleep/lock/screensaver + register RDP-disconnect tscon console keepalive task.
    3. Dual-stack / pure-IPv6 host fix: static 10.0.2.15/24 without IPv4 default gateway,
       IPv6 prefixpolicy fc00::/7 precedence 45, DNS fec0::3 (keeps 10.0.2.2 host reachability).
    4. Configure internal NTP (`w32tm`) with 900s poll interval (clock drift < 0.25s).
    5. Regenerate unique OpenSSH host keys + strict ACL, clear old RDP self-signed cert,
       expand C: partition, rename computer, and reboot once when SMBIOS id changes.
#>
param(
    [string]$SentinelPath = "C:\ProgramData\vm-pool\instance-id.txt",
    [string]$NtpServer = "10.0.2.2",
    [switch]$PureIPv6Host
)

$ErrorActionPreference = "Continue"
New-Item -Force -ItemType Directory (Split-Path -Parent $SentinelPath) | Out-Null

# 1. Always enforce e1000e LSO disabled (prevents slirp large-packet hang)
Get-NetAdapter | ForEach-Object {
    Disable-NetAdapterLso -Name $_.Name -IPv4 -IPv6 -ErrorAction SilentlyContinue
}

# 2. High Performance power plan, disable software DWM blur/animations & background bloat, keep 1080p console active
powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c 2>$null | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name EnableTransparency -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
foreach ($svc in @("WSearch", "DiagTrack", "SysMain", "wuauserv", "MapsBroker", "WerSvc")) {
    Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
}
Add-MpPreference -ExclusionPath "C:\Windows\Temp","C:\ProgramData\vm-pool","C:\Users" -ErrorAction SilentlyContinue
Set-MpPreference -ScanAvgCPULoadFactor 5 -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
powercfg /change standby-timeout-ac 0 | Out-Null
powercfg /change monitor-timeout-ac 0 | Out-Null
powercfg /change hibernate-timeout-ac 0 | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization" -Name NoLockScreen -Value 1 -Type DWord -Force -ErrorAction SilentlyContinue

$tsconScript = "C:\ProgramData\vm-pool\keep-console.ps1"
@'
Start-Sleep -Seconds 3
$lines = (qwinsta) -split "`n"
foreach ($l in $lines) {
    if ($l -match '\s+(\d+)\s+Disc\s') {
        $sid = $matches[1]
        & tscon $sid /dest:console
    }
}
'@ | Set-Content -Encoding UTF8 -Path $tsconScript

if (-not (Get-ScheduledTask -TaskName "VmPool-RdpDisconnectToConsole" -ErrorAction SilentlyContinue)) {
    $triggerXml = @"
<QueryList><Query Id="0" Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational">
  <Select Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational">*[System[EventID=24 or EventID=40]]</Select>
</Query></QueryList>
"@
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$tsconScript`""
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $cimTrigger = New-CimInstance -CimClass (Get-CimClass MSFT_TaskEventTrigger root/Microsoft/Windows/TaskScheduler) -ClientOnly
    $cimTrigger.Subscription = $triggerXml
    $cimTrigger.Enabled = $true
    Register-ScheduledTask -TaskName "VmPool-RdpDisconnectToConsole" -Action $action -Principal $principal -Trigger $cimTrigger -Force | Out-Null
}

# 2b. Register Console Session-1 Desktop Automation Agent when installed
$desktopAgent = "C:\ProgramData\vm-pool\desktop-agent.ps1"
if ((Test-Path $desktopAgent) -and (-not (Get-ScheduledTask -TaskName "VmPool-DesktopAgent" -ErrorAction SilentlyContinue))) {
    $daAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$desktopAgent`""
    $daTrigger = New-ScheduledTaskTrigger -AtLogOn -User "Administrator"
    $daPrincipal = New-ScheduledTaskPrincipal -UserId "Administrator" -LogonType Interactive -RunLevel Highest
    $daSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName "VmPool-DesktopAgent" -Action $daAction -Trigger $daTrigger -Principal $daPrincipal -Settings $daSettings -Force | Out-Null
}

# 3. Pure-IPv6 host slirp mitigation (eliminate 20s IPv4 timeout while keeping 10.0.2.2 host link)
if ($PureIPv6Host) {
    $nic = Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1
    if ($nic) {
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled -ErrorAction SilentlyContinue
        Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.0.2.15 -PrefixLength 24 -ErrorAction SilentlyContinue | Out-Null
        netsh interface ipv6 set prefixpolicy fc00::/7 45 13 | Out-Null
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @("fec0::3") -ErrorAction SilentlyContinue
    }
}

# 4. Internal NTP with 900s poll interval (prevents multi-second clock drift / auth 401)
w32tm /config /manualpeerlist:"$NtpServer,0x8" /syncfromflags:manual /reliable:YES /update | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient" -Name SpecialPollInterval -Value 900 -Type DWord -Force -ErrorAction SilentlyContinue
Restart-Service w32time -ErrorAction SilentlyContinue
w32tm /resync /force | Out-Null

# 5. Parse SMBIOS Type 11 OEM strings (`hostname=...`, `id=...`) for one-shot clone identity
$oemStrings = (Get-CimInstance -Namespace root\wmi -ClassName MSSmBios_RawSMBiosTables -ErrorAction SilentlyContinue)
$targetHost = $null
$targetId = $null
if ($oemStrings) {
    $raw = [System.Text.Encoding]::ASCII.GetString($oemStrings.SMBiosData)
    if ($raw -match 'hostname=([A-Za-z0-9\-]{1,15})') { $targetHost = $matches[1] }
    if ($raw -match 'id=([0-9a-fA-F\-]{8,64})') { $targetId = $matches[1] }
}

$prevId = if (Test-Path $SentinelPath) { (Get-Content -Raw $SentinelPath).Trim() } else { "" }
if ($targetId -and ($targetId -ne $prevId)) {
    # Regenerate unique OpenSSH host keys & tighten ACL
    Stop-Service sshd -ErrorAction SilentlyContinue
    Remove-Item -Force "C:\ProgramData\ssh\ssh_host_*" -ErrorAction SilentlyContinue
    & ssh-keygen.exe -A | Out-Null
    Get-ChildItem "C:\ProgramData\ssh\ssh_host_*_key" -ErrorAction SilentlyContinue | ForEach-Object {
        # Win32-OpenSSH sshd (running as SYSTEM) rejects host keys that are owned by
        # another account or carry extra explicit ACEs: reset to SYSTEM-owned, SYSTEM+Administrators only.
        & icacls $_.FullName /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
        if ($env:USERNAME -and $env:USERNAME -ne "SYSTEM") {
            & icacls $_.FullName /remove:g "$env:COMPUTERNAME\$env:USERNAME" 2>$null | Out-Null
        }
        & icacls $_.FullName /setowner "NT AUTHORITY\SYSTEM" | Out-Null
    }
    Start-Service sshd -ErrorAction SilentlyContinue

    # Drop stale RDP self-signed cert so TermService regenerates a unique one
    Get-ChildItem "Cert:\LocalMachine\Remote Desktop" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

    # Expand C: to fill full virtual disk
    $part = Get-Partition -DriveLetter C -ErrorAction SilentlyContinue
    if ($part) {
        $max = (Get-PartitionSupportedSize -DriveLetter C).SizeMax
        if ($max -gt $part.Size) { Resize-Partition -DriveLetter C -Size $max -ErrorAction SilentlyContinue }
    }

    Set-Content -NoNewline -Encoding Ascii -Path $SentinelPath -Value $targetId
    if ($targetHost -and ($env:COMPUTERNAME -ne $targetHost)) {
        Rename-Computer -NewName $targetHost -Force -Restart
    } else {
        Restart-Computer -Force
    }
}
