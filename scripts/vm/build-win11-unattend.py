#!/usr/bin/env python3
"""Build win11-unattend.iso (autounattend.xml + OpenSSH-Win64.zip + vm-pool scripts + SSH pubkey)."""
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

VM_TOOLS = Path(os.environ.get("VM_TOOLS_DIR", "/data01/vm-tools"))
KEYS_DIR = VM_TOOLS / "keys"
IMAGES_DIR = VM_TOOLS / "images"
SCRIPTS_DIR = Path(__file__).resolve().parent if (Path(__file__).resolve().parent / "win-firstboot.ps1").is_file() else (VM_TOOLS / "scripts")
DOWNLOADS_DIR = VM_TOOLS / "downloads"

PASS_FILE = KEYS_DIR / "win-lab.pass"
PUBKEY_FILE = KEYS_DIR / "vm_ed25519.pub"
OPENSSH_ZIP = DOWNLOADS_DIR / "OpenSSH-Win64.zip"
OUT_ISO = IMAGES_DIR / "win11-unattend.iso"

WIM_INDEX = int(sys.argv[1]) if len(sys.argv) > 1 else 1

if not PUBKEY_FILE.is_file():
    raise SystemExit(f"Missing SSH pubkey: {PUBKEY_FILE}")
if not OPENSSH_ZIP.is_file():
    raise SystemExit(f"Missing OpenSSH zip: {OPENSSH_ZIP}")

if PASS_FILE.is_file():
    admin_pass = PASS_FILE.read_text(encoding="utf-8").strip()
else:
    # Local VM lab password stored strictly 0600 on host, never committed
    admin_pass = "VmLab!" + secrets.token_hex(6) + "9A"
    PASS_FILE.write_text(admin_pass + "\n", encoding="utf-8")
    os.chmod(PASS_FILE, 0o600)

autounattend_xml = f"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"
          xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage>
        <UILanguage>en-US</UILanguage>
      </SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Type>EFI</Type>
              <Size>100</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order>
              <Type>MSR</Type>
              <Size>16</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order>
              <Type>Primary</Type>
              <Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order>
              <PartitionID>1</PartitionID>
              <Label>System</Label>
              <Format>FAT32</Format>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>2</Order>
              <PartitionID>3</PartitionID>
              <Label>Windows</Label>
              <Letter>C</Letter>
              <Format>NTFS</Format>
            </ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>{WIM_INDEX}</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>VM Lab</FullName>
        <Organization>ThinkSeek</Organization>
      </UserData>
    </component>
  </settings>

  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>win11-golden</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>

  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>{admin_pass}</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>tiger</Name>
            <DisplayName>tiger</DisplayName>
            <Group>Administrators</Group>
            <Password>
              <Value>{admin_pass}</Value>
              <PlainText>true</PlainText>
            </Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>99999</LogonCount>
        <Username>Administrator</Username>
        <Password>
          <Value>{admin_pass}</Value>
          <PlainText>true</PlainText>
        </Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Provision OpenSSH, RDP, and vm-pool KVM mitigations</Description>
          <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$d = Get-PSDrive -PSProvider FileSystem | Where-Object {{ Test-Path (Join-Path $_.Root 'setup-win11.ps1') }} | Select-Object -First 1; if ($d) {{ &amp; (Join-Path $d.Root 'setup-win11.ps1') -SourceDir $d.Root }}"</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"""

setup_ps1 = r"""#Requires -RunAsAdministrator
param(
    [string]$SourceDir = "E:\"
)
$ErrorActionPreference = "Continue"
$logDir = "C:\ProgramData\vm-pool"
New-Item -Force -ItemType Directory $logDir | Out-Null
Start-Transcript -Path "$logDir\setup-win11.log" -Append | Out-Null

Write-Host "[vm-pool] Starting Win11 unattended provisioning from $SourceDir"

# 1. Disable LSO on all adapters immediately (slirp + e1000e fix)
Get-NetAdapter | ForEach-Object {
    Disable-NetAdapterLso -Name $_.Name -IPv4 -IPv6 -ErrorAction SilentlyContinue
}

# 2. Install bundled Win32-OpenSSH offline (fast, zero Windows Update dependency)
$sshZip = Join-Path $SourceDir "OpenSSH-Win64.zip"
$sshInstallBase = "C:\Program Files\OpenSSH-Win64"
if (Test-Path $sshZip) {
    $tmpDir = "$env:TEMP\openssh-extract"
    if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
    Expand-Archive -Path $sshZip -DestinationPath $tmpDir -Force
    $inner = Get-ChildItem -Path $tmpDir -Directory | Select-Object -First 1
    if (Test-Path $sshInstallBase) { Remove-Item -Recurse -Force $sshInstallBase }
    if ($inner) {
        Move-Item -Path $inner.FullName -Destination $sshInstallBase -Force
    } else {
        Move-Item -Path $tmpDir -Destination $sshInstallBase -Force
    }
    Push-Location $sshInstallBase
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$sshInstallBase\install-sshd.ps1"
    Pop-Location

    # Add OpenSSH to Machine PATH so ssh-keygen.exe works in win-firstboot.ps1
    $curPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if ($curPath -notlike "*$sshInstallBase*") {
        [Environment]::SetEnvironmentVariable("Path", "$curPath;$sshInstallBase", "Machine")
        $env:Path = "$env:Path;$sshInstallBase"
    }

    # Ensure sshd host keys & authorized_keys with strict Windows OpenSSH ACL
    New-Item -Force -ItemType Directory "C:\ProgramData\ssh" | Out-Null
    & "$sshInstallBase\ssh-keygen.exe" -A | Out-Null
    # sshd runs as SYSTEM and rejects host keys owned by Administrator or with extra explicit ACEs
    Get-ChildItem "C:\ProgramData\ssh\ssh_host_*_key" -ErrorAction SilentlyContinue | ForEach-Object {
        & icacls $_.FullName /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
        if ($env:USERNAME -and $env:USERNAME -ne "SYSTEM") {
            & icacls $_.FullName /remove:g "$env:COMPUTERNAME\$env:USERNAME" 2>$null | Out-Null
        }
        & icacls $_.FullName /setowner "NT AUTHORITY\SYSTEM" | Out-Null
    }
    $pubKeySrc = Join-Path $SourceDir "vm_ed25519.pub"
    if (Test-Path $pubKeySrc) {
        $authKeys = "C:\ProgramData\ssh\administrators_authorized_keys"
        Copy-Item -Force $pubKeySrc $authKeys
        icacls $authKeys /inheritance:r /grant "SYSTEM:(F)" /grant "Administrators:(F)" | Out-Null
    }
    # Set default shell to PowerShell
    New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force | Out-Null
    New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -DisplayName "OpenSSH Server (sshd)" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction SilentlyContinue | Out-Null
    Set-Service -Name sshd -StartupType Automatic
    Start-Service -Name sshd
    Write-Host "[vm-pool] OpenSSH sshd started on TCP 22"
}

# 3. Enable Remote Desktop (RDP) on TCP 3389 (bound to host 127.0.0.1:339xx)
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -Value 0 -Type DWord -Force
Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
New-NetFirewallRule -Name "VmPool-RDP-In-TCP" -DisplayName "VmPool RDP TCP 3389" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 3389 -ErrorAction SilentlyContinue | Out-Null
Write-Host "[vm-pool] RDP enabled on TCP 3389"

# 4. Copy vm-pool firstboot & seal scripts and register SYSTEM Startup Scheduled Task
Copy-Item -Force (Join-Path $SourceDir "win-firstboot.ps1") "$logDir\win-firstboot.ps1"
Copy-Item -Force (Join-Path $SourceDir "win-seal-golden.ps1") "$logDir\win-seal-golden.ps1"

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$logDir\win-firstboot.ps1`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "VmPool-FirstBoot" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

# Apply LSO/power/tscon/NTP immediately (set sentinel to current SMBIOS id first so no extra reboot mid-setup)
$oem = Get-CimInstance -Namespace root\wmi -ClassName MSSmBios_RawSMBiosTables -ErrorAction SilentlyContinue
if ($oem) {
    $raw = [System.Text.Encoding]::ASCII.GetString($oem.SMBiosData)
    if ($raw -match 'id=([0-9a-fA-F\-]{8,64})') {
        Set-Content -NoNewline -Encoding Ascii -Path "$logDir\instance-id.txt" -Value $matches[1]
    }
}
& "$logDir\win-firstboot.ps1"

# Mark provisioning complete
"READY $(Get-Date -Format o)" | Set-Content -Encoding UTF8 "$logDir\INSTALL_DONE.txt"
Write-Host "[vm-pool] Win11 unattended provisioning COMPLETE"
Stop-Transcript | Out-Null
"""

tmp = Path(tempfile.mkdtemp(prefix="win11-unattend-"))
try:
    (tmp / "autounattend.xml").write_text(autounattend_xml, encoding="utf-8")
    (tmp / "setup-win11.ps1").write_text(setup_ps1, encoding="utf-8")
    shutil.copy2(OPENSSH_ZIP, tmp / "OpenSSH-Win64.zip")
    shutil.copy2(PUBKEY_FILE, tmp / "vm_ed25519.pub")
    shutil.copy2(SCRIPTS_DIR / "win-firstboot.ps1", tmp / "win-firstboot.ps1")
    shutil.copy2(SCRIPTS_DIR / "win-seal-golden.ps1", tmp / "win-seal-golden.ps1")
    OUT_ISO.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "genisoimage",
            "-quiet",
            "-J",
            "-r",
            "-l",
            "-V",
            "OEMDRV",
            "-o",
            str(OUT_ISO),
            str(tmp),
        ],
        check=True,
    )
    print(f"Built {OUT_ISO} ({OUT_ISO.stat().st_size} bytes), WIM_INDEX={WIM_INDEX}")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
