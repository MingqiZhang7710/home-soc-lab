<#
.SYNOPSIS
  Windows victim telemetry: static LAB IP, Sysmon (sysmon-modular), audit policy,
  PowerShell logging, Wazuh agent that ships Sysmon + PowerShell + Defender logs.
.EXAMPLE
  # Run in an elevated PowerShell while the NAT adapter is still connected:
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\03-win-victim.ps1                                    # lists adapters, then exits
  .\03-win-victim.ps1 -LabInterface "Ethernet1" -WazuhVersion 4.14.2
#>
param(
  [string]$LabInterface,
  [string]$WazuhVersion,
  [string]$LabIP = "10.10.10.20",
  [string]$WazuhManager = "10.10.10.10",
  [string]$AgentName = "win-victim"
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run PowerShell as Administrator." }

if (-not $LabInterface -or -not $WazuhVersion) {
  Write-Host "Adapters (the LAB one is the adapter WITHOUT a 192.168.x address / gateway):" -ForegroundColor Yellow
  Get-NetIPConfiguration | Select-Object InterfaceAlias, @{n="IPv4";e={$_.IPv4Address.IPAddress}}, @{n="Gateway";e={$_.IPv4DefaultGateway.NextHop}} | Format-Table
  Write-Host "Re-run with -LabInterface <alias> -WazuhVersion <x.y.z>" -ForegroundColor Yellow
  return
}
$WazuhVersion = $WazuhVersion.TrimStart("v")
$work = "C:\LabSetup"; New-Item -ItemType Directory -Force -Path $work | Out-Null

# ---------- 1. Static LAB IP (no gateway: NAT adapter keeps internet during setup) ----------
Write-Host "[1/6] LAB IP $LabIP on $LabInterface"
Get-NetIPAddress -InterfaceAlias $LabInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceAlias $LabInterface -Dhcp Disabled
New-NetIPAddress -InterfaceAlias $LabInterface -IPAddress $LabIP -PrefixLength 24 | Out-Null

# ---------- 2. Sysmon with olafhartong/sysmon-modular default config ----------
Write-Host "[2/6] Sysmon"
# Prefer copies placed next to this script (no GitHub needed); otherwise download.
if (Test-Path "$PSScriptRoot\Sysmon.zip") { Copy-Item "$PSScriptRoot\Sysmon.zip" "$work\Sysmon.zip" -Force }
else { Invoke-WebRequest -UseBasicParsing "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$work\Sysmon.zip" }
Expand-Archive "$work\Sysmon.zip" -DestinationPath "$work\Sysmon" -Force
if (Test-Path "$PSScriptRoot\sysmonconfig.xml") { Copy-Item "$PSScriptRoot\sysmonconfig.xml" "$work\sysmonconfig.xml" -Force }
else { Invoke-WebRequest -UseBasicParsing "https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml" -OutFile "$work\sysmonconfig.xml" }
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
  & "$work\Sysmon\Sysmon64.exe" -c "$work\sysmonconfig.xml"
} else {
  & "$work\Sysmon\Sysmon64.exe" -accepteula -i "$work\sysmonconfig.xml"
}

# ---------- 3. Windows audit policy (GUIDs work on any display language) ----------
Write-Host "[3/6] Audit policy"
$subcats = @{
  "Logon"                     = "{0CCE9215-69AE-11D9-BED3-505400000000}"  # 4624/4625
  "Process Creation"          = "{0CCE922B-69AE-11D9-BED3-505400000000}"  # 4688
  "Other Object Access"       = "{0CCE9227-69AE-11D9-BED3-505400000000}"  # 4698 scheduled task
  "User Account Management"   = "{0CCE9235-69AE-11D9-BED3-505400000000}"  # 4720 etc.
}
# Run through cmd.exe: PowerShell mangles the {GUID} argument and auditpol fails with 0x57.
foreach ($k in $subcats.Keys) {
  $out = cmd /c "auditpol /set /subcategory:$($subcats[$k]) /success:enable /failure:enable" 2>&1
  if ($LASTEXITCODE -ne 0) { throw "auditpol failed for ${k}: $out" }
}
cmd /c "auditpol /get /subcategory:$($subcats['Process Creation'])"
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Force | Out-Null
Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord

# ---------- 4. PowerShell Script Block logging (4104) ----------
# Module logging (4103) is left OFF: in run 1 it produced 66% of all archived events with
# almost no detection value, because 4104 already records the executed code.
Write-Host "[4/6] PowerShell logging"
$ps = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
New-Item "$ps\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty "$ps\ScriptBlockLogging" EnableScriptBlockLogging 1 -Type DWord
if (Test-Path "$ps\ModuleLogging") { Set-ItemProperty "$ps\ModuleLogging" EnableModuleLogging 0 -Type DWord }

# ---------- 5. Wazuh agent ----------
Write-Host "[5/6] Wazuh agent $WazuhVersion"
$msi = "$work\wazuh-agent-$WazuhVersion-1.msi"
Invoke-WebRequest -UseBasicParsing "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$WazuhManager`" WAZUH_AGENT_NAME=`"$AgentName`""
$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
if (-not (Select-String -Path $conf -Pattern "Home SOC Lab" -Quiet)) {
  Add-Content -Path $conf -Encoding ASCII -Value @"

<!-- Home SOC Lab: extra Windows channels -->
<ossec_config>
  <localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
  <localfile><location>Microsoft-Windows-PowerShell/Operational</location><log_format>eventchannel</log_format></localfile>
  <localfile><location>Microsoft-Windows-Windows Defender/Operational</location><log_format>eventchannel</log_format></localfile>
  <localfile><location>Microsoft-Windows-TaskScheduler/Operational</location><log_format>eventchannel</log_format></localfile>
</ossec_config>
"@
}
Restart-Service -Name WazuhSvc

# ---------- 6. Checks ----------
Write-Host "[6/6] Checks" -ForegroundColor Green
Get-Service Sysmon64, WazuhSvc | Format-Table Name, Status
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3 | Format-Table TimeCreated, Id, Message -Wrap:$false
Test-NetConnection $WazuhManager -Port 1514 | Select-Object RemoteAddress, TcpTestSucceeded
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 5
