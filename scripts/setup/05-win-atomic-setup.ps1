<#
.SYNOPSIS
  Prepare win-victim for Atomic Red Team: Defender lab settings + offline install of
  Invoke-AtomicRedTeam, powershell-yaml and the atomics used in this project.
.NOTES
  1. Turn OFF Tamper Protection in the Windows Security app first (cannot be scripted).
  2. Put this script, 06-run-atomics.ps1 and the atomic-package folder in ONE folder, e.g. Desktop\lab
  3. Run in an elevated PowerShell:  Set-ExecutionPolicy -Scope Process Bypass -Force; .\05-win-atomic-setup.ps1
#>
param([string]$PackagePath = "$PSScriptRoot\atomic-package")
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run PowerShell as Administrator." }

$Root = "C:\AtomicRedTeam"

# ---------- 1. Defender: lab-only settings ----------
Write-Host "[1/4] Defender lab settings"
if ((Get-MpComputerStatus).IsTamperProtected) {
  Write-Host "Tamper Protection is ON. Turn it off: Windows Security > Virus & threat protection >" -ForegroundColor Yellow
  Write-Host "Manage settings > Tamper Protection = Off. Then run this script again." -ForegroundColor Yellow
  return
}
New-Item -ItemType Directory -Force -Path "$Root\results" | Out-Null
Add-MpPreference -ExclusionPath $Root
# Real-time protection off (tests such as the LSASS dump are blocked otherwise);
# no cloud lookups or sample uploads of lab artifacts.
Set-MpPreference -DisableRealtimeMonitoring $true -MAPSReporting 0 -SubmitSamplesConsent 2
$k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name DisableRealtimeMonitoring -Value 1 -Type DWord   # survives reboot

# ---------- 2. Modules + atomics ----------
Write-Host "[2/4] Install modules and atomics"
if (Test-Path "$PackagePath\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1") {
  $mod = "$env:ProgramFiles\WindowsPowerShell\Modules\powershell-yaml"
  New-Item -ItemType Directory -Force -Path $mod, "$Root\invoke-atomicredteam", "$Root\atomics" | Out-Null
  Copy-Item "$PackagePath\powershell-yaml\*"       -Destination $mod                         -Recurse -Force
  Copy-Item "$PackagePath\invoke-atomicredteam\*"  -Destination "$Root\invoke-atomicredteam" -Recurse -Force
  Copy-Item "$PackagePath\atomics\*"               -Destination "$Root\atomics"              -Recurse -Force
  Get-ChildItem $Root, $mod -Recurse -File | Unblock-File
} else {
  Write-Host "No offline package found, installing from GitHub..." -ForegroundColor Yellow
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Install-PackageProvider -Name NuGet -Force | Out-Null
  Install-Module powershell-yaml -Force
  IEX (Invoke-WebRequest "https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1" -UseBasicParsing)
  Install-AtomicRedTeam -InstallPath $Root -getAtomics -Force
}

# ---------- 3. Load and self-test ----------
Write-Host "[3/4] Self-test"
Import-Module "$Root\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
Invoke-AtomicTest T1082 -ShowDetailsBrief -PathToAtomicsFolder "$Root\atomics"

# ---------- 4. Status ----------
Write-Host "[4/4] Status" -ForegroundColor Green
Get-MpComputerStatus | Select-Object IsTamperProtected, RealTimeProtectionEnabled | Format-List
Get-ChildItem "$Root\atomics" -Directory | Select-Object -ExpandProperty Name
