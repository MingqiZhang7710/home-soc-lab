<#
.SYNOPSIS
  IR-2026-003 data collection on win-victim: re-run the persistence tests, record live triage as
  ground truth, then acquire full physical memory with WinPmem for Volatility analysis.
.NOTES
  Put in Desktop\lab next to 06-run-atomics.ps1 and winpmem_mini_x64_rc2.exe. Elevated PowerShell.
  Afterwards: copy the .raw to the host, then run  .\06-run-atomics.ps1 -Cleanup
#>
param([string]$OutDir = "C:\AtomicRedTeam\results")
$ErrorActionPreference = "Continue"
$Pmem = Join-Path $PSScriptRoot "winpmem_mini_x64_rc2.exe"
if (-not (Test-Path $Pmem)) { throw "winpmem_mini_x64_rc2.exe not found next to this script." }
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$log   = Join-Path $OutDir "capture-$stamp.txt"
function Log($m) { $line = "$([DateTime]::UtcNow.ToString('o'))  $m"; $line | Tee-Object -FilePath $log -Append }

# 1. Persistence tests (left in place until the memory is captured)
Log "START persistence tests"
& (Join-Path $PSScriptRoot "06-run-atomics.ps1") -Only T1059.001,T1053.005,T1547.001,T1543.003,T1136.001 -NoMemoryPause -PauseSeconds 15
Log "END persistence tests"

# 2. Live triage = ground truth to compare with what memory analysis finds
$tri = Join-Path $OutDir "live-triage-$stamp.txt"
& {
  "### Scheduled task";  schtasks /query /tn spawn /fo LIST /v 2>&1
  "### HKCU Run";        Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" | Format-List
  "### Registry payload";Get-ItemProperty "HKCU:\Software\Classes\AtomicRedTeam" -ErrorAction SilentlyContinue | Format-List
  "### Service";         Get-CimInstance Win32_Service -Filter "Name='AtomicTestService_CMD'" | Format-List Name,State,StartMode,PathName,ProcessId
  "### Local users";     Get-LocalUser | Format-Table Name,Enabled,LastLogon
  "### LSA protection";  Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Format-List RunAsPPL,RunAsPPLBoot
  "### Processes";       Get-CimInstance Win32_Process | Sort-Object ProcessId | Format-Table ProcessId,ParentProcessId,Name,CommandLine -AutoSize | Out-String -Width 300
} *> $tri
Log "live triage written: $tri"

# 3. Memory acquisition
$img = Join-Path $OutDir "win-victim-$stamp.raw"
Log "WinPmem SHA256 $((Get-FileHash $Pmem -Algorithm SHA256).Hash)"
Log "ACQUISITION START -> $img"
& $Pmem $img
Log "ACQUISITION END (exit $LASTEXITCODE)"
if (Test-Path $img) {
  $h = (Get-FileHash $img -Algorithm SHA256).Hash
  Log ("image size {0:N0} bytes, SHA256 {1}" -f (Get-Item $img).Length, $h)
} else { Log "ERROR: image not created" }
Write-Host "`nNext: copy $img and $log and $tri to the host, then run .\06-run-atomics.ps1 -Cleanup" -ForegroundColor Green
