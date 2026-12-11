<#
.SYNOPSIS
  Run the project's Atomic Red Team tests on win-victim and log UTC start/end times,
  so every test can be matched to its telemetry and alerts in Wazuh.
.EXAMPLE
  .\06-run-atomics.ps1 -CheckPrereqs          # verify every test can run
  .\06-run-atomics.ps1                         # run all tests (60 s apart)
  .\06-run-atomics.ps1 -Only T1082,T1003.001   # run selected techniques
  .\06-run-atomics.ps1 -Cleanup                # undo the changes made by the tests
#>
param(
  [string[]]$Only,
  [switch]$CheckPrereqs,
  [switch]$Cleanup,
  [int]$PauseSeconds = 60,
  [string]$KaliIP = "10.10.10.66",
  [switch]$NoMemoryPause
)
$ErrorActionPreference = "Continue"
$Root    = "C:\AtomicRedTeam"
$Atomics = "$Root\atomics"
$Log     = "$Root\results\run-log.csv"
Import-Module "$Root\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force

# Order: discovery -> execution -> persistence -> credential access -> evasion -> C2 -> log clearing
$Tests = @(
  @{ Id="T1082";     Guid="66703791-c902-4560-8770-42b8a91f7667"; Name="System Information Discovery" },
  @{ Id="T1087.001"; Guid="80887bec-5a9b-4efc-a81d-f83eb2eb32ab"; Name="Enumerate all local accounts" },
  @{ Id="T1059.001"; Guid="a538de64-1c74-46ed-aa60-b995ed302598"; Name="PowerShell encoded command" },
  @{ Id="T1059.001"; Guid="fa050f5e-bc75-4230-af73-b6fd7852cd73"; Name="PowerShell fileless script from registry" },
  @{ Id="T1053.005"; Guid="42f53695-ad4a-4546-abb6-7d837f644a71"; Name="Scheduled task (schtasks)" },
  @{ Id="T1547.001"; Guid="e55be3fd-3521-4610-9d1a-e210e42dcf05"; Name="Registry Run key";
     Args=@{ command_to_execute = "C:\Windows\System32\calc.exe" } },
  @{ Id="T1543.003"; Guid="981e2942-e433-44e9-afc1-8c957a1496b6"; Name="Service installation (sc.exe)" },
  @{ Id="T1136.001"; Guid="6657864e-0323-4206-9344-ac9cd7265a4f"; Name="Create local user (net user)" },
  @{ Id="T1003.001"; Guid="2536dee2-12fb-459a-8c37-971844fa73be"; Name="LSASS dump via comsvcs.dll"; MemoryPause=$true },
  @{ Id="T1218.011"; Guid="638730e7-7aed-43dc-bf8c-8117f805f5bb"; Name="Rundll32 VBScript execution" },
  @{ Id="T1218.005"; Guid="906865c3-e05f-4acc-85c4-fbc185455095"; Name="Mshta VBScript execution" },
  @{ Id="T1105";     Guid="dd3b61dd-7bbc-48cd-ab51-49ad1a776df0"; Name="certutil download from Kali";
     Args=@{ remote_file = "http://${KaliIP}:8000/atomic-test.txt"; local_path = "$Root\results\atomic-test.txt" } },
  @{ Id="T1070.001"; Name="Clear Security event log (custom)";
     Custom={ wevtutil.exe cl Security } }
)
if ($Only) { $Tests = $Tests | Where-Object { $Only -contains $_.Id } }
if (-not (Test-Path $Log)) { "run_id,technique,test_guid,test_name,mode,start_utc,end_utc" | Out-File $Log -Encoding ascii }
$RunId = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")

foreach ($t in $Tests) {
  $mode = if ($Cleanup) { "cleanup" } elseif ($CheckPrereqs) { "check" } else { "execute" }
  Write-Host "`n===== [$mode] $($t.Id) - $($t.Name) =====" -ForegroundColor Cyan
  $start = [DateTime]::UtcNow.ToString("o")

  if ($t.Custom) {
    if ($mode -eq "execute") { & $t.Custom }
    else { Write-Host "Custom test: nothing to $mode." }
  } else {
    $p = @{ AtomicTechnique = $t.Id; TestGuids = $t.Guid; PathToAtomicsFolder = $Atomics;
            ExecutionLogPath = "$Root\results\invoke-atomic-log.csv"; TimeoutSeconds = 120; Confirm = $false }
    if ($t.Args)      { $p.InputArgs = $t.Args }
    if ($Cleanup)     { $p.Cleanup = $true }
    if ($CheckPrereqs){ $p.CheckPrereqs = $true }
    Invoke-AtomicTest @p
  }

  $end = [DateTime]::UtcNow.ToString("o")
  "$RunId,$($t.Id),$($t.Guid),$($t.Name),$mode,$start,$end" | Out-File $Log -Append -Encoding ascii

  if ($mode -eq "execute") {
    if ($t.MemoryPause -and -not $NoMemoryPause) {
      Write-Host "`nTake a VMware snapshot NOW (VM > Snapshot > Take Snapshot, name: t1003-memory)." -ForegroundColor Yellow
      Write-Host "It saves this VM's RAM to a .vmem file for the Volatility investigation." -ForegroundColor Yellow
      Read-Host "Press Enter after the snapshot is finished"
    }
    Start-Sleep -Seconds $PauseSeconds
  }
}
Write-Host "`nDone. Log: $Log" -ForegroundColor Green
