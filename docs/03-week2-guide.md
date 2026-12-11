# Week 2 Guide: Adversary Emulation

Goal: run the 15 tests in [../atomic/test-plan.md](../atomic/test-plan.md), with every run timestamped, on an isolated network.

## 1. Copy files into win-victim (while NAT is still connected)
Create a folder `Desktop\lab` in the VM and copy into it, keeping this layout:
```
lab\05-win-atomic-setup.ps1      (from scripts\setup\)
lab\06-run-atomics.ps1           (from scripts\attack\)
lab\atomic-package\              (from tools\, whole folder)
```
Easiest way: VM Settings > Options > Shared Folders > Always enabled > add the repo folder (read-only), then in the VM open `\\vmware-host\Shared Folders\`.

Copy `scripts/attack/kali-attacks.sh` to Kali the same way (or with `scp` from the host), then `chmod +x kali-attacks.sh`.

## 2. Turn off Tamper Protection (GUI only)
In win-victim: **Windows Security > Virus & threat protection > Manage settings > Tamper Protection: Off**.
This is lab-only: the victim must not block the tests, or there is nothing to detect.

## 3. Install Atomic Red Team (elevated PowerShell in `Desktop\lab`)
```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\05-win-atomic-setup.ps1
.\06-run-atomics.ps1 -CheckPrereqs
```
Every test should report prerequisites met.

## 4. Isolate the lab and snapshot
1. Every VM: Settings > Network Adapter (NAT) > untick **Connected** and **Connect at power on**.
2. win-victim: Options > disable **Shared Folders** and **Drag and Drop**.
3. Snapshot every VM: `pre-attack`.

## 5. Run the tests
1. **Kali terminal 1** (leave running): `./kali-attacks.sh serve`
2. **win-victim** (elevated, in `Desktop\lab`): `.\06-run-atomics.ps1`
   - Runs 13 tests 60 s apart (about 15 minutes).
   - After the LSASS test it pauses: take the snapshot `t1003-memory` in VMware, then press Enter.
3. **Kali terminal 2**: `./kali-attacks.sh scan`, wait 2 minutes, then `./kali-attacks.sh brute`
4. Clean up: win-victim `.\06-run-atomics.ps1 -Cleanup`

## 6. Send back
- `C:\AtomicRedTeam\results\run-log.csv` (win-victim) and `~/results/kali-run-log.csv` (Kali): paste the contents.
- Then the detection work starts: for each test, find its telemetry in Wazuh, write the Sigma rule, convert it and measure.

## 7. Deploy the detections (after run 1 analysis)
Analysis of run 1: [../atomic/results/run1-analysis.md](../atomic/results/run1-analysis.md).

1. **Host PowerShell** (repo folder): copy the rules to the manager
   ```powershell
   scp configs\wazuh\local_rules.xml zmq@10.10.10.10:~
   ```
2. **wazuh** (`ssh zmq@10.10.10.10`): install, validate, restart
   ```bash
   sudo cp /var/ossec/etc/rules/local_rules.xml ~/local_rules.xml.bak
   sudo install -o wazuh -g wazuh -m 660 ~/local_rules.xml /var/ossec/etc/rules/local_rules.xml
   sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
   ```
   `wazuh-analysisd -t` must finish without errors before the restart.
3. **win-victim** (elevated PowerShell): turn off PowerShell module logging
   ```powershell
   Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" EnableModuleLogging 0 -Type DWord
   Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL -ErrorAction SilentlyContinue
   ```
   The second line records whether LSA protection is on (explains the missing LSASS access event).

## 8. Run 2: validate live
Repeat section 5 (Kali `serve`, `06-run-atomics.ps1 -NoMemoryPause`, Kali `scan` and `brute`, then `-Cleanup`).
Then in Discover (`wazuh-alerts-*`): `rule.groups:soclab` should show alerts 100100-100104 and 100111.
Export the new window with `export-window.py` and send it back for the run 2 scorecard.
