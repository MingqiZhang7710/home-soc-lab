# Week 1 Build Guide: VMs and Log Pipeline

Goal: all four telemetry types (Sysmon, Windows Security, Zeek, Suricata) plus Linux auth logs are searchable in Wazuh.
Plan and IPs: see [00-lab-plan.md](00-lab-plan.md). Topology: [diagrams/topology.md](diagrams/topology.md).

## 0. Before you start
- **Update VMware.** 17.5.0 has guest-escape vulnerabilities that were fixed in later releases, and you are about to run attack tooling inside guests. The latest Workstation Pro is free for personal use from the Broadcom Support Portal (no key needed).
- Pick a folder for VMs on a drive with space, e.g. `E:\VMs\` (keep VM files **out** of this Git repo).
- Downloads:
  - Ubuntu Server 24.04 LTS ISO: https://ubuntu.com/download/server
  - Windows 11 Enterprise Evaluation ISO (90 days): https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise
  - Kali **VMware** pre-built image: https://www.kali.org/get-kali/#kali-virtual-machines (default login `kali` / `kali`)

## 1. Create the isolated LAB network
VMware > **Edit > Virtual Network Editor > Change Settings** (admin) > **Add Network... > VMnet2**
- Type: **Host-only**
- Untick **Use local DHCP service**
- Subnet IP `10.10.10.0`, mask `255.255.255.0`
- Keep **Connect a host virtual adapter** ticked (host gets 10.10.10.1 so you can open the dashboard)

## 2. Create the VMs
Every VM gets **two NICs**: Network Adapter 1 = **NAT** (temporary, for installs), Network Adapter 2 = **Custom: VMnet2**.

| VM | ISO / image | vCPU | RAM | Disk | Notes |
|---|---|---|---|---|---|
| wazuh | Ubuntu Server 24.04 | 4 | 8 GB | 80 GB | Tick **Install OpenSSH server** |
| sensor | Ubuntu Server 24.04 | 2 | 3 GB | 40 GB | Tick **Install OpenSSH server** |
| win-victim | Windows 11 Enterprise Eval | 4 | 5 GB | 80 GB | Accept VMware's TPM prompt ("only files needed for TPM are encrypted"); use a local account; install **VMware Tools** |
| kali | Kali VMware image | 2 | 3 GB | (as shipped) | Open the `.vmx`, then add the 2nd NIC (VMnet2) |

During Ubuntu install the VMnet2 NIC will fail DHCP. That is expected; leave it and continue.

## 3. Copy the scripts into the VMs
Find the NAT IP in each Ubuntu VM with `ip -br a` (the 192.168.x one). The NIC **without** an address is the LAB NIC (usually `ens34` or `ens37`).

From PowerShell on the host, in this repo folder:
```powershell
scp scripts\setup\lab-common.sh scripts\setup\01-wazuh-server.sh <user>@<wazuh-NAT-IP>:~
scp scripts\setup\lab-common.sh scripts\setup\02-sensor.sh       <user>@<sensor-NAT-IP>:~
```
Windows VM: drag `scripts\setup\03-win-victim.ps1` into the VM (VMware Tools). Kali: drag `04-kali.sh` in, or retype it (it is short).

## 4. Run the scripts (in this order)
1. **wazuh**: `sudo bash 01-wazuh-server.sh ens34` (about 10-20 min). Note the **version** and **admin password** it prints.
2. **sensor**: `sudo bash 02-sensor.sh ens34 <version>`
3. **win-victim** (elevated PowerShell):
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\03-win-victim.ps1                     # shows adapters
   .\03-win-victim.ps1 -LabInterface "Ethernet1" -WazuhVersion <version>
   ```
4. **kali**: `sudo bash 04-kali.sh eth1`

## 5. Dashboard
Open `https://10.10.10.10` from the host, log in as `admin`.
- **Agents**: `win-victim` and `sensor` should be **Active**.
- **Dashboard Management > Index patterns > Create**: `wazuh-archives-*`, time field `timestamp` (**not** `@timestamp`, which breaks searches). Use this pattern in **Discover** for raw telemetry; `wazuh-alerts-*` holds only rule matches.

## 6. Verify each log source (Week 1 exit criteria)
Run the trigger, then search in Discover (`wazuh-archives-*`, last 15 min):

| # | Source | Trigger | DQL query |
|---|---|---|---|
| 1 | Sysmon EID 1 | win-victim: `whoami /all` | `data.win.system.eventID:1 and data.win.eventdata.image:*whoami.exe` |
| 2 | Sysmon EID 3 | win-victim: `Test-NetConnection 10.10.10.30 -Port 22` | `data.win.system.eventID:3 and data.win.eventdata.destinationIp:10.10.10.30` |
| 3 | Security 4688 | same as #1 | `data.win.system.eventID:4688` |
| 4 | PowerShell 4104 | win-victim: `powershell -c "Write-Output labtest123"` | `data.win.system.eventID:4104 and labtest123` |
| 5 | Zeek | kali: `nc -vz 10.10.10.30 22` | `location:"/opt/zeek/logs/current/conn.log" and data.id_orig_h:10.10.10.66` |
| 6 | Suricata | any traffic | `location:"/var/log/suricata/eve.json"` |
| 7 | SSH failures | kali: `ssh nosuchuser@10.10.10.30` (wrong password 3x) | **alerts** index: `agent.name:sensor and rule.groups:authentication_failed` |

Sysmon EID 10 (LSASS access) is verified in Week 2 with T1003.001.

## 7. Lock it down and snapshot
1. **Disconnect Network Adapter 1 (NAT)** on every VM: VM Settings > untick **Connected**. From here on the lab has no internet.
2. win-victim: VM Settings > Options > disable **Shared Folders** and **Drag and Drop**.
3. Take a snapshot of every VM named `baseline-week1`. You will revert to it between attack runs.
4. When scanning from Kali, always target specific hosts (`10.10.10.20`, `10.10.10.30`), never the whole /24, because 10.10.10.1 is your real host.

Troubleshooting notes from the first build: [02-week1-build-log.md](02-week1-build-log.md).

## 8. Send back for the next step
- Output of the final "CHECKS" section of each script (or the error, if one failed)
- Screenshot of the Agents page and one hit for each of the 7 queries above (save in `evidence/screenshots/`)
- The Wazuh version string
