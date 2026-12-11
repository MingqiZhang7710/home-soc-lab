# Lab Plan

## Host
- Windows host, AMD Ryzen 7 8845H (8C/16T), 32 GB RAM, ~600 GB free disk
- Hypervisor: VMware Workstation Pro (free for personal use)
- WSL2 (optional): used only for tooling on the host (git, sigma-cli, Python scripts), not for lab VMs

## Virtual machines
| VM | OS | vCPU | RAM | Disk | Lab IP |
|---|---|---|---|---|---|
| wazuh | Ubuntu Server 24.04 (Wazuh all-in-one) | 4 | 8 GB | 80 GB | 10.10.10.10 |
| win-victim | Windows 10/11 Enterprise Evaluation | 4 | 5 GB | 80 GB | 10.10.10.20 |
| sensor | Ubuntu Server 24.04 (Zeek + Suricata) | 2 | 3 GB | 40 GB | 10.10.10.30 |
| kali | Kali Linux | 2 | 3 GB | 40 GB | 10.10.10.66 |
| host adapter | VMnet2 on the Windows host | - | - | - | 10.10.10.1 |

Total: ~19 GB RAM for VMs, leaving ~9 GB for the host. Disks are thin-provisioned.

## Networks
- **LAB (VMnet2, host-only, 10.10.10.0/24, DHCP off):** every VM. Static IPs as above. The host reaches the Wazuh dashboard at https://10.10.10.10.
- **NAT (VMnet8):** a second adapter attached **only during installation** for package downloads, then disconnected before any attack emulation.
- **Sensor visibility:** the sensor NIC on VMnet2 runs in promiscuous mode so Zeek/Suricata see Kali <-> Windows traffic.

## Telemetry to verify before Week 2
- [ ] Sysmon Event ID 1 (process creation) searchable in Wazuh
- [ ] Sysmon Event ID 3 (network connection)
- [ ] Sysmon Event ID 10 (process access, incl. LSASS)
- [ ] Windows Security log (4624/4625/4688/4698)
- [ ] Zeek conn/dns/http/ssh logs
- [ ] Suricata eve.json alerts
- [ ] Linux auth.log (for SSH brute force, T1110)
