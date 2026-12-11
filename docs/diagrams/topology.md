# Lab Topology

```mermaid
flowchart LR
  subgraph HOST["Windows host (VMware Workstation)"]
    HA["Host adapter VMnet2<br/>10.10.10.1<br/>browser -> Wazuh dashboard"]
  end
  subgraph LAB["LAB: VMnet2 host-only 10.10.10.0/24 (no internet)"]
    KALI["kali<br/>10.10.10.66<br/>Attacker"]
    WIN["win-victim<br/>10.10.10.20<br/>Sysmon + Wazuh agent<br/>Atomic Red Team"]
    SEN["sensor<br/>10.10.10.30<br/>Zeek + Suricata (promisc)<br/>Wazuh agent, SSH target"]
    WAZ["wazuh<br/>10.10.10.10<br/>Manager + Indexer + Dashboard"]
  end
  KALI -- "scans / SSH brute force" --> SEN
  KALI -- "attacks" --> WIN
  SEN -. "sniffs all LAB traffic" .- LAB
  WIN -- "agent 1514/tcp" --> WAZ
  SEN -- "agent 1514/tcp" --> WAZ
  HA -- "HTTPS 443" --> WAZ
```

| Log source | Host | Collected by | Key events |
|---|---|---|---|
| Sysmon | win-victim | Wazuh agent (eventchannel) | 1 process, 3 network, 10 process access, 11 file, 13 registry |
| Windows Security | win-victim | Wazuh agent | 4624/4625 logon, 4688 process, 4698 scheduled task, 4720 user |
| PowerShell Operational | win-victim | Wazuh agent | 4104 script block, 4103 module |
| Zeek (JSON) | sensor | Wazuh agent (json) | conn, dns, http, ssh, notice, weird |
| Suricata eve.json | sensor | Wazuh agent (json) | alert, flow, dns, http |
| auth.log | sensor | Wazuh agent | SSH auth failures (T1110) |
