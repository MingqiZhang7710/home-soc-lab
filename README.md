# Home SOC & Detection Engineering Lab

An isolated four-VM lab that sends endpoint and network telemetry to a SIEM. I emulated 14 MITRE ATT&CK techniques with Atomic Red Team and Kali, wrote and tuned detections until all 15 tests fired, measured false positives against a 24-hour baseline, and wrote up the results as incident reports, a memory-forensics case and response playbooks.

**Stack:** Wazuh 4.14 (SIEM) · Sysmon (sysmon-modular) · Windows Security / PowerShell logs · Zeek · Suricata (ET Open) · Atomic Red Team · Sigma + pySigma · ATT&CK Navigator · Volatility 3 · WinPmem

## Results at a glance
| Metric | Result |
|---|---|
| Hosts / log sources | 4 VMs · 6 log sources (Sysmon, Security, PowerShell 4104, Zeek, Suricata, sshd) |
| Attack emulation | 15 tests covering 14 ATT&CK techniques across 6 tactics |
| Detection coverage | **9/15 (60%)** with built-in rules → **15/15 (100%)** after custom rules |
| Detections written | 15 Sigma rules (converted to OpenSearch/Lucene) · 7 custom Wazuh rules incl. a frequency-based port-scan correlation |
| False-positive tuning (24 h baseline, 44,955 events) | Tuned noisy rules: **492 → 4 alerts/day (−99.2%)**; high-severity (level ≥ 7) FPs on the endpoint **92 → 0/day**; every custom detection had **0 FPs** |
| Tuning safety check | Replayed against the attack run: **0 of 18** true-positive alerts suppressed |
| Investigations | 3 incident reports (incl. memory forensics: **5/5** persistence artefacts recovered) · 3 playbooks |

![ATT&CK coverage](docs/diagrams/attack-coverage.png)

## Architecture
```mermaid
flowchart LR
  subgraph LAB["VMnet2 host-only 10.10.10.0/24 (no internet during attacks)"]
    KALI["kali 10.10.10.66<br/>attacker"]
    WIN["win-victim 10.10.10.20<br/>Win 11 · Sysmon · Atomic Red Team"]
    SEN["sensor 10.10.10.30<br/>Zeek + Suricata · SSH target"]
    WAZ["wazuh 10.10.10.10<br/>manager + indexer + dashboard"]
  end
  KALI -- "nmap / hydra" --> SEN
  KALI -- "payload hosting" --> WIN
  WIN -- "agent" --> WAZ
  SEN -- "agent" --> WAZ
```
See [docs/diagrams/topology.md](docs/diagrams/topology.md) for the log source matrix.

## Detection coverage
| # | Tactic | Technique | Built-in only | With custom rules |
|---|---|---|---|---|
| 1 | Discovery | T1082 System Information Discovery | Missed | ✅ custom 100100 |
| 2 | Discovery | T1087.001 Local Account Discovery | ✅ | ✅ |
| 3 | Execution | T1059.001 PowerShell (encoded command) | ✅ | ✅ |
| 4 | Execution | T1059.001 PowerShell (Base64 payload in registry + iex) | ✅ | ✅ |
| 5 | Persistence | T1053.005 Scheduled Task | ✅ | ✅ |
| 6 | Persistence | T1547.001 Registry Run Keys | ✅ | ✅ |
| 7 | Persistence | T1543.003 Windows Service | ✅ | ✅ |
| 8 | Persistence | T1136.001 Local Account | ✅ | ✅ |
| 9 | Credential Access | T1003.001 LSASS Memory (comsvcs MiniDump) | Missed | ✅ custom 100101 |
| 10 | Defense Evasion | T1218.011 Rundll32 script protocol | Missed | ✅ custom 100102 |
| 11 | Defense Evasion | T1218.005 Mshta inline script | Missed | ✅ custom 100103 |
| 12 | Command and Control | T1105 Ingress Tool Transfer (certutil) | Missed | ✅ custom 100104 |
| 13 | Defense Evasion | T1070.001 Clear Windows Event Logs | ✅ | ✅ |
| 14 | Discovery | T1046 Network Service Discovery (nmap) | Missed | ✅ custom 100110/100111 (Zeek correlation) |
| 15 | Credential Access | T1110.001 SSH Password Guessing (hydra) | ✅ | ✅ |

Details: [test plan](atomic/test-plan.md) · [run 1 analysis](atomic/results/run1-analysis.md) · [run 2 scorecard](atomic/results/run2-scorecard.md) · [24 h FP baseline](atomic/results/baseline-24h-fp.md) · [Navigator layer](detections/attack-navigator/coverage-layer.json)

## Incident reports and playbooks
| Document | Summary |
|---|---|
| [IR-2026-001 LOLBin execution chain](reports/IR-2026-001-lolbin-execution-chain.md) | Recon, encoded PowerShell, rundll32/mshta/certutil abuse, attempted LSASS dump (blocked by LSA protection), Security log cleared |
| [IR-2026-002 Network scan and SSH brute force](reports/IR-2026-002-network-scan-ssh-bruteforce.md) | nmap scan correlated from Zeek, 131 failed SSH logins from Kali, 0 successful logins |
| [IR-2026-003 Memory forensics of persistence](reports/IR-2026-003-memory-forensics-persistence.md) | WinPmem + Volatility 3: service, Run key, scheduled task, registry payload and backdoor account all recovered from RAM; encrypted vTPM snapshots documented as unusable |
| [PB-01 Suspicious PowerShell](playbooks/PB-01-suspicious-powershell.md) · [PB-02 SSH brute force](playbooks/PB-02-ssh-brute-force.md) · [PB-03 LSASS credential dumping](playbooks/PB-03-credential-dumping-lsass.md) | Triage, scoping, containment and recovery steps mapped to the detections above |

## Engineering lessons
- **Rule shadowing:** Wazuh's generic rule 92032 (any child of `cmd.exe`) shadowed specific detections. Custom rules therefore hang off `if_sid 61603, 92032`.
- **Correlation needs stored parents:** a level-0 parent rule is not kept for `if_matched_sid`. The port-scan child only fired after the parent was raised to level 2.
- **Field mapping:** Zeek's dotted field names (`id.orig_h`) conflicted with the indexer mapping, so Zeek writes `_` as the scope separator.
- **Tune with evidence:** every suppression is a narrow level-0 child rule tied to a full path and parent. Each one was replayed against the attack data before deployment.
- **Forensics on encrypted VMs:** snapshots of vTPM VMs are encrypted, so memory has to be acquired from inside the guest.

## Repository layout
| Path | Contents |
|---|---|
| `docs/` | Lab plan, step-by-step build guides, build log with issues hit, topology, coverage heatmap |
| `scripts/setup/` | Provisioning for Wazuh server, sensor, Windows victim, Kali, Atomic Red Team |
| `scripts/attack/` | Atomic test runner (GUID-pinned, CSV log), Kali scan and brute force, persistence and memory capture |
| `scripts/analysis/` | Wazuh export, per-test scoring, FP baseline, tuning replay, Volatility runner |
| `configs/` | Sysmon config, Wazuh `local_rules.xml` (detections + tuning) |
| `detections/` | Sigma rules, pySigma pipeline, converted queries, ATT&CK Navigator layer |
| `atomic/` | Test plan and results |
| `reports/`, `playbooks/` | Incident reports and response playbooks |
| `evidence/` | Dashboard screenshots and Volatility output (raw exports and memory images are not published) |

## Reproduce
1. Build the VMs and network following [docs/01-week1-build-guide.md](docs/01-week1-build-guide.md).
2. Deploy rules and run the tests following [docs/03-week2-guide.md](docs/03-week2-guide.md) (`scripts/attack/06-run-atomics.ps1`, `scripts/attack/kali-attacks.sh`).
3. Export and score: `scripts/analysis/export-window.py`, then `score_run2.py` / `baseline_fp.py`.

## Safety
All emulation ran on an isolated host-only network with NAT disconnected, using Atomic Red Team test cases and lab-only accounts. No live malware was used. Credentials, raw log exports and memory images are kept out of this repository.
