# Emulation Run 2: Live Validation of Custom Detections

- **Run:** 2026-12-10, 03:00-03:29 UTC, after deploying `configs/wazuh/local_rules.xml` (run id `20261210T030026Z`).
- **Data:** `run2-window.ndjson.gz` (39,547 events, 576 alerts), scored with `scripts/analysis/score_run2.py`.

| # | Test | Run 1 (built-in only) | Run 2 (with custom rules) | Alert(s) in run 2 |
|---|---|---|---|---|
| 1 | T1082 systeminfo | Missed | **Detected** | 100100 |
| 2 | T1087.001 local account discovery | Detected | Detected | 92031 |
| 3 | T1059.001 encoded command | Detected | Detected | 92057 |
| 4 | T1059.001 iex + base64 from registry | Detected | Detected | 91809, 92041 |
| 5 | T1053.005 schtasks | Detected | Detected | 60228 |
| 6 | T1547.001 Run key | Detected | Detected | 92302 |
| 7 | T1543.003 service install | Detected | Detected | 61138, 92307 |
| 8 | T1136.001 local user | Detected | Detected | 92040, 60109 |
| 9 | T1003.001 comsvcs MiniDump | Missed | **Detected** | 100101 |
| 10 | T1218.011 rundll32 vbscript | Missed | **Detected** | 100102 |
| 11 | T1218.005 mshta vbscript | Missed | **Detected** | 100103 |
| 12 | T1105 certutil download | Missed | **Detected** | 100104 |
| 13 | T1070.001 Security log cleared | Detected | Detected | 63103 |
| 14 | T1046 nmap scan | Missed | **Detected** after fix (scan re-run 04:48 UTC) | 100111 |
| 15 | T1110.001 SSH password guessing | Detected | Detected | 5763, 5712, 5551, 40111 |
| | **Coverage** | **9/15 (60%)** | **15/15 (100%)** | |

## Tuning check
| Rule | Run 1 false positives | Run 2 |
|---|---|---|
| 92213 (lvl 15) PowerShell policy-test file | 5 | 0 |
| 92910 (lvl 12) OneDrive accessing Explorer | 4 | 0 |
| 92154 (lvl 4) taskschd.dll by Windows binaries | 51 | 1 (`MRT.exe`, now allowlisted); 2 `schtasks.exe` kept as true positives |

## Issues found in run 2
1. **Port scan rule 100111 did not fire** although Zeek logged 6,163 refused/unanswered connections from Kali. Two fixes, verified with `wazuh-logtest` and a scan re-run (alert at 04:48:51 UTC, evidence `week2-01-portscan-rule-100111.png`):
   - Base rule 100110 matched on `<location>`, which did not match agent events; it now matches the `zeek.log` label field.
   - Base rule 100110 was level 0. Level-0 matches are discarded before they are stored for `if_matched_sid` correlation, so the frequency rule could never count them. Now level 2 (below the alert threshold of 3, so single failed connections still create no alerts).
2. **PowerShell module logging still produced 26,665 events (4103).** The policy is read when a PowerShell process starts; the runner window had been opened before the change. Fix: open a new PowerShell window after changing the policy.
3. win-victim's NAT adapter was connected during the run (`agent.ip` 192.168.100.146). Disconnect it before further attack runs.
