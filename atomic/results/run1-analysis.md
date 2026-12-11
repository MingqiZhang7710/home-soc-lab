# Emulation Run 1: Detection Analysis

- **Run:** 2026-12-10, 00:18-02:28 UTC. 13 Atomic tests on win-victim, 2 network tests from Kali (timestamps: `run-log.csv`, `kali-run-log.csv`).
- **Data:** every Wazuh archive and alert document in the window, exported with `scripts/analysis/export-window.py` (46,121 events, 1,390 alerts).
- **Method:** each test window (start - 2 s to end + 40 s) checked for (a) the expected telemetry and (b) a technique-specific alert. Generic alerts (for example "process started by cmd.exe") do not count as a detection.

## Out-of-the-box Wazuh coverage: 9 of 15 tests (60%)

| # | Test | Telemetry present | Built-in Wazuh alert | Result |
|---|---|---|---|---|
| 1 | T1082 systeminfo | Sysmon 1, 4688 | only generic 92032 (child of cmd.exe) | **Gap** |
| 2 | T1087.001 net user / localgroup | Sysmon 1 | 92031 Discovery activity executed (T1087) | Detected |
| 3 | T1059.001 encoded command | Sysmon 1, 4104 decoded | 92057 base64 PowerShell, level 12 | Detected |
| 4 | T1059.001 iex + base64 from registry | Sysmon 1/13, 4104 | 91809 Base64 decoding (lvl 10), 92041 Base64 in registry | Detected |
| 5 | T1053.005 schtasks | Sysmon 1, 4698 | 60228 Scheduled task created | Detected |
| 6 | T1547.001 Run key | Sysmon 1/13 | 92302 Run key modified via command line | Detected |
| 7 | T1543.003 sc.exe service | Sysmon 1/13, System 7045 | 61138 New Windows service, 92307 | Detected |
| 8 | T1136.001 net user /add | Sysmon 1, 4720/4722/4732 | 92040 user creation (lvl 12), 60109 | Detected |
| 9 | T1003.001 comsvcs MiniDump | Sysmon 1 (cmdline), 4104 | none | **Gap** |
| 10 | T1218.011 rundll32 vbscript | Sysmon 1 | only generic 92032 | **Gap** |
| 11 | T1218.005 mshta vbscript | Sysmon 1 | only generic 92032 | **Gap** |
| 12 | T1105 certutil download | Sysmon 1, Zeek http, Suricata | only Suricata "ET INFO Python SimpleHTTP ServerBanner" (lvl 3) | **Gap** |
| 13 | T1070.001 wevtutil cl Security | Sysmon 1, Security 1102 | 63103 Audit log cleared | Detected |
| 14 | T1046 nmap scan | Zeek conn: 1,023 REJ + 93 S0 to 1,077 host:ports in 8 s | none (no Suricata scan signature fired) | **Gap** |
| 15 | T1110.001 hydra SSH | journald sshd | 5710/5760/5712/5763 brute force (lvl 10) | Detected |

### Root cause of the Windows gaps
Built-in rule **92032** ("Suspicious Windows cmd shell execution", level 3) matches *any* process whose parent is cmd.exe. Wazuh evaluates child rules in order and stops at the first match, so the rundll32, mshta, certutil and systeminfo events were consumed by this generic rule and never reached a more specific one. Custom rules therefore hang off both `61603` (Sysmon EID 1) and `92032`.

### Finding: no LSASS access event (Sysmon 10)
The comsvcs MiniDump command ran (Sysmon 1, 4104), but no Sysmon 10 handle to lsass.exe and no `.dmp` file creation were logged. Cause **confirmed**: LSA protection is on (`RunAsPPL = 2`, `RunAsPPLBoot = 2`, the Windows 11 default), so the handle was denied and the dump failed. Detection must therefore key on the *attempt* (command line), not on success.

## Custom detections (Sigma -> Wazuh), replayed on the same data

| Rule | Sigma source | Hits in run 1 | Hits outside test windows |
|---|---|---|---|
| 100100 systeminfo from shell (lvl 5) | `win_recon_systeminfo.yml` | 1 (T1082) | 0 |
| 100101 comsvcs MiniDump (lvl 15) | `win_lsass_dump_comsvcs.yml` | 2 events (T1003.001) | 0 |
| 100102 rundll32 script protocol (lvl 12) | `win_rundll32_script_protocol.yml` | 1 (T1218.011) | 0 |
| 100103 mshta inline script (lvl 12) | `win_mshta_inline_script.yml` | 1 (T1218.005) | 0 |
| 100104 certutil download (lvl 12) | `win_certutil_download.yml` | 1 (T1105) | 0 |
| 100111 Zeek port scan, 30+ failed conns/60 s (lvl 10) | `net_portscan_zeek.yml` | Kali: 3,081 failed conns | 0 (busiest benign source peaked at 17/60 s) |

Projected coverage with custom rules: **15 of 15 tests (100%)**, to be confirmed by a live re-run.

## False positives and tuning

| Noisy built-in rule | Benign cause | Alerts in run window | After tuning (replay) |
|---|---|---|---|
| 92213 Executable dropped in Temp (**level 15**) | PowerShell's `__PSScriptPolicyTest_*.ps1` probe, created on every start | 5 | 0 |
| 92154 taskschd.dll loaded (lvl 4) | svchost, taskhostw, sppsvc, Defender, Edge/Windows updaters, OneDrive | 53 | 2 (both `schtasks.exe` during T1053.005, kept on purpose) |
| 92910 Explorer accessed, possible injection (**level 12**) | OneDrive shell integration | 4 | 0 |
| **Total false positives** | | **60** | **0** (100% reduction for these rules) |

Allowlists use **full paths** (for example `C:\Windows\System32\svchost.exe`), so a copy of a trusted name in another folder still alerts. Residual risk: the OneDrive path is user-writable.

### Log volume
PowerShell **module logging (4103) produced 30,390 of 46,121 archived events (66%)** with almost no detection value, because script block logging (4104) already captures the code. Module logging is now disabled in `03-win-victim.ps1`.

## Next
1. Deploy `configs/wazuh/local_rules.xml`, disable module logging, re-run all tests and confirm 15/15 live.
2. 24 h benign baseline to measure false positives with the tuned rule set.
