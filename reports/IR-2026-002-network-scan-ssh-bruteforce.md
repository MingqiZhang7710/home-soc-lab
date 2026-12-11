# IR-2026-002: Internal Port Scan Followed by SSH Password Guessing

| | |
|---|---|
| **Classification** | Simulated incident (adversary emulation from Kali in an isolated lab) |
| **Severity** | Medium (no successful login) |
| **Source** | 10.10.10.66 (Kali attacker VM) |
| **Targets** | win-victim 10.10.10.20, sensor 10.10.10.30 (SSH) |
| **Window** | 2026-12-10 03:16:11 - 03:28:55 UTC, two waves |
| **Detection** | Wazuh 5763/5712 SSH brute force (lvl 10), 5551, 40111; Zeek conn/ssh logs; port scan rule 100111 (added after this incident, validated 04:48:51 UTC) |
| **Status** | Closed; hardening applied |

## 1. Executive summary
An internal host, 10.10.10.66, scanned the first 1,024 TCP ports of two lab hosts, found SSH and SMTP open on the sensor, and within two minutes started guessing SSH passwords for one real account (`zmq`) and one non-existent account (`labadmin`). The pattern repeated about ten minutes later. 131 failed logins were recorded and **no login succeeded**. Wazuh raised brute-force alerts within 4 seconds of the first failure. The scan itself raised no alert at the time; a Zeek-based correlation rule was written, debugged and validated as a result.

## 2. Timeline (UTC)

| Time | Event | Evidence |
|---|---|---|
| 03:16:11 | Wave 1 scan starts: SYN + version scan of 10.10.10.20 and 10.10.10.30, ports 1-1024 (3,076 connections in 1 minute) | Zeek conn.log |
| 03:16 | Results: win-victim all 1,024 ports filtered (Windows Firewall, `S0`); sensor 22/tcp OpenSSH 9.6p1 and 25/tcp Postfix open, 1,022 closed (`REJ`) | Zeek conn.log, nmap output |
| 03:17:57 | First SSH authentication failure for `zmq` | Wazuh 5760 |
| 03:18:01 | Brute-force alert, valid user | **Wazuh 5763 (lvl 10)**, 4 s after first failure |
| 03:18:13 | PAM / multiple-failure alerts | 5551, 40111, 5758 |
| 03:18:15 - 03:18:19 | Attempts against non-existent user `labadmin`; brute-force alert for invalid users | 5710, **5712 (lvl 10)** |
| 03:18 | Wave 1 ends: 65 failures, 0 successes | |
| 03:28 | Wave 2: second full scan (3,093 connections) and 66 more failed logins with the same users | Zeek, 5710/5760 |
| 03:28:55 | Last failure. Total 131 failed logins (rules 5710/5760); 143 sshd failure alerts in all, naming `labadmin` (77) and `zmq` (66), all from 10.10.10.66 | Wazuh |
| 04:48:51 | Re-run of the scan after new rule deployment: **100111 port scan alert** | Wazuh 100111, evidence `week2-01-portscan-rule-100111.png` |

## 3. Analysis

### 3.1 Reconnaissance
Zeek recorded 6,196 connections from 10.10.10.66 in the window: 4,115 `S0` (no answer, the Windows host), 2,048 `REJ` (refused, closed ports on the sensor) and 29 completed handshakes to the open SSH/SMTP ports. One source contacting more than 1,000 distinct host:port pairs in seconds is unambiguous scanning (T1046). No Suricata signature fired: ET Open does not alert on a plain SYN scan by default, which is why flow-based detection from Zeek was added.

### 3.2 Credential attack
- **Tool fingerprint:** Zeek ssh.log client banner `SSH-2.0-libssh_0.12.0` on all 29 attacker sessions (consistent with hydra), versus `OpenSSH_for_Windows_9.5` for the analyst workstation.
- **Technique:** two usernames by many passwords each, i.e. password guessing (T1110.001); the invalid `labadmin` account shows the attacker was also guessing account names.
- **Outcome:** no Wazuh 5715 (successful login) and no `auth_success:true` from 10.10.10.66 in Zeek ssh.log.

### 3.3 Ruled out
Zeek showed three *successful* SSH sessions during the window (02:56:30, 02:56:40, 03:28:35). All were from **10.10.10.1 to the Wazuh manager 10.10.10.10** with an OpenSSH-for-Windows client: the analyst's own administration sessions (log export). Not related to the attacker.

## 4. Detection performance
| Stage | Detected at the time? | Time to detect |
|---|---|---|
| Port scan (T1046) | No | - (gap closed by rule 100111) |
| SSH guessing, valid user | Yes, 5763 | 4 s |
| SSH guessing, invalid user | Yes, 5712 | < 1 min after first invalid attempt |

### Fixing the scan gap (rule 100111)
1. First version matched Zeek events on `<location>`: never fired, because analysisd sees agent events with a prefixed location string. Fixed by matching the `zeek.log` label field.
2. Second version still did not count: the base rule was level 0, and level-0 matches are discarded before correlation state is stored. Base rule set to level 2 (below the alert threshold).
3. Threshold 30 failed connections per source per 60 s. Benign sources peaked at 17 per source (45 combined) in two runs; the scan produced over 3,000.

## 5. Indicators
| Type | Value |
|---|---|
| Source IP | 10.10.10.66 |
| SSH client banner | `SSH-2.0-libssh_0.12.0` |
| Usernames attempted | `zmq`, `labadmin` |
| Behaviour | > 1,000 distinct ports per host within seconds; repeated waves about 10 min apart |

## 6. Response and hardening
| Action | Status |
|---|---|
| Confirmed no successful login (Wazuh 5715, Zeek ssh.log) | Done |
| Disabled Postfix on the sensor (port 25 exposed by the scan, installed as a Zeek package dependency) | Done |
| Port scan detection rule 100111 deployed and validated | Done |
| Recommended: `PasswordAuthentication no`, `MaxAuthTries 3`, `AllowUsers` on the sensor | Open |
| Recommended: Wazuh active response `firewall-drop` on 5763/5712 | Open |

## 7. Lessons learned
1. **A monitoring box is an attack surface too**: the sensor exposed SMTP nobody needed.
2. **Signature IDS is not enough for recon**: flow data (Zeek) caught what Suricata did not.
3. **Test correlation rules with the tool you rely on** (`wazuh-logtest` fed 35 events) instead of trusting syntax checks.

## Evidence
`evidence/screenshots/week1-10-ssh-bruteforce-alerts-t1110.png`, `week1-11-zeek-conn-ingested.png`, `week2-01-portscan-rule-100111.png`, `atomic/results/run2-scorecard.md`, playbook PB-02.
