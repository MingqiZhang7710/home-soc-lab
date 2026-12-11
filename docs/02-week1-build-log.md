# Week 1 Build Log

Result: all telemetry sources verified in Wazuh v4.14.11 on 2026-12-10 (evidence in `evidence/screenshots/week1-*`).

| Source | Verified with | Evidence |
|---|---|---|
| Sysmon EID 1 / 3 | `whoami`, `Test-NetConnection` | week1-03, week1-04 |
| Security 4688 (+ command line) | `whoami /all` | week1-06 |
| PowerShell 4104 | `Write-Output labtest123` | week1-07 |
| Zeek conn.log | `nc -vz 10.10.10.30 22` from Kali | week1-11 |
| Suricata eve.json | background traffic / stats | week1-09 |
| SSH auth failures (T1110) | 3 bad SSH logins from Kali | week1-10 |

## Issues hit and how they were fixed

### 1. `wazuh-archives-*` search returned "Service Unavailable"
- **Symptom:** Discover failed on the archives index pattern; alerts worked; cluster health was green and the archives index held ~7k docs.
- **Cause:** index pattern created with `@timestamp` as the time field.
- **Fix:** recreated the pattern with `timestamp` (the field Wazuh documents for archives).

### 2. No Security 4688 events
- **Symptom:** Sysmon and other Security events arrived, but no 4688 after boot.
- **Cause:** `auditpol /set /subcategory:{GUID}` fails with error 0x57 when called from PowerShell (the braces are mangled), and the setup script hid the error with `Out-Null`.
- **Fix:** enabled the subcategories by name; setup script now calls auditpol through `cmd /c` and throws on failure.
- **Lesson:** never silence the output of a security-relevant config command; verify with `auditpol /get`.

### 3. Agent briefly shown as "disconnected"
- **Cause:** the service restart after install triggered a second enrollment attempt, rejected as a duplicate name; the agent then reconnected with its existing key.
- **Fix:** none needed; confirmed with `agent_control -l` and the agent log.

### 4. Zeek logs reached the manager but never appeared in the index
- **Symptom:** `archives.json` on the manager contained 53 Zeek events; Discover showed none.
- **Cause:** Zeek JSON uses dotted names (`id.orig_h`) which become `data.id.orig_h`; the Wazuh index template already maps `data.id` as a keyword, so the indexer rejected every Zeek document.
- **Fix:** `redef Log::default_scope_sep = "_";` in `local.zeek` -> fields become `id_orig_h`, `id_resp_h`.

### 5. Environment notes
- VMware Workstation 17.5.0 (upgrade pending): USB controllers removed from Kali and win-victim as the VMSA-2024-0006 workaround.
- Ubuntu installer only allocates part of the disk to the root LV: extended with `growpart` + `pvresize` + `lvextend -r`.
- On Ubuntu 24.04 the Wazuh agent reads sshd events from **journald**, not `/var/log/auth.log`.
- Raw GitHub downloads are unreliable from the lab's location: Sysmon config is shipped in `configs/sysmon/`.

## Useful queries (Discover)
| Purpose | Index | DQL |
|---|---|---|
| Sysmon process creation | archives | `data.win.system.eventID:1` |
| Process creation with command line | archives | `data.win.system.eventID:4688` |
| PowerShell script blocks | archives | `data.win.system.eventID:4104` |
| Zeek connections from Kali | archives | `location:"/opt/zeek/logs/current/conn.log" and data.id_orig_h:10.10.10.66` |
| Suricata alerts | alerts | `rule.groups:suricata` |
| SSH failures | alerts | `agent.name:sensor and rule.groups:authentication_failed` |
