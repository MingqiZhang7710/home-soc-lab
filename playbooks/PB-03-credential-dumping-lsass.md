# PB-03: Credential Dumping (LSASS Memory)

| | |
|---|---|
| **Triggers** | Custom 100101 (comsvcs.dll MiniDump, lvl 15); Sysmon 10 with `TargetImage` lsass.exe and suspicious `GrantedAccess` (0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff); Sysmon 11 `*.dmp` from a non-WER process; Defender detections of credential theft tools |
| **ATT&CK** | T1003.001 OS Credential Dumping: LSASS Memory |
| **Default severity** | **Critical**. Assume every credential cached on the host is compromised until proven otherwise |
| **Data sources** | Sysmon 1 / 10 / 11, PowerShell 4104, Security 4688, memory image |

## 1. Triage (target: 15 minutes, escalate immediately)
1. Record host, user, command line, parent process, time.
2. **Attempt or success?**
   - Sysmon **10** where `sourceProcessGuid` = the dumping process and `targetImage` ends with `lsass.exe` means a handle was obtained.
   - Sysmon **11** creating a `.dmp` file means a dump was written. Search: `agent.name:<host> and data.win.system.eventID:11 and data.win.eventdata.targetFilename:*.dmp`
   - No Sysmon 10/11 often means **LSA protection (RunAsPPL)** denied access. Verify: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL`. Treat as an attempt by someone who already had **administrator rights** (comsvcs MiniDump needs SeDebugPrivilege). That is serious by itself.
3. Never close as false positive without the full process tree: legitimate LSASS dumps are rare (support cases with ProcDump, crash dumps by WerFault).

## 2. Investigation
- **Process tree** of the dumping process (Sysmon 1, by `processGuid` / `parentProcessGuid`): how did the attacker get an elevated shell?
- **Privilege**: user, integrity level (`High`/`System`), logon ID; related 4624/4672 logons.
- **Exfiltration of the dump**: Sysmon 3 network connections and Sysmon 11/23 file moves/deletes after the dump time; Zeek large outbound transfers.
- **Credential use afterwards**: new logons with accounts that were logged on to this host (4624 type 3/10 elsewhere, 4648 explicit credentials), pass-the-hash indicators.
- **Memory forensics** (if the host can be imaged before shutdown): see IR-2026-003. Volatility 3 `windows.pslist`, `windows.pstree`, `windows.cmdline`, `windows.handles --pid <lsass pid>`, `windows.malfind`.

## 3. Containment
1. Isolate the host. Capture memory **before** rebooting if possible.
2. **Reset credentials** for every account with a session on the host (users, admins, service accounts). For domain environments: `krbtgt` reset twice if a domain controller was involved.
3. Disable compromised accounts until reset; revoke tokens and sessions.

## 4. Eradication and recovery
- Find and remove the initial access and privilege escalation path; re-image the host.
- Check other hosts for the same tooling / command line.

## 5. Hardening
- Enable **LSA protection (RunAsPPL)** and **Credential Guard** on all supported hosts.
- Attack Surface Reduction rule "Block credential stealing from LSASS".
- Limit local administrator rights; unique local admin passwords (LAPS).
- Keep Sysmon 10 rules for lsass.exe access and the command-line rule 100101: they catch the attempt even when the dump fails.

## 6. Documentation
Attempt vs. success with evidence, process tree, privileges used, accounts reset (list and time), memory analysis results.
