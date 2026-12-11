# PB-01: Suspicious PowerShell Execution

| | |
|---|---|
| **Triggers** | Wazuh 92057 (encoded PowerShell, lvl 12), 91809 (Base64 decoding in script block, lvl 10), 92041 (Base64-like registry value, lvl 10), 92027 (PowerShell spawning PowerShell), Sigma `win_powershell_encoded_cmd`, `win_powershell_iex_base64` |
| **ATT&CK** | T1059.001 PowerShell, T1027 Obfuscated Files or Information, T1140 Deobfuscate/Decode |
| **Default severity** | High. Raise to Critical if followed by credential access, persistence or outbound connections |
| **Data sources** | Sysmon 1 / 3 / 11 / 13, PowerShell 4104 (script block), Security 4688 |

## 1. Triage (target: 15 minutes)
1. Open the alert and record: host, user, `data.win.eventdata.commandLine`, `parentImage`, time (UTC).
2. **Decode the payload.** For `-e`/`-EncodedCommand`, find the matching **4104** event, which already holds the decoded script:
   ```
   agent.name:<host> and data.win.system.eventID:4104
   ```
   (time range: alert time +/- 2 minutes)
3. Classify the parent process:
   | Parent | Assessment |
   |---|---|
   | `explorer.exe` by an interactive user | user ran it; ask the user |
   | Office / browser / `mshta.exe` / `wscript.exe` | likely initial access: escalate |
   | `services.exe`, `wmiprvse.exe`, scheduled task | possible persistence or lateral movement: escalate |
   | Known management agent (SCCM, Intune) path | benign if the script matches a known package: document and close |
4. **Benign?** Close as false positive with the reason, and propose an allowlist entry (full path + exact command hash), never a broad exclusion.

## 2. Investigation
Scope everything the PowerShell process did, using its `processGuid`:
```
agent.name:<host> and (data.win.eventdata.processGuid:"<guid>" or data.win.eventdata.parentProcessGuid:"<guid>")
```
Check for:
- **Child processes** (Sysmon 1): `cmd`, `rundll32`, `mshta`, `certutil`, `net`, `schtasks`, `sc`, `reg`
- **Network** (Sysmon 3): destination IP/port; pivot to Zeek `conn.log`/`http.log` with the community ID
- **Files** (Sysmon 11): scripts or executables written to `%TEMP%`, `%APPDATA%`, `C:\Users\Public`
- **Registry** (Sysmon 13): Run keys, `HKCU\Software\Classes` (payload storage), services
- **Script content** (4104): `IEX`/`Invoke-Expression`, `FromBase64String`, `DownloadString`, `Net.WebClient`, AMSI bypass strings
- **Same behaviour on other hosts**: search the decoded command or a unique string across all agents

## 3. Containment
- Isolate the host from the network (EDR isolation, or disable the switch port / VM NIC in the lab).
- If credentials may be exposed: disable or reset the user account, revoke sessions.
- Block any download URL / IP found at the proxy or firewall.

## 4. Eradication and recovery
- Remove persistence found in step 2 (Run keys, scheduled tasks, services, new accounts) and payload files.
- Re-image if code ran with administrator rights and its full actions cannot be accounted for.
- Restore the host from a known-good state; monitor it closely for 7 days.

## 5. Hardening and detection follow-up
- Enable **Constrained Language Mode** / WDAC for standard users; block PowerShell v2.
- Keep **Script Block Logging (4104)** on; Module Logging (4103) is optional (66% of log volume in this lab, little extra value).
- Add newly seen obfuscation patterns to the Sigma rules and re-test with Atomic T1059.001.

## 6. Documentation
Ticket must contain: decoded script, process tree, network and file IOCs, classification (TP/FP/benign TP), actions taken with timestamps.
