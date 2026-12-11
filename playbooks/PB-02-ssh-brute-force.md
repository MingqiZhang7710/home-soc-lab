# PB-02: SSH Brute Force / Password Guessing

| | |
|---|---|
| **Triggers** | Wazuh 5763 / 5712 (sshd brute force, lvl 10), 5551 (PAM multiple failures), 40111 (multiple auth failures), 5758 (max auth attempts); often preceded by 100111 (Zeek port scan) |
| **ATT&CK** | T1110.001 Password Guessing, T1110.003 Password Spraying, T1021.004 Remote Services: SSH; recon T1046 |
| **Default severity** | Medium. **Critical** if any login from the same source succeeds (Wazuh 5715) |
| **Data sources** | sshd via journald / auth.log, Zeek `conn.log` and `ssh.log`, Suricata |

## 1. Triage (target: 10 minutes)
1. Record source IP, target host, time window, usernames tried:
   ```
   rule.groups:authentication_failed and agent.name:<host>
   ```
   Visualise `data.srcuser` and `data.srcip` (top values).
2. **Most important question: did anything succeed?**
   ```
   agent.name:<host> and rule.id:5715 and data.srcip:<attacker>
   ```
   Also check Zeek: `location:"/opt/zeek/logs/current/ssh.log" and data.id_orig_h:<attacker> and data.auth_success:true`
   - **Success found:** switch to compromise handling (step 3 and 4 immediately, then full host investigation).
   - **No success:** continue.
3. Classify the source:
   | Source | Assessment |
   |---|---|
   | Internal host that should not run SSH clients | likely compromised host: escalate, investigate that host |
   | Known vulnerability scanner / admin jump host | confirm change ticket; tune threshold or allowlist |
   | External IP | block; check threat intel (AbuseIPDB, VirusTotal) |
4. Pattern: many users and few passwords each = **spraying** (T1110.003); one user and many passwords = **guessing** (T1110.001). Invalid usernames (5710) show the attacker is guessing account names.

## 2. Investigation
- **Recon first?** Port scan from the same source shortly before:
  ```
  rule.id:100111 and data.id_orig_h:<attacker>
  ```
  Zeek `conn.log` from the attacker: how many hosts/ports, which services answered (`conn_state` SF/SH).
- **Tool fingerprint**: Zeek `ssh.log` `client` field (for example `SSH-2.0-libssh_0.12.0` for hydra).
- **Lateral movement**: same source against other hosts / services (RDP 3389, SMB 445, WinRM 5985).
- Exclude legitimate sessions (known admin workstation, OpenSSH client, expected hours).

## 3. Containment
- Block the source IP at the host (`ufw deny from <ip>`) or network firewall.
- Wazuh **active response** (`firewall-drop`) on rule 5763/5712 for automatic blocking (test carefully to avoid locking out admins).
- If an account was targeted heavily, force a password reset and check it for MFA.

## 4. Eradication and recovery (only if a login succeeded)
- Kill the attacker's sessions, review `~/.ssh/authorized_keys`, cron, systemd units, new users, sudoers.
- Rebuild the host if root access was obtained.

## 5. Hardening
- `PasswordAuthentication no` (key-based only), `PermitRootLogin no`, `MaxAuthTries 3`, `AllowUsers` / `AllowGroups`.
- Restrict SSH to a management network or VPN.
- Remove services that do not need to listen (in this lab: Postfix on the sensor, found by the scan in IR-2026-002).

## 6. Documentation
Attacker IP, targeted accounts, attempt count and window, success yes/no, blocking action and time, hardening changes.
