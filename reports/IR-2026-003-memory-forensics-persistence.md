# IR-2026-003: Memory Forensics of Persistence on win-victim

| | |
|---|---|
| **Classification** | Simulated incident (Atomic Red Team persistence tests in an isolated lab) |
| **Severity** | High (four persistence mechanisms and a backdoor account on one host) |
| **Host** | win-victim, Windows 11 Enterprise (kernel build 26100), 2 vCPU |
| **Question** | Can every persistence mechanism be recovered from a memory image alone, without endpoint logs? |
| **Answer** | **Yes: 5 of 5** artefacts recovered and matched against live triage |
| **Tools** | WinPmem mini x64 rc2 (acquisition), Volatility 3.2.28.2 in WSL Ubuntu 22.04 (analysis) |
| **Status** | Closed; persistence removed after acquisition |

## 1. Executive summary
Five persistence-related techniques were executed on win-victim (2026-12-11 07:59:23-08:01:17 UTC) and full physical memory was acquired from inside the guest about 4 seconds later. Volatility recovered all five artefacts (a fileless registry payload, a scheduled task, a Run key, a running malicious service and a new local account), each with a last-write timestamp that matches the execution timeline. Memory also confirmed that LSA protection was active, which explains why the LSASS dump in IR-2026-001 failed.

A first attempt to analyse a hypervisor snapshot failed: because the VM uses a virtual TPM, VMware encrypts its snapshot memory. This is a practical lesson for responders working with encrypted VMs.

## 2. Why hypervisor-level acquisition failed
| Check | Result |
|---|---|
| VM config (`.vmx`) | `vmx.encryptionType = "partial"`, key safe using XTS-AES (required by the vTPM) |
| `vmss2core` on the snapshot | `Unrecognized .vmss file (magic 8943dd9e)` (encrypted header) |
| Entropy of `.vmem` (64 MiB sample, gzip) | 67,108,864 -> 66,776,869 bytes (no compression: ciphertext) |
| Strings `lsass` / `powershell` / `svchost` in 256 MiB | 0 hits |
| Volatility 3 on the `.vmem` | no page tables (DTB) found; no kernel identified |

**Conclusion:** a snapshot of a vTPM-enabled (encrypted) VM is useless without the VM's key. Memory had to be acquired in the guest.

## 3. Acquisition and chain of custody

| Item | Value |
|---|---|
| Tool | `winpmem_mini_x64_rc2.exe`, SHA256 `A4D516B6FCAF3B5B1D4EE709CE86F8EABF1D8028B3A83101479B7568B933D21B` |
| Started / finished | 08:01:20.80 / 08:03:26.18 UTC (kernel time in image: 08:01:24 UTC) |
| Image | `win-victim-20261211T075923Z.raw`, 6,442,450,944 bytes |
| Image SHA256 | `6B6947504323E25C2BE9D9616B261C4EBABFB3D03AD19630F70302CA70F9D2B0` |
| Exit code | 1 (WinPmem mini returns non-zero after a successful run; the image was complete and fully parsed by Volatility) |
| Storage | outside the repository on the analyst host (read-only copy used for analysis); not published |
| Ground truth | `live-triage-20261211T075923Z.txt`, written by the same script before acquisition |
| Script | `scripts/attack/07-persistence-memory-capture.ps1`, analysis `scripts/analysis/volatility-run.sh` |

Kernel identified as build 26100 (`ntkrnlmp.pdb` GUID `C29EBFB06B78B3C020DCA66D99713F9E-1`), kernel base `0xf80485000000`, DTB `0x1ae000`.

## 4. Findings: persistence recovered from memory

| # | Technique | Volatility plugin | Evidence in memory | Last write / start (UTC) | Live triage |
|---|---|---|---|---|---|
| 1 | Fileless payload in registry (T1059.001, T1027) | `registry.printkey --key AtomicRedTeam` | `UsrClass.dat\AtomicRedTeam`, value `ART` = Base64 PowerShell; decodes to `Set-Content -path "$env:SystemRoot/Temp/art-marker.txt" -value "Hello from the Atomic Red Team"` | 07:59:52 | match |
| 2 | Scheduled task (T1053.005) | `registry.scheduled_tasks` | task `spawn`, ID `{69D5BCFB-5B15-4DE5-80B4-ECD9766C2111}`, time trigger | 08:00:09 | match (runs `cmd.exe`) |
| 3 | Run key (T1547.001) | `registry.printkey --key ...\CurrentVersion\Run` | `C:\Users\mz298\ntuser.dat`, value `Atomic Red Team` = `C:\Windows\System32\calc.exe` | 08:00:25 | match |
| 4 | Windows service (T1543.003) | `svcscan`, `pstree`, `cmdline`, `filescan` | service `AtomicTestService_CMD`, `SERVICE_AUTO_START`, `SERVICE_RUNNING`, PID 7336 `AtomicService.exe` (parent PID 828 `services.exe`), binary `C:\AtomicRedTeam\atomics\T1543.003\bin\AtomicService.exe` | 08:00:45 | match (Running) |
| 5 | Local account (T1136.001) | `registry.printkey --key SAM\Domains\Account\Users\Names` (SAM hive) | new key `T1136.001_CMD`; all other accounts last written 2026-12-09 20:48:59 (install) | 08:01:01 | match (Enabled) |

The last-write times reproduce the execution order of the test run, 15-20 seconds apart, matching the runner's 15-second pause between tests. An analyst with only this image could rebuild the attacker's persistence timeline.

### Process tree (relevant branches)
```
wininit.exe (692) -> services.exe (828) -> AtomicService.exe (7336)          <- malicious service
WindowsTerminal (8056) -> powershell.exe (10124) -> winpmem_mini_x64 (5212)  <- analyst acquisition (excluded)
wininit.exe (692) -> lsass.exe (844), started 2026-12-10 04:57:22 (boot)
```
The acquisition tool itself appears in memory (process 5212, file objects from `Desktop\lab` and the VMware shared folder). In-guest acquisition always leaves this footprint, so it is documented and excluded.

### LSA protection
The SYSTEM hive in memory holds `ControlSet001\Control\Lsa\RunAsPPL = 2` and `RunAsPPLBoot = 2` (last write 2026-12-10 04:57:22, the boot time). lsass.exe (PID 844) was started at that boot as a protected process. This independently confirms why the comsvcs MiniDump attempt in IR-2026-001 obtained no handle and produced no dump file.

## 5. Limitations
| Area | Result |
|---|---|
| `windows.netscan` | header only, no rows for build 26100 (Volatility 2.28.2 support); network state not recovered from memory. Zeek/Sysmon network logs cover this instead. |
| `windows.registry.scheduled_tasks` | task name, ID and creation time recovered; trigger details unreadable ("Invalid trigger magic 0x0" warnings) |
| Encoded PowerShell (non-persistent part of T1059.001) | ran and exited before acquisition: no process left. Script content is available only from event 4104 |
| Acquisition footprint | tool process and files visible in the image (documented above) |

## 6. Correlation with SIEM detections
All five techniques were also alerted by Wazuh in earlier runs (92041/91809, 60228, 92302, 61138/92307, 92040/60109). Memory adds what logs cannot guarantee: proof of the state *after* execution (service still running, account and keys still present), and evidence that survives log clearing (IR-2026-001 showed the Security log being wiped).

## 7. Response
1. Persistence removed after acquisition with `06-run-atomics.ps1 -Cleanup` (task, Run key, service, account, registry payload).
2. VMware shared folders disabled again on win-victim (re-isolation).
3. Memory image retained outside the repository with its hash for reference.

## 8. Lessons learned
1. **Encrypted VMs need an in-guest acquisition plan.** Snapshots of vTPM VMs are encrypted; budget for an acquisition tool in the response kit.
2. **Hash everything, record times in UTC, keep a live-triage snapshot**: it turned the analysis into a verifiable 5 of 5 comparison instead of an assertion.
3. **Registry last-write times are a timeline source** when event logs are missing.
4. **Know your tool's quirks and limits** (WinPmem exit code, `netscan` support on new builds) and fill gaps from other telemetry.

## Evidence
`evidence/memory/01-info.txt` ... `12-filescan.txt` (Volatility output), live triage and capture log (host copy), IR-2026-001, PB-03.
