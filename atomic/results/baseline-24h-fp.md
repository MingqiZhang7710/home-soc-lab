# 24-Hour Benign Baseline: False Positives and Tuning

- **Window:** 2026-12-10 06:46 UTC to 2026-12-11 06:46 UTC (continuous; an earlier attempt was restarted after win-victim went to sleep).
- **Activity:** all four VMs running, no tests, occasional normal use of win-victim; network isolated.
- **Data:** `baseline-24h.ndjson.gz`, 44,955 archived events, 3,369 alerts (with round-1 tuning already deployed).
- **Scripts:** `scripts/analysis/baseline_fp.py` (counts, counterfactual), `scripts/analysis/replay_tuning.py` (replays tuning rules on any export).
- Every alert in this window is benign by construction, so every alert counts as a false positive.

## Detection rules: false positives in 24 h

| Detection | Rules | FP / 24 h |
|---|---|---|
| 6 custom detections (100100-100104, 100111) | Sigma -> Wazuh | **0** |
| 9 built-in detections used for the other tests | 92057, 91809/92041, 60228, 92302, 61138/92307, 92040/60109, 63103, 5763/5712 | **0** |
| T1087.001 local account discovery | 92031 | 8 -> **4** after round 2 |

All 8 hits of 92031 were the Wazuh agent's own inventory collection running `net user`. Round 2 suppresses the `net.exe` event whose direct parent is `wazuh-agent.exe`. Its `net1.exe` child stays alerting on purpose: a rule cannot see the grandparent process, and allowlisting every 32-bit `net.exe -> net1.exe` would also hide a 32-bit implant running `net user`. Accepted residual noise: about 4 level-3 alerts per day.

## Tuning results

| Round | Rule | Benign cause | FP / 24 h before | after |
|---|---|---|---|---|
| 1 | 92154 taskschd.dll loaded (lvl 4) | svchost, Defender, updaters, OneDrive, ngen, DeviceCensus | 390 | 0 |
| 1 | 92910 Explorer accessed (**lvl 12**) | OneDrive shell integration | 48 | 0 |
| 1 | 92213 executable dropped in Temp (**lvl 15**) | PowerShell policy-test probe (no PowerShell ran in this window; 5 in run 1) | 0 | 0 |
| 2 | 92058 AppCompat database launched (**lvl 12**) | `sdbinst.exe -m -bg` maintenance task from svchost | 24 | 0 |
| 2 | 92205 PowerShell wrote file in Windows folder (lvl 9) | policy-test probe in `C:\Windows\SystemTemp` from the 32-bit Wazuh agent's PowerShell | 20 | 0 |
| 2 | 92217 executable dropped in Windows folder (lvl 6) | servicing stack `ssshim.dll` in `SystemTemp\{GUID}` | 2 | 0 |
| 2 | 92031 discovery activity (lvl 3) | Wazuh agent `net user` | 8 | 4 |
| | **Total** | | **492** | **4 (-99.2%)** |

- **High-severity (level >= 7) false positives on win-victim: 92 per day -> 0.** The only remaining level >= 7 alerts are two CIS benchmark (SCA) results, which are compliance findings, not detections.
- **Total alert volume: 3,804 -> 3,316 per day (-12.8%).**
- "Before" values for round 1 are counterfactual: archive events matching the built-in rule's own condition in the same 24 h. Round 2 values are replayed from the alerts in this window.
- **No detection loss:** replaying all tuning rules over the attack runs suppresses none of the test alerts (run 2: 18 of 18 high-severity test alerts kept; the T1087 alerts from 92031 kept).

## Method notes
- Allowlists match **full paths plus behaviour** (parent process, exact command line or file-name pattern), never a process name alone.
- Each suppression is a level-0 child of the noisy rule, so the parent rule keeps firing for anything outside the exact benign pattern.
