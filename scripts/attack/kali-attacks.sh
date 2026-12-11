#!/usr/bin/env bash
# Network-side techniques run from Kali, with UTC timestamps logged for each run.
# Usage:  ./kali-attacks.sh serve   # T1105 helper: HTTP server for the certutil test (leave running)
#         ./kali-attacks.sh scan    # T1046  Network Service Discovery (nmap)
#         ./kali-attacks.sh brute   # T1110.001 Password Guessing (hydra -> SSH on sensor)
set -euo pipefail
WIN=10.10.10.20; SENSOR=10.10.10.30
OUT="$HOME/results"; mkdir -p "$OUT"; LOG="$OUT/kali-run-log.csv"
[[ -f "$LOG" ]] || echo "technique,name,start_utc,end_utc" > "$LOG"
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

case "${1:-}" in
  serve)
    mkdir -p "$HOME/www" && echo "Home SOC Lab - harmless T1105 test file" > "$HOME/www/atomic-test.txt"
    echo "Serving $HOME/www on :8000 (Ctrl+C to stop)"
    cd "$HOME/www" && python3 -m http.server 8000 ;;
  scan)
    s=$(now)
    sudo nmap -sS -sV -T4 -p 1-1024 "$WIN" "$SENSOR" -oN "$OUT/nmap-$(date -u +%Y%m%dT%H%M%SZ).txt"
    echo "T1046,nmap SYN + version scan,$s,$(now)" >> "$LOG" ;;
  brute)
    # 25 wrong passwords x 2 users (one real, one that does not exist). Throttled to 4 threads.
    wl="$OUT/wordlist.txt"
    printf '%s\n' 123456 password admin root letmein qwerty 111111 abc123 Passw0rd welcome \
      monkey dragon master sunshine princess football iloveyou trustno1 Summer2026 Winter2026! \
      changeme P@ssw0rd 1q2w3e4r zaq12wsx admin123 > "$wl"
    printf '%s\n' zmq labadmin > "$OUT/users.txt"
    s=$(now)
    hydra -L "$OUT/users.txt" -P "$wl" -t 4 -o "$OUT/hydra-$(date -u +%Y%m%dT%H%M%SZ).txt" ssh://"$SENSOR" || true
    echo "T1110.001,hydra SSH password guessing,$s,$(now)" >> "$LOG" ;;
  *) echo "Usage: $0 serve|scan|brute"; exit 1 ;;
esac
