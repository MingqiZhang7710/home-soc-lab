#!/usr/bin/env bash
# Volatility 3 triage of the win-victim memory snapshot taken right after the T1003.001 test.
# Run inside WSL:  bash /mnt/e/ZMQ/202609/Application/Home-SOC-Lab/scripts/analysis/volatility-run.sh
set -u
MEM="${1:?Usage: volatility-run.sh <memory image (.raw from WinPmem)>}"
OUT="/mnt/e/ZMQ/202609/Application/Home-SOC-Lab/evidence/memory"
VOL="${VOL:-$HOME/.local/bin/vol}"
mkdir -p "$OUT"
[[ -f "$MEM" ]] || { echo "Memory file not found: $MEM"; exit 1; }

# VMware snapshots keep the memory layout in the .vmsn next to the .vmem; Volatility finds it by
# file name. Link both under a space-free name so that lookup works.
# Preferred input: a crash dump made with VMware's vmss2core (-W8), because Volatility 2.28 does not
# parse the memory-region map of VMware 17 snapshots (.vmsn) and sees the .vmem as a flat file.
if [[ "$MEM" == *.vmem ]]; then
  META="${MEM%.vmem}.vmsn"; [[ -f "$META" ]] || META="${MEM%.vmem}.vmss"
  mkdir -p "$HOME/mem" && ln -sf "$MEM" "$HOME/mem/snap.vmem" && ln -sf "$META" "$HOME/mem/snap.${META##*.}"
  MEM="$HOME/mem/snap.vmem"
fi
echo "[*] using $MEM"
echo -n "[*] 00-diag (verbose windows.info) ... "
"$VOL" -vvv -f "$MEM" windows.info > "$OUT/00-diag.log" 2>&1; echo "exit $?"

run() {  # run <output-name> <plugin> [args...]
  local name="$1"; shift
  local t0=$(date +%s)
  echo -n "[*] $name ... "
  "$VOL" -q -f "$MEM" "$@" > "$OUT/$name.txt" 2> "$OUT/$name.err"
  local rc=$?
  echo "exit $rc, $(( $(date +%s) - t0 ))s, $(wc -l < "$OUT/$name.txt") lines"
  [[ $rc -ne 0 ]] && tail -3 "$OUT/$name.err"
}

echo "Memory image: $MEM ($(du -hL "$MEM" | cut -f1))"
run 01-info        windows.info          # OS build; first run downloads kernel symbols (needs internet)
run 02-pslist      windows.pslist
run 03-pstree      windows.pstree
run 04-cmdline     windows.cmdline
run 05-svcscan     windows.svcscan
run 06-netscan     windows.netscan
run 07-lsa-key     windows.registry.printkey --key 'ControlSet001\Control\Lsa'
run 08-run-keys    windows.registry.printkey --key 'Software\Microsoft\Windows\CurrentVersion\Run'
run 09-art-payload windows.registry.printkey --key 'AtomicRedTeam'
run 10-sam-users   windows.registry.printkey --key 'SAM\Domains\Account\Users\Names'
run 11-schtasks    windows.registry.scheduled_tasks
run 12-filescan    windows.filescan
echo "Done. Outputs in $OUT"
