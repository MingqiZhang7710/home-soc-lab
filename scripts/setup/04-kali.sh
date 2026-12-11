#!/usr/bin/env bash
# Kali attacker: static LAB IP via NetworkManager.
# Usage: sudo bash 04-kali.sh <lab-interface>     e.g. eth1
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
LAB_IF="${1:?Usage: sudo bash 04-kali.sh <lab-interface>}"

nmcli con delete lab 2>/dev/null || true
nmcli con add type ethernet ifname "$LAB_IF" con-name lab \
  ipv4.method manual ipv4.addresses 10.10.10.66/24 ipv4.never-default yes ipv6.method disabled
nmcli con up lab
ip -br a show "$LAB_IF"
for h in 10.10.10.10 10.10.10.20 10.10.10.30; do
  ping -c1 -W1 "$h" >/dev/null && echo "[+] reach $h" || echo "[-] no reply from $h (Windows firewall drops ping by default; that is OK)"
done
