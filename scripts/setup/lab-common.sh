#!/usr/bin/env bash
# Shared helpers for the Linux lab VMs. Sourced by the other setup scripts.
set -euo pipefail

require_root() {
  if [[ $EUID -ne 0 ]]; then echo "Run with sudo." >&2; exit 1; fi
}

# set_lab_ip <interface> <ip/prefix>
# Gives the host-only LAB NIC a static address with no gateway, so the
# NAT NIC (if still attached) keeps the default route for package installs.
set_lab_ip() {
  local ifname="$1" addr="$2"
  if ! ip link show "$ifname" >/dev/null 2>&1; then
    echo "Interface $ifname not found. Run: ip -br a" >&2; exit 1
  fi
  cat > /etc/netplan/60-lab.yaml <<NETPLAN
network:
  version: 2
  ethernets:
    ${ifname}:
      dhcp4: false
      dhcp6: false
      addresses: [${addr}]
NETPLAN
  chmod 600 /etc/netplan/60-lab.yaml
  netplan apply
  echo "[+] ${ifname} -> ${addr}"
}
