#!/usr/bin/env bash
# Wazuh all-in-one (manager + indexer + dashboard) on Ubuntu Server 24.04.
# Usage: sudo bash 01-wazuh-server.sh <lab-interface>     e.g. ens34
source "$(dirname "$0")/lab-common.sh"
require_root

LAB_IF="${1:?Usage: sudo bash 01-wazuh-server.sh <lab-interface>}"
LAB_IP="10.10.10.10/24"
WAZUH_SERIES="4.14"

set_lab_ip "$LAB_IF" "$LAB_IP"
hostnamectl set-hostname wazuh

apt-get update && apt-get install -y curl
cd /root
curl -sO "https://packages.wazuh.com/${WAZUH_SERIES}/wazuh-install.sh"
bash ./wazuh-install.sh -a

# Pin the version: stop apt from upgrading Wazuh by accident.
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
apt-get update

# Index ALL events, not just rule matches, so raw Sysmon/Zeek/Suricata
# telemetry is searchable in the wazuh-archives-* index for hunting.
sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' /var/ossec/etc/ossec.conf
sed -i '/archives:/{n;s/enabled: false/enabled: true/}' /etc/filebeat/filebeat.yml
systemctl restart wazuh-manager filebeat

echo
echo "================ DONE ================"
echo "Wazuh version (agents must be this version or older):"
/var/ossec/bin/wazuh-control info -v
echo
echo "Dashboard: https://10.10.10.10  (user: admin)"
echo "Admin password:"
tar -O -xf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | grep -A1 "'admin'" | tail -1
echo "Next: in the dashboard create index pattern 'wazuh-archives-*' (time field: timestamp)."
