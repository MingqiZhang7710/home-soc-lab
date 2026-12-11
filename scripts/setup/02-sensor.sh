#!/usr/bin/env bash
# Network sensor: Zeek + Suricata on the LAB NIC, Wazuh agent ships the logs.
# Also serves as the Linux SSH target for T1110 brute-force tests.
# Usage: sudo bash 02-sensor.sh <lab-interface> <wazuh-version>   e.g. ens34 4.14.2
source "$(dirname "$0")/lab-common.sh"
require_root

LAB_IF="${1:?Usage: sudo bash 02-sensor.sh <lab-interface> <wazuh-version>}"
WAZUH_VERSION="${2:?Pass the manager version printed by 01-wazuh-server.sh, e.g. 4.14.2}"
WAZUH_VERSION="${WAZUH_VERSION#v}"
LAB_IP="10.10.10.30/24"
LAB_NET="10.10.10.0/24"
WAZUH_MANAGER="10.10.10.10"
export DEBIAN_FRONTEND=noninteractive

set_lab_ip "$LAB_IF" "$LAB_IP"
hostnamectl set-hostname sensor
apt-get update
apt-get install -y curl gnupg jq ethtool openssh-server software-properties-common

# Capture NICs should not merge packets (GRO/LRO) or Zeek/Suricata see odd sizes.
cat > /etc/systemd/system/lab-nic-tuning.service <<UNIT
[Unit]
Description=Disable offloading and enable promisc on lab capture NIC
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/sbin/ethtool -K ${LAB_IF} gro off lro off
ExecStart=/usr/sbin/ip link set ${LAB_IF} promisc on
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable --now lab-nic-tuning.service

# ---------- Zeek (official OBS packages) ----------
echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' > /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key \
  | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
apt-get update && apt-get install -y zeek
ZEEK=/opt/zeek
sed -i "s/^interface=.*/interface=${LAB_IF}/" $ZEEK/etc/node.cfg
grep -q "$LAB_NET" $ZEEK/etc/networks.cfg || echo "$LAB_NET     Home SOC lab" >> $ZEEK/etc/networks.cfg
grep -q json-logs $ZEEK/share/zeek/site/local.zeek || cat >> $ZEEK/share/zeek/site/local.zeek <<ZEEKCFG

# --- Home SOC Lab ---
@load policy/tuning/json-logs.zeek
@load policy/protocols/conn/community-id-logging
# Flatten id.orig_h -> id_orig_h: Wazuh's index template maps data.id as a keyword,
# so dotted Zeek field names are rejected by the indexer.
redef Log::default_scope_sep = "_";
ZEEKCFG
$ZEEK/bin/zeekctl install
$ZEEK/bin/zeekctl deploy
echo "*/5 * * * * root $ZEEK/bin/zeekctl cron" > /etc/cron.d/zeekctl

# ---------- Suricata (OISF stable PPA) ----------
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update && apt-get install -y suricata
SCONF=/etc/suricata/suricata.yaml
sed -i "s|^\(\s*HOME_NET:\).*|\1 \"[${LAB_NET}]\"|" $SCONF
sed -i "s/interface: eth0/interface: ${LAB_IF}/g" $SCONF
sed -i 's/community-id: false/community-id: true/' $SCONF
[[ -f /etc/default/suricata ]] && sed -i "s/^IFACE=.*/IFACE=${LAB_IF}/" /etc/default/suricata
suricata-update            # pulls ET Open rules
suricata -T -c $SCONF      # config test
systemctl enable suricata && systemctl restart suricata

# ---------- Wazuh agent ----------
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update
WAZUH_MANAGER="$WAZUH_MANAGER" WAZUH_AGENT_NAME="sensor" apt-get install -y "wazuh-agent=${WAZUH_VERSION}-1"
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list

cat >> /var/ossec/etc/ossec.conf <<'OSSEC'

<!-- Home SOC Lab: network sensor logs -->
<ossec_config>
  <localfile><log_format>json</log_format><location>/var/log/suricata/eve.json</location></localfile>
  <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/conn.log</location><label key="zeek.log">conn</label></localfile>
  <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/dns.log</location><label key="zeek.log">dns</label></localfile>
  <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/http.log</location><label key="zeek.log">http</label></localfile>
  <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/ssh.log</location><label key="zeek.log">ssh</label></localfile>
  <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/notice.log</location><label key="zeek.log">notice</label></localfile>
  <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/weird.log</location><label key="zeek.log">weird</label></localfile>
</ossec_config>
OSSEC
systemctl daemon-reload && systemctl enable --now wazuh-agent

echo
echo "================ CHECKS ================"
$ZEEK/bin/zeekctl status || true
systemctl --no-pager --lines=0 status suricata wazuh-agent | grep -E "●|Active" || true
ls -l $ZEEK/logs/current/ /var/log/suricata/eve.json
