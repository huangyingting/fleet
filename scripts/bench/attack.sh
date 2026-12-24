#!/usr/bin/env bash
# The attacker: wrk (legitimate load from 10.80.1.50) and trafgen (floods
# from 10.80.1.51).
set -euo pipefail
bash /tmp/bench/common.sh
apt-get install -y -qq wrk netsniff-ng sysstat ethtool jq iptables > /dev/null
ip addr add 10.80.1.51/24 dev eth0 2>/dev/null || true
# Replies to the flood's SYNs are not answered (no RST from the attacker).
iptables -C OUTPUT -s 10.80.1.51 -p tcp --tcp-flags RST RST -j DROP 2>/dev/null || iptables -A OUTPUT -s 10.80.1.51 -p tcp --tcp-flags RST RST -j DROP
ping -c 2 -I 10.80.1.51 10.80.1.40 > /dev/null || true
ip neigh show 10.80.1.40; cat /sys/class/net/eth0/address; trafgen -v | head -1; nproc
