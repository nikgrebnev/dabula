#!/usr/bin/env sh
# Scenario 03: Linux Policy-Based Routing for Dual-WAN Uplinks
# Matches SO_MARK 0x65 (isp1) -> table 101 and 0x66 (isp2) -> table 102.
# Synthetic example WAN gateways (TEST-NET-2 / TEST-NET-3):
#   eth0 (ISP 1): gateway 198.51.100.1
#   eth1 (ISP 2): gateway 203.0.113.1
set -eu

ISP1_GW="${ISP1_GW:-198.51.100.1}"
ISP1_DEV="${ISP1_DEV:-eth0}"
ISP2_GW="${ISP2_GW:-203.0.113.1}"
ISP2_DEV="${ISP2_DEV:-eth1}"

ip route replace default via "$ISP1_GW" dev "$ISP1_DEV" table 101
ip route replace default via "$ISP2_GW" dev "$ISP2_DEV" table 102

ip rule del fwmark 0x65 lookup 101 2>/dev/null || true
ip rule del fwmark 0x66 lookup 102 2>/dev/null || true

ip rule add fwmark 0x65 lookup 101 priority 101
ip rule add fwmark 0x66 lookup 102 priority 102

ip route flush cache
echo "Dual-WAN policy routing configured: 0x65->$ISP1_DEV ($ISP1_GW), 0x66->$ISP2_DEV ($ISP2_GW)"
