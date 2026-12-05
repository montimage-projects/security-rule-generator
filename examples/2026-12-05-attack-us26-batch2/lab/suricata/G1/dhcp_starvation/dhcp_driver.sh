#!/bin/bash
# Lab-only DHCP starvation generator. attack: DISCOVER flood (random MACs). benign: one normal DISCOVER.
set -u
MODE="${1:?}"
sleep 3
case "$MODE" in
  attack) IFACE=eth0 python3 /lab/dhcp_flood.py attack ;;
  benign) IFACE=eth0 python3 /lab/dhcp_flood.py benign ;;
  *) echo "unknown $MODE" >&2; exit 2 ;;
esac
echo "dhcp_driver $MODE done"; exit 0
