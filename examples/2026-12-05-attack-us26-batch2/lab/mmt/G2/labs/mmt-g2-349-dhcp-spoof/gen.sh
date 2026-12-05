#!/bin/sh
# starvation = DHCPig pig.py (defaults: DHCPv4, random client MACs) for 30 s against the dnsmasq pool of 15 addresses.
# rogue      = DHCPig for 20 s, then the rogue server emulator answers two new clients (dhcp_peer.py rogue).
# benign     = three normal DORA exchanges, 2 s apart (dhcp_peer.py client 3).
host="$1"; mode="${2:-starvation}"
sleep 3
case "$mode" in
  starvation) timeout 30 python3 /opt/dhcpig/pig.py -v 3 eth0; true ;;
  rogue) timeout 20 python3 /opt/dhcpig/pig.py -v 3 eth0; python3 /lab/dhcp_peer.py rogue ;;
  benign) python3 /lab/dhcp_peer.py client 3 ;;
  *) echo "Error: unknown mode $mode" >&2; exit 2;;
esac
