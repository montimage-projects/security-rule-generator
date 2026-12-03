#!/bin/sh
# MODE=attack: the compromised host scans every internal client with real nmap 7.95 (as root, NET_RAW):
#   1. nmap -sn of its /24 (on a LAN nmap discovers hosts with ARP requests to every address)
#   2. nmap -sS -T4 --top-ports 100 of every live host found (SYN scan)
#   3. nmap -sT -p 1-150 of four of them (connect scan, like a simple "portscan" tool)
# MODE=benign: a normal client: HTTP to three internal servers, a few connections to a closed port, two pings.
# the capture shares this namespace and starts with it: give tcpdump time to open the interface
sleep 8
ip4=$(ip -4 -o addr show eth0 | awk '{print $4}' | head -1); addr=${ip4%/*}; net24=${addr%.*}
target=$(getent hosts victim | awk '{print $1}')
case "$MODE" in
  attack)
    nmap -sn -n "$net24.0/24" -oG /tmp/live.txt
    live=$(awk '/Status: Up/{print $2}' /tmp/live.txt | grep -v "^$addr$" | tr '\n' ' ')
    echo "live hosts: $live"
    nmap -sS -n -T4 --top-ports 100 $live
    nmap -sT -n -T4 -p 1-150 $(echo $live | tr ' ' '\n' | head -4) ;;
  benign) python3 /lab/benign.py "$net24" "$target" ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac
