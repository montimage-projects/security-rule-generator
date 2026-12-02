#!/bin/sh
# Scan lab client. Usage: scan.sh <host> <mode>
#  attack          nmap -sS (raw SYN scan, nmap's default as root) of the 1000 top ports
#  attack-connect  nmap -sT (connect scan through the kernel) of ports 1-1024
#  benign          20 HTTP GETs with curl, 2 refused connections to a closed port (a mistyped port)
set -e
host="$1"; mode="$2"
sleep 2   # let tcpdump start
case "$mode" in
  attack)         nmap -sS -Pn -n -T4 --top-ports 1000 "$host" ;;
  attack-connect) nmap -sT -Pn -n -T4 -p 1-1024 "$host" ;;
  benign)
    i=0; while [ $i -lt 20 ]; do curl -s -o /dev/null -w '%{http_code}\n' "http://$host/"; i=$((i+1)); sleep 0.3; done
    curl -s -m 2 "http://$host:8080/" || true; sleep 1; curl -s -m 2 "http://$host:8080/" || true ;;
  *) echo "Error: mode '$mode' is not attack, attack-connect or benign." >&2; exit 2 ;;
esac
