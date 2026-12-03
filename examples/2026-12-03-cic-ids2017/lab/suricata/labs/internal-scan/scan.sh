#!/bin/sh
# Generator of the internal-scan lab: the real nmap, standing in for the scan an Infiltration foothold
# runs against the internal network. MODE picks the scan type. Victim is the lab web server.
set -e
sleep 3   # let tcpdump attach
case "$MODE" in
  attack)         exec nmap -n -Pn -sS -p 1-1024 --max-retries 1 -T4 victim ;;        # raw SYN (half-open) port scan
  attack-connect) exec nmap -n -Pn -sT -p 1-1024 --max-retries 1 -T4 victim ;;        # full-connect port scan
  attack-os)      exec nmap -n -Pn -sS -O --osscan-guess -p 22,80,443,3389 victim ;;  # OS fingerprinting probes
  benign)
    for i in 1 2 3 4 5; do
      wget -q -O /dev/null http://victim/ || true
      sleep 1
    done
    echo "benign: 5 HTTP GETs done" ;;
  *) echo "unknown MODE: $MODE" >&2; exit 2 ;;
esac
