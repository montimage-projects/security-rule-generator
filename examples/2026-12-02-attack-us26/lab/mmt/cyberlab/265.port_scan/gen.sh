#!/bin/sh
# MODE=attack: four real nmap scans of the victim (nginx, port 80 open), one after the other:
#   SYN scan of ports 1-1000, connect scan of the top 100 ports, UDP scan of the top 25 UDP ports,
#   version scan of port 80. Timing template T4 (nmap's "aggressive" default for fast networks).
# MODE=benign: page loads (each 1 page + 12 assets over 6 parallel connections, all to port 80)
#   and 40 UDP queries to the one closed port 53 from changing source ports (a resolver retrying).
sleep 2
case "$MODE" in
  attack)
    nmap -sS -Pn -n -T4 -p 1-1000 victim
    nmap -sT -Pn -n -T4 --top-ports 100 victim
    nmap -sU -Pn -n -T4 --top-ports 25 --max-retries 1 victim
    nmap -sV -Pn -n -T4 -p 80 victim ;;
  benign) python3 /lab/benign.py victim ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac
