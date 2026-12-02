#!/bin/sh
# MODE=attack: nmap OS detection (-O) of the victim (port 80 open, 22/443/8080 closed). MODE=benign: 5 HTTP GETs.
sleep 2
case "$MODE" in
  attack) nmap -O -Pn -n -p 22,80,443,8080 victim ;;
  benign) for i in 1 2 3 4 5; do wget -q -O /dev/null http://victim/ && echo "GET $i ok"; sleep 0.5; done ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac

