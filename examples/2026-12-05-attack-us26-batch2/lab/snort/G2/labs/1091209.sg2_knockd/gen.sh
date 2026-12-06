#!/bin/bash
# One branch per trace (MODE = trace name without .pcap); an unknown mode fails.
set -u
host="$1"; mode="$2"
sleep 4
VIP=$(getent hosts "$host" | awk '{print $1}')
echo "victim=$VIP mode=$mode"
case "$mode" in
  attack)   # T1205.001: knock open, use SSH, knock close; then the HTTPS sequence
    knock -v "$VIP" 7000 8000 9000 || exit 1; sleep 1
    nc -z -w 2 "$VIP" 22; sleep 2
    knock -v "$VIP" 9000 8000 7000 || exit 1; sleep 2
    knock -v "$VIP" 12345 54321 24680 13579 || exit 1 ;;
  benign)   # a user of the web app on 8000 (6 page loads in ~3 s), one API call to 9000, an SSH port check
    for i in 1 2 3 4 5 6; do curl -s -o /dev/null "http://$VIP:8000/"; sleep 0.5; done
    curl -s -o /dev/null "http://$VIP:9000/"; nc -z -w 2 "$VIP" 22 ;;
  *) echo "Error: mode '$mode' has no branch in gen.sh" >&2; exit 2;;
esac
