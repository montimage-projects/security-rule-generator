#!/bin/sh
# attack = knock 7000 8000 9000 (one SYN per port), ssh to the now-open port 22, then the close sequence 9000 8000 7000.
# benign = HTTP clients on 8080 and one ssh attempt to the filtered port 22 that times out (SYN retransmissions).
host="$1"; mode="${2:-attack}"
sleep 4
case "$mode" in
  attack)
    knock -v "$host" 7000 8000 9000
    sleep 1
    sshpass -p labpass ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 labuser@"$host" 'id; hostname' || exit 1
    knock -v "$host" 9000 8000 7000
    ;;
  benign)
    for i in 1 2 3 4 5; do curl -s -o /dev/null http://$host:8080/; sleep 0.5; done
    ssh -o ConnectTimeout=4 -o BatchMode=yes labuser@"$host" true || true
    curl -s -o /dev/null http://$host:8080/index.html
    ;;
  *) echo "Error: unknown mode $mode" >&2; exit 2;;
esac
