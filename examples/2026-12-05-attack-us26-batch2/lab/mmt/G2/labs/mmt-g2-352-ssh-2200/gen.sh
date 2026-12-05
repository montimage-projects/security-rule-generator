#!/bin/sh
# attack = interactive-style SSH session on port 2200 (T1571: protocol on a non-standard port); benign = the same on port 22.
set -e
host="$1"; mode="${2:-attack}"
sleep 3
case "$mode" in
  attack) P=2200 ;;
  benign) P=22 ;;
  *) echo "Error: unknown mode $mode" >&2; exit 2;;
esac
for c in 'id; uname -a' 'ls -la /etc | head -5'; do
  sshpass -p labpass ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $P labuser@$host "$c"
done
