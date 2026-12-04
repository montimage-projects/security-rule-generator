#!/bin/sh
# Lab-only driver for the mirai-tag lab (security-rule-generator #96): chains the unchanged
# mirai_reimpl.py modes on one host so its traffic continues after the first detection.
#   attack: scanner SYNs, telnet brute force, a quiet tail, one ordinary login
#   benign: one ordinary login round, the same quiet tail, another ordinary login round
# Usage: host_run.sh attack|benign   (LEAD_SECONDS before the first mode, TAIL_SECONDS of quiet)
set -eu
L=/lab/mirai_reimpl.py
case "${1:-}" in
  attack|benign) ;;
  *) echo "usage: host_run.sh attack|benign" >&2; exit 2;;
esac
sleep "${LEAD_SECONDS:-3}"
if [ "$1" = attack ]; then
  python "$L" victim scan
  python "$L" victim bruteforce
else
  python "$L" victim benign
fi
sleep "${TAIL_SECONDS:-8}"
python "$L" victim benign
