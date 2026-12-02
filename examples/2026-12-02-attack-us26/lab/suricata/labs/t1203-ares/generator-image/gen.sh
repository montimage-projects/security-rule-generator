#!/bin/sh
# MODE attack: run the real Ares agent for 45 s (it polls /api/<uid>/hello every 2 s and runs what it gets).
# MODE benign: benign_client.py (python-requests REST client).
sleep 2
case "$MODE" in
  attack) cd /opt/agent && timeout 45 python agent.py; rc=$?; [ $rc -eq 124 ] && exit 0; exit $rc ;;
  benign) exec python /opt/benign_client.py ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac
