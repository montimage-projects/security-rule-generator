#!/bin/sh
# MODE attack*: the real Ares server on 8080 plus seed.py, which queues commands for each agent that says hello
# (the operator's job in the web UI). MODE benign: a plain Flask REST API on the same port and stack.
cd /srv/ares/server
case "$MODE" in
  attack*) python ares.py initdb && (python /srv/seed.py &) && exec python /srv/run_server.py ;;
  benign)  exec python /srv/benign.py ;;
  *) echo "Error: unknown MODE $MODE" >&2; exit 2 ;;
esac
