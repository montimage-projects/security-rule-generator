#!/bin/sh
# MODE=attack: LOIC HTTP flooder emulator, 10 threads, speed slider 20 (Thread.Sleep 21 ms), 1.5 s, GET / with LOIC headers, new connection per request.
# MODE=benign: 6 browser-like page loads (31 requests each over 6 keep-alive connections, 0.8 s apart) and one 300 KB upload.
sleep 2
case "$MODE" in
  attack) python /lab/loic_emu.py victim http 1.5 --threads 10 --delay 20 ;;
  benign) python /lab/benign_web.py victim 300 ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac
