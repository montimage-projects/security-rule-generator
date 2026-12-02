#!/bin/sh
# MODE=attack: LOIC TCP flooder emulator, 10 threads, default message "U dun goofed", speed slider 5 (Thread.Sleep 6 ms), 1.5 s, against nginx port 80; a 5th-second run with random suffix is not included.
# MODE=benign: 6 browser-like page loads (31 requests each over 6 keep-alive connections, 0.8 s apart) and one 300 KB upload.
sleep 2
case "$MODE" in
  attack) python /lab/loic_emu.py victim tcp 1.5 --threads 10 --delay 5 ;;
  benign) python /lab/benign_web.py victim 300 ;;
  *) echo "Error: mode '$MODE' is not attack or benign." >&2; exit 2 ;;
esac
