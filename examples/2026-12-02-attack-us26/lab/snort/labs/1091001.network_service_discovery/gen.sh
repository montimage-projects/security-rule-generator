#!/bin/sh
# T1046 lab generator. attack: nmap SYN scan of 1-1024, nmap version scan of open ports, rsh attempts.
# benign: HTTP requests at human pace and a few retries to one closed port. Lab hosts only.
set -u
V=victim
sleep 3
case "$MODE" in
attack)
  nmap -n -Pn -sS -T4 -p1-1024 "$V" || exit 1
  nmap -n -Pn -sV -T4 -p80,514 "$V" || exit 1
  for u in root admin oracle test; do
    timeout 10 rsh -l "$u" "$V" id; echo "rsh $u exit $?"
    sleep 1
  done ;;
benign)
  python3 - <<'EOF' || exit 1
import socket, time, urllib.request
for i in range(10):
    urllib.request.urlopen("http://victim/index.html?i=%d" % i, timeout=5).read()
    time.sleep(0.5)
for i in range(3):
    s = socket.socket()
    s.settimeout(2)
    try: s.connect(("victim", 8081))
    except OSError as e: print("closed port", e)
    s.close(); time.sleep(1)
EOF
  ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
echo done "$MODE"
