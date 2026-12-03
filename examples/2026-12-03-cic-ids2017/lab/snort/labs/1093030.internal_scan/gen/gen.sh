#!/bin/sh
# CIC-IDS2017 #90 lab: the compromised host scans a LAN host (lab host only).
# attack        : nmap SYN scan 1-1024, nmap OS detection, nmap version scan + default scripts on 80/8080
# attack-connect: Metasploit auxiliary/scanner/portscan/tcp (full TCP connects) over 1-1024
# benign        : a user's browser-like page loads (6 parallel connections each), a few retries to a closed port,
#                 and a burst of 40 short API connections within 10 s
set -u
V=victim
sleep 3
case "$MODE" in
attack)
  nmap -n -Pn -sS -T4 -p1-1024 "$V" || exit 1
  nmap -n -Pn -O -T4 "$V" || exit 1
  nmap -n -Pn -sV -sC -T4 -p80,8080 "$V" || exit 1 ;;
attack-connect)
  cd /usr/src/metasploit-framework || exit 1
  ./msfconsole -q -n -x "use auxiliary/scanner/portscan/tcp; set RHOSTS $(getent hosts $V | cut -d' ' -f1); set PORTS 1-1024; set THREADS 10; run; exit" || exit 1 ;;
benign)
  python3 - <<'EOF' || exit 1
import socket, time, urllib.request, concurrent.futures as cf
def get(path, port=80):
    return urllib.request.urlopen("http://victim:%d%s" % (port, path), timeout=5).read()
for i in range(90):
    try:
        get("/"); break
    except OSError:
        time.sleep(1)
with cf.ThreadPoolExecutor(6) as ex:
    for page in range(5):
        list(ex.map(get, ["/index.html"] + ["/a%d.css" % k for k in range(1, 7)]))
        time.sleep(3)
for i in range(3):
    s = socket.socket(); s.settimeout(2)
    try: s.connect(("victim", 8443))
    except OSError as e: print("closed port", e)
    s.close(); time.sleep(1)
for i in range(40):
    get("/index.html?api=%d" % i, 8080); time.sleep(0.25)
EOF
  ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
echo done "$MODE"
