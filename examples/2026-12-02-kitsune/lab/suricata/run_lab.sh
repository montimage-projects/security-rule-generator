#!/usr/bin/env bash
# Capture the Suricata lab traces for the Kitsune rules on lg-remote (Linux + Docker).
# Isolated internal Docker network, every capture with tcpdump -s 200 (the Kitsune snaplen).
# Usage: run_lab.sh <outdir>
set -u
OUT="$(cd "${1:?outdir}" && pwd)"; HERE="$(cd "$(dirname "$0")" && pwd)"
IMG=kitlab-suricata:1; NET=kitnet; P=192.168.77
CAPS="--cap-add NET_RAW --cap-add NET_ADMIN"
run() { docker run --rm --network $NET $CAPS -v "$HERE":/lab:ro "$@"; }
cleanup() { docker rm -f kit-cam kit-cam2 kit-cap kit-att >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; }
cleanup
docker network create --internal --subnet $P.0/24 $NET >/dev/null
# Camera: busybox httpd (with a CGI), telnet login, SSDP responder, TLSv1 web server.
docker run -d --name kit-cam --network $NET --ip $P.10 -v "$HERE":/lab:ro $IMG sh -c '
  mkdir -p /www/cgi-bin/hi3510 && printf "<html>IPCAM</html>\n" > /www/index.html &&
  printf "#!/bin/sh\necho Content-Type: text/plain\necho\necho ok\n" > /www/cgi-bin/hi3510/param.cgi &&
  cp /www/cgi-bin/hi3510/param.cgi /www/cgi-bin/hi3510/ptzctrl.cgi && chmod +x /www/cgi-bin/hi3510/*.cgi &&
  busybox httpd -p 80 -h /www &&
  (python3 /lab/kitlab.py telnetd &) && (python3 /lab/kitlab.py ssdpd &) &&
  openssl req -x509 -newkey rsa:1024 -nodes -subj /CN=ipcam -keyout /tmp/k.pem -out /tmp/c.pem -days 30 2>/dev/null &&
  exec openssl s_server -quiet -client_renegotiation -accept 443 -cert /tmp/c.pem -key /tmp/k.pem -tls1 -cipher "AES256-SHA@SECLEVEL=0" -www' >/dev/null
docker run -d --name kit-cam2 --network $NET --ip $P.11 -v "$HERE":/lab:ro $IMG python3 /lab/kitlab.py ssdpd >/dev/null
sleep 3
cap_start() { # $1 trace name, $2 container whose network namespace is captured
  docker run -d --name kit-cap --network container:$2 $CAPS -v "$OUT":/out $IMG tcpdump -i eth0 -s 200 -U -w /out/$1.pcap >/dev/null; sleep 1.5; }
cap_stop() { sleep 1.5; docker stop -t 1 kit-cap >/dev/null; docker rm -f kit-cap >/dev/null 2>&1; }
A="--ip $P.66 $IMG"; D="--ip $P.5 $IMG"
echo "== os_scan";  cap_start os_scan-attack kit-cam;  run $A nmap -O -n -Pn -p 22,23,80 $P.10 | tail -4; cap_stop
cap_start os_scan-benign kit-cam; run $D python3 /lab/kitlab.py http-benign $P.10 80 20; run $D python3 /lab/kitlab.py telnet-benign $P.10; cap_stop
echo "== fuzzing";  cap_start fuzzing-attack kit-cam;  run $A python3 /lab/kitlab.py fuzz $P.10 80; cap_stop
cap_start fuzzing-benign kit-cam; run $D python3 /lab/kitlab.py http-benign $P.10 80 30; cap_stop
echo "== ssdp";     cap_start ssdp_flood-attack kit-cam; run $A python3 /lab/kitlab.py ssdp-flood $P.5 $P.10,$P.11 600; cap_stop
cap_start ssdp_flood-benign kit-cam; run $D python3 /lab/kitlab.py ssdp-benign $P.10; cap_stop
echo "== syn_dos";  cap_start syn_dos-attack kit-cam;  run $A hping3 -S -p 80 -c 3000 -i u1000 -q $P.10 2>&1 | tail -2; cap_stop
cap_start syn_dos-benign kit-cam; run $D python3 /lab/kitlab.py http-benign $P.10 80 40; cap_stop
echo "== ssl_reneg"
cap_start ssl_reneg-attack kit-cam
# THC-SSL-DOS keeps several connections and renegotiates in each (thc-ssl-dos.c:282-298): 3 clients, 25 'R' each.
run $A sh -c "for k in 1 2 3; do ( (sleep 1; for i in \$(seq 25); do echo R; sleep 0.15; done; sleep 1) | timeout 12 openssl s_client -connect $P.10:443 -tls1 -cipher 'AES256-SHA@SECLEVEL=0' 2>&1 | grep -c RENEGOTIATING ) & done; wait"
cap_stop
cap_start ssl_reneg-benign kit-cam
for k in 1 2 3 4 5; do run $D sh -c "printf 'GET / HTTP/1.0\r\n\r\n' | timeout 8 openssl s_client -connect $P.10:443 -tls1 -cipher 'AES256-SHA@SECLEVEL=0' -ign_eof >/dev/null 2>&1"; done
cap_stop
echo "== mirai";    cap_start mirai_brute-attack kit-cam; run $A python3 /lab/kitlab.py mirai-brute $P.10 12; cap_stop
cap_start mirai_brute-benign kit-cam; run $D python3 /lab/kitlab.py telnet-benign $P.10; run $D python3 /lab/kitlab.py telnet-benign $P.10; cap_stop
# The scan goes to random addresses: capture in the attacker's own namespace.
docker run -d --name kit-att --network $NET --ip $P.66 $CAPS -v "$HERE":/lab:ro $IMG sleep 120 >/dev/null; sleep 1
cap_start mirai_scan-attack kit-att; docker exec kit-att python3 /lab/kitlab.py mirai-scan $P 400; cap_stop
docker rm -f kit-att >/dev/null
# Benign for the scan rule: ordinary clients (kernel SYNs carry MSS/SACK/TS options) to 23 and 2323.
cap_start mirai_scan-benign kit-cam
for k in 1 2 3; do run $D python3 /lab/kitlab.py telnet-benign $P.10; done
run $D sh -c "for i in 1 2 3; do nc -z -w1 $P.10 2323; done"
cap_stop
cleanup
ls -la "$OUT"
