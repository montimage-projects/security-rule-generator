#!/usr/bin/env bash
# Extra benign look-alike traces (negative controls), captured after run_lab.sh, same -s 200 sidecar.
#  syn_nooption-benign: hping3 no-option SYNs with random seq to 23/2323 (must not match 1000010: seq != daddr)
#                       and a slow hping3 run to 80 (below the 1000007 rate)
#  syn_burst-benign:    80 kernel connects to :80 within 1 s (SYNs with options: must not match 1000007)
# Usage: run_lab_extra.sh <outdir>
set -u
OUT="$(cd "${1:?outdir}" && pwd)"; HERE="$(cd "$(dirname "$0")" && pwd)"
IMG=kitlab-suricata:1; NET=kitnet; P=192.168.77
CAPS="--cap-add NET_RAW --cap-add NET_ADMIN"
run() { docker run --rm --network $NET $CAPS -v "$HERE":/lab:ro "$@"; }
cleanup() { docker rm -f kit-cam kit-cap >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; }
cleanup
docker network create --internal --subnet $P.0/24 $NET >/dev/null
docker run -d --name kit-cam --network $NET --ip $P.10 -v "$HERE":/lab:ro $IMG sh -c '
  mkdir -p /www && printf "<html>IPCAM</html>\n" > /www/index.html && busybox httpd -p 80 -h /www &&
  exec python3 /lab/kitlab.py telnetd' >/dev/null
sleep 3
cap_start() { docker run -d --name kit-cap --network container:$2 $CAPS -v "$OUT":/out $IMG tcpdump -i eth0 -s 200 -U -w /out/$1.pcap >/dev/null; sleep 1.5; }
cap_stop() { sleep 1.5; docker stop -t 1 kit-cap >/dev/null; docker rm -f kit-cap >/dev/null 2>&1; }
D="--ip $P.5 $IMG"
cap_start syn_nooption-benign kit-cam
run $D hping3 -S -p 23 -c 200 -i u5000 -q $P.10 2>&1 | tail -1
run $D hping3 -S -p 2323 -c 20 -i u5000 -q $P.10 2>&1 | tail -1
run $D hping3 -S -p 80 -c 30 -i u100000 -q $P.10 2>&1 | tail -1
cap_stop
cap_start syn_burst-benign kit-cam
run $D python3 /lab/kitlab.py syn-burst $P.10 80 80
cap_stop
cleanup
ls -la "$OUT"/syn_*benign.pcap
