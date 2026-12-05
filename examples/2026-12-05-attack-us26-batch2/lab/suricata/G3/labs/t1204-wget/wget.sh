#!/bin/sh
# T1204.001 lab client: the "user" follows a link with GNU Wget (real binary, Debian 12 package).
# attack: an inert PE stand-in on TCP 80 and an inert ELF stand-in on TCP 8080.
# benign: a text file, an HTML page and a PDF with Wget, plus the same .exe fetched with a browser User-Agent.
host="$1"; mode="${2:-attack}"
sleep 3   # let tcpdump start
wget --version | head -1
cd /tmp || exit 1
case "$mode" in
  attack)
    wget -nv "http://$host/invoice-2026-12.exe" || exit 1
    wget -nv "http://$host:8080/dl/update" || exit 1
    ;;
  benign)
    wget -nv "http://$host/readme.txt" || exit 1
    wget -nv "http://$host/index.html" || exit 1
    wget -nv "http://$host:8080/report.pdf" || exit 1
    wget -nv -U "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36" -O browser-dl.exe "http://$host/invoice-2026-12.exe" || exit 1
    ;;
  *) echo "Error: mode '$mode' is not attack or benign." >&2; exit 2 ;;
esac
