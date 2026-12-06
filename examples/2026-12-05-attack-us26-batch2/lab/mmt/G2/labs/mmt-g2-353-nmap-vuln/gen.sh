#!/bin/sh
# attack = nmap vulnerability scan: SYN scan of ports 1-1024, service/version detection (-sV) and the NSE "vuln" category.
# benign = a browser fetching the site (Firefox user agent), a missing favicon, a HEAD request.
set -e
host="$1"; mode="${2:-attack}"
sleep 2
case "$mode" in
  attack)
    nmap -V | head -1
    nmap -Pn -n -sS -sV --script vuln --script-timeout 90s -T4 -p 1-1024 "$host"
    ;;
  benign)
    UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0'
    for i in 1 2 3; do curl -s -o /dev/null -A "$UA" http://$host/; curl -s -o /dev/null -A "$UA" http://$host/favicon.ico; sleep 1; done
    curl -s -o /dev/null -A "$UA" -I http://$host/
    curl -s -o /dev/null -A "$UA" http://$host/50x.html
    ;;
  *) echo "Error: unknown mode $mode" >&2; exit 2;;
esac
