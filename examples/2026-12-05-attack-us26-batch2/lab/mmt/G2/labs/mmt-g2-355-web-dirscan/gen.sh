#!/bin/sh
# dirb = dirb with its bundled small.txt wordlist (default options); gobuster = gobuster dir mode, same wordlist, default 10 threads.
# benign = a browser session: pages, assets, two missing files.
set -e
host="$1"; mode="${2:-dirb}"
sleep 2
W=/usr/share/dirb/wordlists/small.txt
case "$mode" in
  dirb) dirb "http://$host/" "$W" -S -r ;;
  gobuster) gobuster version || true; gobuster dir -u "http://$host/" -w "$W" -q --no-error || gobuster dir -u "http://$host/" -w "$W" -q ;;
  benign)
    UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    for i in 1 2 3 4 5; do
      curl -s -o /dev/null -A "$UA" http://$host/; curl -s -o /dev/null -A "$UA" http://$host/index.html
      curl -s -o /dev/null -A "$UA" http://$host/favicon.ico; sleep 1
    done
    curl -s -o /dev/null -A "$UA" http://$host/robots.txt; curl -s -o /dev/null -A "$UA" http://$host/50x.html
    ;;
  *) echo "Error: unknown mode $mode" >&2; exit 2;;
esac
