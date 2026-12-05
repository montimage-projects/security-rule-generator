#!/bin/bash
# One branch per trace (MODE = trace name without .pcap); an unknown mode fails.
set -u
host="$1"; mode="$2"
sleep 4
VIP=$(getent hosts "$host" | awk '{print $1}')
echo "victim=$VIP mode=$mode"
case "$mode" in
  attack)   # T1595.002 vulnerability scanning: nmap service detection + NSE "vuln" category against the web server
    nmap -Pn -n -sV --script vuln -p 80 --host-timeout 400s "$VIP" || exit 1 ;;
  benign)   # a browser-like client reading the site (Firefox UA), including two 404s
    UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0'
    for round in 1 2; do
      curl -s -o /dev/null -A "$UA" -H 'Accept-Language: en-US' "http://$VIP/" "http://$VIP/css/site.css" "http://$VIP/js/app.js" "http://$VIP/images/logo.png" "http://$VIP/favicon.ico"
      for p in about.html contact.html products/ products/item1.html products/item2.html robots.txt missing-page.html; do curl -s -o /dev/null -A "$UA" "http://$VIP/$p"; sleep 0.3; done
      sleep 1
    done ;;
  *) echo "Error: mode '$mode' has no branch in gen.sh" >&2; exit 2;;
esac
