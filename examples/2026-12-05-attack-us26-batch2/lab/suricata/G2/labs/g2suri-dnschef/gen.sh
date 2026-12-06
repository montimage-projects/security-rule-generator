set -e
sleep 4
V=$(getent hosts victim | awk '{print $1}')
case "$1" in attack|benign|lookalike-dnsmasq) ;; *) echo "unknown mode $1"; exit 2;; esac
for i in 1 2 3; do dig +tries=1 +time=2 @$V bank.example.test A; dig +tries=1 +time=2 @$V login.example.test A; sleep 0.5; done
