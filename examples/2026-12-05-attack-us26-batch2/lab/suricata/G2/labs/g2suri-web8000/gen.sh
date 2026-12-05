set -e
sleep 4
case "$1" in
 benign-web) for round in 1 2; do for p in 8000 9000; do curl -s -o /dev/null http://victim:$p/; for i in 1 2 3 4 5 6; do curl -s -o /dev/null http://victim:$p/a$i.js & done; wait; done; sleep 2; done ;;
 *) echo "unknown mode $1"; exit 2;;
esac
