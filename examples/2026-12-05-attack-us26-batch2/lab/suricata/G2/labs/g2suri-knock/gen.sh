set -e
sleep 4
case "$1" in
 attack) knock -v victim 7000 8000 9000; sleep 1; nc -z -w 3 victim 22 || true; sleep 2; knock -v victim 9000 8000 7000 ;;
 attack-delay) knock -v -d 1000 victim 7000 8000 9000; sleep 1; nc -z -w 3 victim 22 || true ;;
 benign) for p in 22 7000 22 8000 80 9000 22; do nc -z -w 2 victim $p || true; sleep 6; done ;;
 *) echo "unknown mode $1"; exit 2;;
esac
