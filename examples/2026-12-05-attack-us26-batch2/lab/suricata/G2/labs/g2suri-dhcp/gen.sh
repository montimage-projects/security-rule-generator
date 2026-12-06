sleep 4
case "$1" in
 attack) timeout 30 python3 /opt/dhcpig/pig.py -v 10 eth0; rc=$?; [ $rc = 124 ] && exit 0; exit $rc ;;
 benign) dhclient -v -1 -sf /bin/true eth0; sleep 2; dhclient -v -r -sf /bin/true eth0; sleep 1; udhcpc -i eth0 -n -q -s /bin/true; exit 0 ;;
 *) echo "unknown mode $1"; exit 2;;
esac
