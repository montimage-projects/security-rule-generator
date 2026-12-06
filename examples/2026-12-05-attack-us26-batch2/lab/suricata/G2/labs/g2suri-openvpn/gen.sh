sleep 4; for i in $(seq 30); do [ -f /shared/ready ] && break; sleep 1; done; sleep 1
cd /shared; V=$(getent hosts victim | awk '{print $1}')
C="--dev null --tls-client --remote $V 1194 --ca ca.crt --cert client.crt --key client.key --remote-cert-tls server --verb 3 --connect-retry-max 3 --ping 1"
case "$1" in
 attack-udp) timeout 12 openvpn $C --proto udp4 ;;
 attack-udp-tlscrypt) timeout 12 openvpn $C --proto udp4 --tls-crypt ta.key ;;
 attack-tcp) timeout 12 openvpn $C --proto tcp4-client ;;
 benign) for i in 1 2 3; do head -c 200 /dev/urandom | nc -u -w 1 $V 1194; done; printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect $V:1194 -quiet >/dev/null 2>&1; exit 0 ;;
 *) echo "unknown mode $1"; exit 2;;
esac
rc=$?; [ $rc = 124 ] && exit 0; exit $rc
