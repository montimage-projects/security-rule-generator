set -e
cd /shared; rm -f *
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj /CN=lab-ca 2>/dev/null
printf 'extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' > srv.ext
printf 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' > cli.ext
for n in server client; do openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj /CN=$n 2>/dev/null; done
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 30 -extfile srv.ext 2>/dev/null
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 30 -extfile cli.ext 2>/dev/null
openvpn --genkey secret ta.key; chmod 644 *
O="--dev null --tls-server --ca ca.crt --cert server.crt --key server.key --dh none --verb 3 --port 1194 --ping 1"
touch /shared/ready
case "$1" in
 attack-udp) exec openvpn $O --proto udp4 ;;
 attack-udp-tlscrypt) exec openvpn $O --proto udp4 --tls-crypt ta.key ;;
 attack-tcp) exec openvpn $O --proto tcp4-server ;;
 benign) (while true; do nc -u -l -p 1194 >/dev/null; done) & exec openssl s_server -accept 1194 -cert server.crt -key server.key -quiet -www ;;
 *) echo "unknown mode $1"; exit 2;;
esac
