set -e
case "$1" in
 attack) exec python3 /opt/dnschef/dnschef.py --interface 0.0.0.0 --fakeip 192.0.2.66 --fakedomains bank.example.test,login.example.test ;;
 benign) cat > /tmp/unbound.conf <<'EOF'
server:
  interface: 0.0.0.0
  access-control: 0.0.0.0/0 allow
  do-ip6: no
  username: ""
  chroot: ""
  local-zone: "example.test." static
  local-data: "bank.example.test. 3600 IN A 192.0.2.10"
  local-data: "login.example.test. 300 IN A 192.0.2.11"
EOF
   exec unbound -d -c /tmp/unbound.conf ;;
 lookalike-dnsmasq) exec dnsmasq -d -k --no-resolv --no-hosts --address=/bank.example.test/192.0.2.66 --address=/login.example.test/192.0.2.67 ;;
 *) echo "unknown mode $1"; exit 2;;
esac
