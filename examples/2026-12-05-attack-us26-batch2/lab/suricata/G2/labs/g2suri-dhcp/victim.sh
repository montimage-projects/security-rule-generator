set -e
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1); P=${IP%.*}
exec dnsmasq -d -k -p 0 -i eth0 --dhcp-authoritative --dhcp-range=$P.200,$P.230,2m --log-dhcp
