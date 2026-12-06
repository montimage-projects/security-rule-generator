#!/bin/bash
# --no-ping: offer at once instead of a 3 s ICMP probe per address (keeps the run inside the lab timeout).
# The network's legitimate DHCP server: dnsmasq handing out a 40-address pool on the lab subnet.
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1); P=${IP%.*}
exec dnsmasq -k --user=root --port=0 --log-facility=- --dhcp-authoritative --no-ping --dhcp-range=$P.100,$P.139,255.255.0.0,10m --dhcp-option=3,$IP --dhcp-option=6,$IP
