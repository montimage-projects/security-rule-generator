#!/bin/bash
# attack: dnschef 0.4 (Kali) answering every A query with the attacker address 192.0.2.66 (TEST-NET stand-in)
# benign: dnsmasq answering the same names with their configured address
case "$1" in
  attack) exec dnschef --fakeip 192.0.2.66 --interface 0.0.0.0 --port 53 ;;
  benign) exec dnsmasq -k --user=root -p 53 --no-resolv --no-hosts --log-facility=- --address=/#/192.0.2.20 --txt-record=example.com,"v=spf1 -all" --mx-host=example.com,mail.example.com,10 --cname=www.example.org,example.org --srv-host=_ldap._tcp.corp.example,dc1.corp.example,389 ;;
  *) echo "unknown mode $1" >&2; exit 2;;
esac
