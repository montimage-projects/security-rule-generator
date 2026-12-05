#!/bin/bash
# attack modes: dnscat2 0.07 server (Ruby, Kali dnscat2-server) authoritative for updates.example.net on UDP 53
# benign mode: dnsmasq answering ordinary lookups on UDP 53
case "$1" in
  attack|attack-direct) cd /usr/share/dnscat2 && exec sh -c 'tail -f /dev/null | ruby /usr/share/dnscat2/dnscat2.rb --dns "host=0.0.0.0,port=53,domain=updates.example.net" --secret=labsecret' ;;   # /usr/bin/dnscat2-server only wraps this with sudo
  attack-plain) cd /usr/share/dnscat2 && exec sh -c 'tail -f /dev/null | ruby /usr/share/dnscat2/dnscat2.rb --dns "host=0.0.0.0,port=53,domain=updates.example.net" --security=open' ;;   # unencrypted sessions allowed
  benign) exec dnsmasq -k --user=root -p 53 --no-resolv --no-hosts --log-facility=- --address=/#/192.0.2.20 --txt-record=example.com,"v=spf1 -all" --mx-host=example.com,mail.example.com,10 --cname=www.example.org,example.org --srv-host=_ldap._tcp.corp.example,dc1.corp.example,389 ;;
  *) echo "unknown mode $1" >&2; exit 2;;
esac
