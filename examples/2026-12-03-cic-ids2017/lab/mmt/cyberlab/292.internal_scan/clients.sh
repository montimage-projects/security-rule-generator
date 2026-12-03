#!/bin/sh
# The internal clients: this one container holds its own address plus 16 aliases (.100-.115 of its /24), so it answers
# for 17 hosts; services.py listens on 22, 80, 135, 139, 445 and 3389 on all of them (the other ports are closed: RST).
set -e
ip4=$(ip -4 -o addr show eth0 | awk '{print $4}' | head -1)     # e.g. 172.24.0.1/16
addr=${ip4%/*}; plen=${ip4#*/}; net24=${addr%.*}
for i in $(seq 100 115); do ip addr add "$net24.$i/$plen" dev eth0; done
ip -4 -o addr show eth0 | awk '{print "client address", $4}'
python3 /lab/services.py &
sleep 1; touch /tmp/ready
wait
