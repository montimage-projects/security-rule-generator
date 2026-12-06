. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-mmt; cd $W
T=$W/traces
ts() { docker run --rm --network none -v $T:$T:ro cyberlab/tools:local tshark -r "$@"; }
ts $T/samba-ad__dcsync.pcap -Y "dcerpc" -T fields -e frame.number -e frame.time_epoch -e tcp.srcport -e tcp.dstport -e dcerpc.pkt_type -e dcerpc.opnum -e dcerpc.auth_level 2>&1 | sed -n '30,80p'
for x in "360 samba-ad__dcsync" "367 samba-ad__trust-discovery" "369 samba-ad__psexec" "368 samba-ad__psexec"; do set -- $x
 r=$(ls rules/$1.*.xml); out=$(mmt-test-rule --rule $r --id $1 --benign traces/$2.pcap --keep 2>&1); d=$(echo "$out" | sed -n 's/work dir kept: //p'); echo "### $1 $2"; cat $d/out/$2.alerts | cut -c1-300; rm -rf $d; done
ts $T/samba-ad__trust-discovery.pcap -Y "frame.number==27" -T fields -e frame.time_epoch -e ldap.filter -e ldap.assertionValue 2>&1
