#!/bin/bash
. ~/experiments/attack-us26-b3/bin/env.sh; S=$SRG/skills/snort-rule-generator/scripts; G=$B3/rulegen/snort-G2
mkdir -p $G/xneg; cat $G/rules/*.rules | grep -v '^#' > $G/xneg/all.rules
for p in ~/experiments/attack-us26-b2/refresh/traces/{samba-ad,forced-auth,loic}/*.pcap $B3/traces/{caldera-http,g3-faketls,g3-http-c2,g3-tls-c2,g3-xmrig-stratum,samba-ad}/*.pcap $B3/traces/http-delivery/webshell.pcap; do n=$(basename $(dirname $p))-$(basename $p .pcap); o=$G/xneg/$n; rm -rf $o; mkdir -p $o
  $S/snort.sh replay --rules $G/xneg/all.rules --pcap $p --out $o > $o/replay.log 2>&1; rc=$?; pk=$(grep -m1 -oE "[0-9]+ packets analyzed" $o/replay.log | grep -oE "^[0-9]+"); c=$(cat $o/alert_json.txt 2>/dev/null | wc -l); echo "$n exit=$rc packets=${pk:-?} alerts=$c $(grep -o '"sid" *: *[0-9]*' $o/alert_json.txt 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; done
