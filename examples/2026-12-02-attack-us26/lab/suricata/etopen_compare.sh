#!/bin/bash
# HOME_NET = RFC 1918 (the lab runs on Docker 172.16/12), EXTERNAL_NET = any, so ET rules with !$HOME_NET load and inbound rules still see lab traffic.
# Existing-work comparison (skill Step 6.5): replay ET Open 7.0.17 (enabled.rules, as linted for the Kitsune run) on every lab trace.
. ~/experiments/attack-us26-rulegen/suricata/work/paths.env
ET=${1:-$HOME/experiments/kitsune/et/enabled.rules}
cd $WORK; mkdir -p etopen
cp "$ET" etopen/enabled.rules
for p in $R/labs/*/out/*.pcap; do l=$(basename $(dirname $(dirname $p))); t=$(basename $p .pcap); o=etopen/$l-$t; rm -rf $o
  $S/suricata.sh replay --var HOME_NET="[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]" --var EXTERNAL_NET=any --rules etopen/enabled.rules --pcap $p --out $o >/dev/null 2>&1 || echo "replay FAIL $p"
  echo "ETOPEN $l/$t: $(python3 -c "
import json,sys,collections
c=collections.Counter()
for line in open(sys.argv[1]):
    e=json.loads(line)
    if e.get('event_type')=='alert': c[(e['alert']['signature_id'],e['alert']['signature'])]+=1
print('; '.join('%d %s x%d'%(k[0],k[1],v) for k,v in c.most_common()) or 'none')
" $o/eve.json)"
done > etopen/summary.txt 2>&1
echo done >> etopen/summary.txt
