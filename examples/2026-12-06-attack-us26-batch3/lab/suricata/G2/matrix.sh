#!/bin/bash
# matrix.sh RULES OUTDIR [VAR...] : replay RULES over every G2 trace + benign-noise, print per-sid counts
. ~/experiments/attack-us26-b3/bin/env.sh
S=$SRG/skills/suricata-rule-generator/scripts
RULES=$1; OUT=$2; shift 2
T=~/experiments/attack-us26-b3/traces; BN=~/experiments/attack-us26-b2/refresh/labs/benign-noise/out
X=~/experiments/attack-us26-b3/rulegen/suricata-G2/labs
mkdir -p $OUT
for p in $T/smtp-delivery/*.pcap $T/http-delivery/*.pcap $BN/*.pcap $X/*/out/*.pcap; do
  [ -f "$p" ] || continue
  n=$(basename $(dirname $(dirname $p)))_$(basename $p .pcap); case $p in $T/*) n=$(basename $(dirname $p))_$(basename $p .pcap);; esac
  $S/suricata.sh replay --rules $RULES --pcap $p --out $OUT/$n "$@" >$OUT/$n.replay.log 2>&1 || { printf "%-45s REPLAY-FAIL\n" "$n"; continue; }
  c=$(python3 -c "
import json,collections,sys
c=collections.Counter()
try:
  for l in open('$OUT/$n/eve.json'):
    d=json.loads(l)
    if d.get('event_type')=='alert': c[d['alert']['signature_id']]+=1
except Exception as e: print('ERR',e); sys.exit()
print(' '.join(f'{k}:{v}' for k,v in sorted(c.items())) or '-')")
  printf '%-45s %s\n' "$n" "$c"
done
