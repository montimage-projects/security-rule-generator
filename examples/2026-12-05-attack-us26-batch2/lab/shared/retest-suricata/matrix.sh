#!/usr/bin/env bash
# all batch-2 suricata rules (rules-orig/, delivery files) on every refresh trace; 3 parallel containers max
set -u
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/suricata-rule-generator/scripts
W=~/experiments/attack-us26-b2/refresh/retest-suricata
L=~/experiments/attack-us26-b2/refresh/labs
RULES=${RULES:-$W/rules-orig}; TAG=${TAG:-orig}
jobs=()
for p in $L/samba-ad/out/*.pcap $L/forced-auth/out/*.pcap $L/loic/out/*.pcap $L/benign-noise/out/*.pcap; do
  lab=$(basename $(dirname $(dirname $p))); m=$(basename $p .pcap)
  jobs+=("$lab $m $p any")
  [ $lab = benign-noise ] && jobs+=("$lab $m $p 198.51.100.160/28")
done
run1() { set -- $1; lab=$1; m=$2; p=$3; hn=$4; o=$W/matrix-$TAG/$lab/$m-hn${hn//\//_}; mkdir -p $o
  if [ "$hn" = any ]; then $S/suricata.sh replay --rules $RULES --pcap $p --out $o > $o/replay.log 2>&1
  else $S/suricata.sh replay --rules $RULES --pcap $p --out $o --var HOME_NET=$hn > $o/replay.log 2>&1; fi
  echo "$lab $m HOME_NET=$hn exit=$? $( $S/suricata.sh count --alerts $o/eve.json | tr '\n' ' ')"; }
export -f run1; export S W RULES TAG
printf '%s\n' "${jobs[@]}" | xargs -P 3 -I{} bash -c 'run1 "{}"' | sort > $W/matrix-$TAG.txt
cat $W/matrix-$TAG.txt
