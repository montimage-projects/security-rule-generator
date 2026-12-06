#!/bin/bash
set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=/home/montimage/experiments/attack-us26-b2/refresh/retest-snort
S=$SRG/skills/snort-rule-generator/scripts
L=~/experiments/attack-us26-b2/refresh/labs
cat $W/${RULESDIR:-rules-orig}/*.rules > $W/all.rules
OUT=$W/${MOUT:-matrix}
run(){ lab=$1; m=$2; d=$OUT/$lab-$m; mkdir -p $d; $S/snort.sh replay --rules $W/all.rules --pcap $L/$lab/out/$m.pcap --out $d --checksum none > $d/replay.log 2>&1; echo "$lab/$m rc=$? $(tail -1 $d/replay.log)"; }
jobs=()
for m in dcsync dcsync-nopriv psexec qwinsta trust-discovery share-removal benign; do jobs+=("samba-ad $m"); done
for m in fixed-challenge fixed-challenge-smb1 random-challenge benign; do jobs+=("forced-auth $m"); done
for m in tcp udp http benign; do jobs+=("loic $m"); done
for m in win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan tls-retry-reset-nat; do jobs+=("benign-noise $m"); done
n=0
for j in "${jobs[@]}"; do run $j & n=$((n+1)); if [ $((n%3)) = 0 ]; then wait; fi; done; wait
for d in $OUT/*/; do echo "== $(basename $d)"; $S/snort.sh count --alerts $d/alert_json.txt 2>/dev/null; done
