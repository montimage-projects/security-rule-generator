#!/usr/bin/env bash
# Cross-fire: each full batch-3 ruleset (snort, suricata, mmt) over every batch-3, batch-2 and pilot lab trace,
# through the pilot run_one.sh (checksum mode none for snort.sh/suricata.sh, their default).
set -u
. ~/experiments/attack-us26-b3r/harness/env-b3r.sh
H=~/experiments/attack-us26-b3r/harness
J=$ATT_EXP/logs/crossfire-jobs.tsv; : > $J
add(){ local tag=$1 base=$2 list=$3; while read -r rel; do p=$base/${rel#./}; n="${tag}__$(echo ${rel#./} | sed 's#/#__#g')"; for rs in snort suricata mmt; do printf '%s\t%s\t%s\n' $rs "$n" "$p" >> $J; done; done < $list; }
add b3 $ATT_BUNDLE/lab $ATT_EXP/b3lab.txt
add b2 $ATT_REPO/examples/2026-12-05-attack-us26-batch2/lab $ATT_EXP/b2lab.txt
add pilot $ATT_REPO/examples/2026-12-02-attack-us26/lab $ATT_EXP/pilotlab.txt
echo "START $(date -Is) jobs=$(wc -l < $J)" >> $ATT_EXP/logs/crossfire.log
tr '\t\n' '\0\0' < $J | xargs -0 -n 3 -P 6 bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' $H/scripts >> $ATT_EXP/logs/crossfire-run.log 2>&1
echo "ALLDONE $(date -Is)" >> $ATT_EXP/logs/crossfire.log
