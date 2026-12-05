#!/usr/bin/env bash
# Cross-fire: each full batch-2 ruleset (snort, suricata, mmt) over every batch-2 and pilot lab trace,
# through the pilot run_one.sh (checksum mode none for snort.sh/suricata.sh, their default).
set -u
. ~/experiments/attack-us26-b2/harness/env-eval.sh
H=~/experiments/attack-us26-b2/harness
J=$ATT_EXP/logs/crossfire-jobs.tsv; : > $J
while read -r rel; do p=$ATT_BUNDLE/lab/${rel#./}; n="b2__$(echo ${rel#./} | sed 's#/#__#g')"; for rs in snort suricata mmt; do printf '%s\t%s\t%s\n' $rs "$n" "$p" >> $J; done; done < $ATT_EXP/b2lab.txt
while read -r rel; do p=$ATT_REPO/examples/2026-12-02-attack-us26/lab/${rel#./}; n="pilot__$(echo ${rel#./} | sed 's#/#__#g')"; for rs in snort suricata mmt; do printf '%s\t%s\t%s\n' $rs "$n" "$p" >> $J; done; done < $ATT_EXP/pilotlab.txt
echo "START $(date -Is) jobs=$(wc -l < $J)" >> $ATT_EXP/logs/crossfire.log
tr '\t\n' '\0\0' < $J | xargs -0 -n 3 -P 6 bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' $H/scripts >> $ATT_EXP/logs/crossfire-run.log 2>&1
echo "ALLDONE $(date -Is)" >> $ATT_EXP/logs/crossfire.log
