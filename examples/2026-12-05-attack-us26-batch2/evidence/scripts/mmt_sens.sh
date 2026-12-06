#!/usr/bin/env bash
# Sensitivity run (not the headline): mmt ruleset only, input.max_message_size raised 32824 -> 262144 via ./mmt-security.conf
# in the mmt-run cwd (mmt_sec_standalone reads ./mmt-security.conf first). Same run_one.sh otherwise.
. ~/experiments/attack-us26-b2/harness/env-eval.sh
S=$ATT_EXP/fp-msg256k; rm -rf $S; mkdir -p $S/mmt-run/rules $S/logs
cp -p $ATT_EXP/mmt-run/rules/*.so $S/mmt-run/rules/
docker run --rm --network none attack-us26-b2/mmt:1.2.20 cat /opt/mmt-security/mmt-security.conf | sed 's/^input.max_message_size .*/input.max_message_size 262144/' > $S/mmt-run/mmt-security.conf
grep max_message_size $S/mmt-run/mmt-security.conf
J=$S/logs/jobs.tsv; : > $J
ls -S ~/datasets/cic-ids2018-benign/wed-14-02/pcap/*.pcap | while read -r p; do printf 'mmt\t%s\t%s\n' "$(basename $p .pcap)" "$p" >> $J; done
awk -F'\t' 'NR>1{print "mmt\t"$1"\t"$2}' $ATT_EXP/captures.tsv >> $J
echo "START $(date -Is) jobs=$(wc -l < $J)" > $S/logs/run.log
tr '\t\n' '\0\0' < $J | ATT_EXP=$S xargs -0 -n 3 -P 6 bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' ~/experiments/attack-us26-b2/harness/scripts >> $S/logs/jobs.log 2>&1
echo "ALLDONE $(date -Is) fails=$(grep -L $'^rc=0\t' $S/out/*/*/status | wc -l) toobig=$(cat $S/out/mmt/*/run.log | grep -c 'too big')" >> $S/logs/run.log
