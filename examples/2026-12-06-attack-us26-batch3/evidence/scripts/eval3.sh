#!/usr/bin/env bash
# Batch-3 evaluation (issue #91): replay files, MMT build, load checks, cross-fire, the 6 dataset pcaps,
# FP on the CSE-CIC-IDS2018 benign subset, MMT max_message_size sensitivity. Same phases as batch 2's reeval.sh.
set -u
H=~/experiments/attack-us26-b3/harness
. $H/env-b3.sh
E=$ATT_EXP; mkdir -p $E/logs; LOG=$E/logs/eval3.log
say(){ echo "[$(date -Is)] $*" | tee -a $LOG; }
PH=${PHASES:-"replay compile load crossfire ds fp sens"}
has(){ echo " $PH " | grep -q " $1 "; }
SN=$ATT_REPO/skills/snort-rule-generator/scripts/snort.sh; SU=$ATT_REPO/skills/suricata-rule-generator/scripts/suricata.sh
if has replay; then
  mkdir -p $ATT_BUNDLE/evidence/replay
  ( cd $ATT_BUNDLE && LC_ALL=C; export LC_ALL; cat rules/*.rules > evidence/replay/snort.rules && cat rules-suricata/*.rules > evidence/replay/suricata.rules )
  sha256sum $ATT_BUNDLE/evidence/replay/*.rules | tee -a $LOG
fi
if has compile; then
  bash $H/scripts-b2/build_mmt.sh > $E/logs/build_mmt.log 2>&1; say "build_mmt rc=$? $(grep -c '^OK' $E/logs/build_mmt.log) OK $(grep -c '^FAIL' $E/logs/build_mmt.log) FAIL"
fi
if has load; then
  $SN lint --rules $ATT_BUNDLE/evidence/replay/snort.rules > $E/logs/snort.lint.log 2>&1; say "snort lint rc=$?"
  $SU lint --rules $ATT_BUNDLE/evidence/replay/suricata.rules > $E/logs/suricata.lint.log 2>&1; say "suricata lint rc=$?"
  ( cd $E/mmt-run && $MMT_SEC/mmt_sec_standalone -l ) > $E/logs/mmt-list.log 2>&1; say "mmt -l rc=$? $(grep -o 'Found [0-9]* rule' $E/logs/mmt-list.log | head -1)"
fi
if has crossfire; then
  cp ~/experiments/attack-us26-b2/eval2/b2lab.txt ~/experiments/attack-us26-b2/eval2/pilotlab.txt $E/
  ( cd $ATT_BUNDLE/lab && find . -name '*.pcap' -not -path '*/profiles/*' -not -path './shared/*/out/*' | LC_ALL=C sort ) > $E/b3lab.txt
  say "crossfire traces: b3=$(wc -l < $E/b3lab.txt) b2=$(wc -l < $E/b2lab.txt) pilot=$(wc -l < $E/pilotlab.txt)"
  bash $H/scripts/run_one.sh snort warmup__none /dev/null > /dev/null 2>&1; rm -rf $E/out/snort/warmup__none
  bash $H/crossfire3.sh; say "crossfire done: $(tail -1 $E/logs/crossfire.log)"
  E=$E python3 -I $H/cf_tab2.py > $E/crossfire_long.tsv; say "cf_tab rows=$(wc -l < $E/crossfire_long.tsv) rc!=0: $(awk -F'\t' 'NR>1 && $3!=0' $E/crossfire_long.tsv | wc -l)"
fi
if has ds; then
  cp ~/experiments/attack-us26-b2/eval2/captures.tsv $E/
  PAR=2 bash $H/scripts/run_all.sh snort suricata mmt
  PAR=6 bash $H/scripts/score_all.sh --rulesets snort,suricata,mmt > $E/logs/score_all.log 2>&1; say "ds done: score rc=$? $(tail -2 $E/logs/run_all.log | tr '\n' ' ')"
fi
if has fp; then
  PAR=6 bash $H/scripts-b2/fp_run.sh snort suricata mmt; say "fp run: $(tail -1 $E/fp/logs/fp_run.log)"
  mkdir -p $E/fp/committable
  FP_EXP=$E/fp python3 -I $H/scripts-b2/fp_score.py --rulesets snort,suricata,mmt --detection /nonexistent --out $E/fp/committable > $E/fp/score.out 2> $E/fp/score.err; say "fp_score rc=$?"
fi
if has sens; then
  S=$E/fp-msg256k; rm -rf $S; mkdir -p $S/mmt-run/rules $S/logs
  cp -p $E/mmt-run/rules/*.so $S/mmt-run/rules/
  docker run --rm --network none attack-us26-b2/mmt:1.2.20 cat /opt/mmt-security/mmt-security.conf | sed 's/^input.max_message_size .*/input.max_message_size 262144/' > $S/mmt-run/mmt-security.conf
  J=$S/logs/jobs.tsv; : > $J
  ls -S ~/datasets/cic-ids2018-benign/wed-14-02/pcap/*.pcap | while read -r p; do printf 'mmt\t%s\t%s\n' "$(basename $p .pcap)" "$p" >> $J; done
  awk -F'\t' 'NR>1{print "mmt\t"$1"\t"$2}' $E/captures.tsv >> $J
  echo "START $(date -Is) jobs=$(wc -l < $J)" > $S/logs/run.log
  tr '\t\n' '\0\0' < $J | ATT_EXP=$S xargs -0 -n 3 -P 6 bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' $H/scripts >> $S/logs/jobs.log 2>&1
  echo "ALLDONE $(date -Is) fails=$(grep -L $'^rc=0\t' $S/out/*/*/status | wc -l) toobig=$(cat $S/out/mmt/*/run.log | grep -c 'too big')" >> $S/logs/run.log
  mkdir -p $S/committable
  FP_EXP=$S python3 -I $H/scripts-b2/fp_score.py --rulesets mmt --detection /nonexistent --out $S/committable > $S/score.out 2> $S/score.err; say "sens fp_score rc=$?"
fi
say ALLDONE
