#!/usr/bin/env bash
# Batch-2 re-evaluation with the revised rules (issue #91 refresh, 2026-12-06). Same procedure as the
# 2026-12-05 evaluation (crossfire.sh, ds_replay.sh, fp_b2.sh, mmt_sens.sh), in a new work dir eval2.
set -u
H=~/experiments/attack-us26-b2/harness
. $H/env-eval2.sh
E=$ATT_EXP; mkdir -p $E/logs; LOG=$E/logs/reeval.log
say(){ echo "[$(date -Is)] $*" | tee -a $LOG; }
PH=${PHASES:-"replay compile load crossfire ds fp sens"}
has(){ echo " $PH " | grep -q " $1 "; }
SN=$ATT_REPO/skills/snort-rule-generator/scripts/snort.sh; SU=$ATT_REPO/skills/suricata-rule-generator/scripts/suricata.sh
if has replay; then
  # same recipe as the 2026-12-05 run: rules/*.rules concatenated in C-locale glob order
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
  cp ~/experiments/attack-us26-b2/eval/b2lab.txt ~/experiments/attack-us26-b2/eval/pilotlab.txt $E/
  ( cd $ATT_BUNDLE/lab && ls ./shared/*/out/*.pcap | LC_ALL=C sort ) > $E/sharedlab.txt
  cat $E/sharedlab.txt >> $E/b2lab.txt
  say "crossfire traces: b2=$(wc -l < $E/b2lab.txt) (shared $(wc -l < $E/sharedlab.txt)) pilot=$(wc -l < $E/pilotlab.txt)"
  # make the -y -U snort.sh copy once before the lanes start (setup-notes gotcha 5)
  bash $H/scripts/run_one.sh snort warmup__none /dev/null > /dev/null 2>&1; rm -rf $E/out/snort/warmup__none
  sed "s#\. ~/experiments/attack-us26-b2/harness/env-eval.sh#. ~/experiments/attack-us26-b2/harness/env-eval2.sh#" $H/crossfire.sh > $H/crossfire2.sh
  bash $H/crossfire2.sh; say "crossfire done: $(tail -1 $E/logs/crossfire.log)"
  E=$E python3 -I $H/cf_tab2.py > $E/crossfire_long.tsv; say "cf_tab rows=$(wc -l < $E/crossfire_long.tsv) rc!=0: $(awk -F'\t' 'NR>1 && $3!=0' $E/crossfire_long.tsv | wc -l)"
fi
if has ds; then
  cp ~/experiments/attack-us26-b2/eval/captures.tsv $E/
  sed "s#\. ~/experiments/attack-us26-b2/harness/env-eval.sh#. ~/experiments/attack-us26-b2/harness/env-eval2.sh#" $H/ds_replay.sh > $H/ds_replay2.sh
  bash $H/ds_replay2.sh; say "ds done: $(tail -2 $E/logs/run_all.log | tr '\n' ' ')"
fi
if has fp; then
  sed "s#\. ~/experiments/attack-us26-b2/harness/env-eval.sh#. ~/experiments/attack-us26-b2/harness/env-eval2.sh#" $H/fp_b2.sh > $H/fp_b2_2.sh
  bash $H/fp_b2_2.sh; say "fp run: $(tail -1 $E/fp/logs/fp_run.log)"
  mkdir -p $E/fp/committable
  FP_EXP=$E/fp python3 -I $H/scripts-b2/fp_score.py --rulesets snort,suricata,mmt --detection /nonexistent --out $E/fp/committable > $E/fp/score.out 2> $E/fp/score.err; say "fp_score rc=$?"
fi
if has sens; then
  sed "s#\. ~/experiments/attack-us26-b2/harness/env-eval.sh#. ~/experiments/attack-us26-b2/harness/env-eval2.sh#" $H/mmt_sens.sh > $H/mmt_sens2.sh
  bash $H/mmt_sens2.sh; say "sens: $(tail -1 $E/fp-msg256k/logs/run.log)"
  mkdir -p $E/fp-msg256k/committable
  FP_EXP=$E/fp-msg256k python3 -I $H/scripts-b2/fp_score.py --rulesets mmt --detection /nonexistent --out $E/fp-msg256k/committable > $E/fp-msg256k/score.out 2> $E/fp-msg256k/score.err; say "sens fp_score rc=$?"
fi
say ALLDONE
