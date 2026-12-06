#!/usr/bin/env bash
# Control run: the PREVIOUS (2026-12-05) suricata.rules replayed again now, Suricata only, FP subset + 6 dataset pcaps,
# to measure Suricata's run-to-run variance (detection_filter counts with 20 worker threads) separately from the rule revisions.
set -u
H=~/experiments/attack-us26-b2/harness
. $H/env-eval2.sh
CB=$ATT_EXP/ctl-bundle; rm -rf $CB; mkdir -p $CB/evidence/replay $CB/mmt-rules
cp ~/experiments/attack-us26-b2/harness/ctl-old-suricata.rules $CB/evidence/replay/suricata.rules
cp ~/experiments/attack-us26-b2/harness/ctl-old-snort.rules $CB/evidence/replay/snort.rules
sha256sum $CB/evidence/replay/*.rules
export ATT_BUNDLE=$CB
C=$ATT_EXP/ctl; rm -rf $C; mkdir -p $C/logs; ln -s $ATT_EXP/mmt-run $C/mmt-run 2>/dev/null; cp $ATT_EXP/captures.tsv $C/
ATT_EXP=$C PAR=6 bash $H/scripts/run_all.sh suricata > $C/logs/ds.log 2>&1
ATT_EXP=$C PAR=6 bash $H/scripts/score_all.sh --rulesets suricata > $C/logs/score.log 2>&1; echo "ds score rc=$?"
ATT_EXP=$C FP_EXP=$C/fp PAR=6 bash $H/scripts-b2/fp_run.sh suricata > $C/logs/fp.log 2>&1; tail -1 $C/fp/logs/fp_run.log
mkdir -p $C/fp/committable
ATT_EXP=$C FP_EXP=$C/fp python3 -I $H/scripts-b2/fp_score.py --rulesets suricata --detection /nonexistent --out $C/fp/committable > /dev/null 2> $C/fp/score.err; echo "fp score rc=$?"
echo CTLDONE
