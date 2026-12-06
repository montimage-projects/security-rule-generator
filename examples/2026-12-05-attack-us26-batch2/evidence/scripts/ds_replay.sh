#!/usr/bin/env bash
# Batch-2 rulesets over the 6 pilot dataset pcaps, pilot settings (run_all.sh lanes, score_all.sh).
. ~/experiments/attack-us26-b2/harness/env-eval.sh
H=~/experiments/attack-us26-b2/harness/scripts
PAR=2 bash $H/run_all.sh snort suricata mmt
PAR=6 bash $H/score_all.sh --rulesets snort,suricata,mmt > $ATT_EXP/logs/score_all.log 2>&1; echo "SCORE rc=$?" >> $ATT_EXP/logs/run_all.log
