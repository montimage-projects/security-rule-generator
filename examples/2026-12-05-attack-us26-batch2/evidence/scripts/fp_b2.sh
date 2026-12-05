#!/usr/bin/env bash
# Batch-2 rulesets over the CSE-CIC-IDS2018 benign subset (pilot fp_run.sh logic, scripts-b2 copy).
. ~/experiments/attack-us26-b2/harness/env-eval.sh
PAR=6 bash ~/experiments/attack-us26-b2/harness/scripts-b2/fp_run.sh snort suricata mmt
