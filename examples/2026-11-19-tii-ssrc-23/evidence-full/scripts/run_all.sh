#!/usr/bin/env bash
# Master: run all 32 full pcaps x 3 engines in three parallel lanes.
set -u
E="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23"
F="$E/full"
echo "START $(date -Is)" | tee "$F/logs/run_all.log"
bash "$F/bin/lane.sh" snort 4    >> "$F/logs/run_all.log" 2>&1 &
bash "$F/bin/lane.sh" suricata 2 >> "$F/logs/run_all.log" 2>&1 &
bash "$F/bin/lane.sh" mmt 4      >> "$F/logs/run_all.log" 2>&1 &
wait
echo "ALLDONE $(date -Is)" | tee -a "$F/logs/run_all.log"
