#!/usr/bin/env bash
# The single command for the our-rules replay, run from the Mac checkout (the Mac only runs rsync and ssh;
# every replay, build and scoring step runs on lg-remote):
#   bash examples/2026-12-03-cic-ids2017/evidence/scripts/mac_run_ours.sh
# 1. push skills/, evidence/scripts/ and the rule dirs (mmt-rules, rules, rules-suricata, rulegen) to the
#    replay host's copy, deleting stale rule files there; 2. run run_ours.sh there; 3. pull evidence/ back.
set -euo pipefail
HOST="${CIC_HOST:-lg-remote}"
R="$(cd "$(dirname "$0")/../../../.." && pwd)"; B0="$R/examples/2026-12-03-cic-ids2017"
RB="experiments/cic-ids2017/repo/examples/2026-12-03-cic-ids2017"
ssh "$HOST" "mkdir -p $RB/evidence"
rsync -a --delete --exclude __pycache__ --exclude .snort-cic.sh "$R/skills/" "$HOST:experiments/cic-ids2017/repo/skills/"
rsync -a --delete --exclude __pycache__ "$B0/evidence/scripts/" "$HOST:$RB/evidence/scripts/"
for d in mmt-rules rules rules-suricata rulegen; do mkdir -p "$B0/$d"; rsync -a --delete "$B0/$d/" "$HOST:$RB/$d/"; done
ssh "$HOST" "bash $RB/evidence/scripts/run_ours.sh"
rsync -a --exclude scripts "$HOST:$RB/evidence/" "$B0/evidence/"
find "$B0/evidence" -type f -size +5M -print | sed 's/^/over 5 MB: /'
