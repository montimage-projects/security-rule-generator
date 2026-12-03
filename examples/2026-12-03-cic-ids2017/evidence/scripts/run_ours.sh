#!/usr/bin/env bash
# Replay and score our rules once the three blind writers are done: one lane per engine, plus the
# lab-vars variants of the Snort and Suricata lanes (HOME_NET=any EXTERNAL_NET=any, as in the skills' labs).
#   snort, snort-lab        Snort 3.7.3.0, $CIC_BUNDLE/rules/*.rules
#   suricata, suricata-lab  Suricata 7.0.17, $CIC_BUNDLE/rules-suricata/*.rules
#   mmt                     MMT-Security 1.2.20, $CIC_BUNDLE/mmt-rules/*.xml (build_mmt.sh)
# Refuses to start until rulegen/ holds the three writer reports (FORCE=1 overrides).
# Then rescoring of every run, collect.sh and versions.sh.
set -uo pipefail
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"; B="$CIC_BUNDLE"; mkdir -p "$CIC_EXP/logs"
n=$(ls "$B"/rulegen/*.md 2>/dev/null | wc -l)
if [ "$n" -lt 3 ] && [ "${FORCE:-}" != 1 ]; then echo "only $n of 3 rulegen/*.md reports present: writers not done (FORCE=1 to run anyway)" >&2; exit 2; fi
# every lane is scheduled: an engine with no rule files (or MMT rules that fail to compile) shows up
# as an rc=missing-rules ERROR row, not as an engine that detected nothing
lanes=(snort snort-lab suricata suricata-lab mmt)
rm -f "$CIC_EXP"/mmt-run/rules/*.so
if ls "$B"/mmt-rules/*.xml > /dev/null 2>&1; then
  bash "$BIN/build_mmt.sh" > "$CIC_EXP/logs/build_mmt.log" 2>&1 \
    || { echo "build_mmt.sh failed (logs/build_mmt.log): mmt lane will report missing-rules" >&2; tail -5 "$CIC_EXP/logs/build_mmt.log" >&2; rm -f "$CIC_EXP"/mmt-run/rules/*.so; }
fi
bash "$BIN/run_all.sh" "${lanes[@]}"
PAR=6 bash "$BIN/score_all.sh"
bash "$BIN/collect.sh"
bash "$BIN/versions.sh" > /dev/null
python3 -I - "$CIC_EXP/scores.csv" <<'PY'
import csv, sys
for r in csv.DictReader(open(sys.argv[1])):
    if r["labelset"] in ("orig", "cns"):
        print(r["ruleset"].ljust(20), r["labelset"].ljust(5), r["attribution"].ljust(13), "TPR", r["TPR"], "TNR", r["TNR"], "TP", r["TP"], "FP", r["FP"], "rc", r["rc"])
PY
