#!/usr/bin/env bash
# Lint every rule file and the combined file, then replay kitsune.rules on every crafted pcap.
set -u
S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/snort-rule-generator/scripts
W=~/experiments/kitsune/lab-snort
cd $W
$S/snort.sh info
for f in rules/*.rules; do printf '%s ' "$f"; $S/snort.sh lint --rules "$f" --log "lint-$(basename $f).log" >/dev/null 2>&1 && echo LINT-OK || { echo LINT-FAIL; tail -5 "lint-$(basename $f).log"; }; done
grep -h -i 'fast pattern' lint-*.log | sort -u | head
rm -rf replay; mkdir -p replay
for p in lab/out/*.pcap; do
  n=$(basename $p .pcap)
  $S/snort.sh replay --rules rules/kitsune.rules --pcap $p --out replay/$n >/dev/null 2>&1 || echo "REPLAY-FAIL $n"
  echo "== $n $(grep -m1 -o 'analyzed: *[0-9]*' replay/$n/snort.log | tr -s ' ') discards=$(grep -m1 -o 'discards: *[0-9]*' replay/$n/snort.log | grep -o '[0-9]*$')"
  $S/snort.sh count --alerts replay/$n/alert_json.txt
done
