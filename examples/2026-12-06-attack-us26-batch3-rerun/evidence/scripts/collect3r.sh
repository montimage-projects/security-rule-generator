#!/usr/bin/env bash
# Collect the committable aggregates of the batch-3 evaluation into $C (no pcaps, no alert tables, no addresses).
set -u
. ~/experiments/attack-us26-b3r/harness/env-b3r.sh
E=$ATT_EXP; C=$E/committable; rm -rf $C; mkdir -p $C/crossfire/load $C/fp $C/pilot-pcaps/runs $C/pilot-pcaps/mmt-msgsize262144
SN=$ATT_REPO/skills/snort-rule-generator/scripts/snort.sh; SU=$ATT_REPO/skills/suricata-rule-generator/scripts/suricata.sh
$SN lint --rules $ATT_BUNDLE/evidence/replay/snort.rules --log $C/crossfire/load/snort.lint.log > $C/crossfire/load/snort.lint.summary 2>&1
$SU lint --rules $ATT_BUNDLE/evidence/replay/suricata.rules --log $C/crossfire/load/suricata.lint.log > $C/crossfire/load/suricata.lint.summary 2>&1 || cp $E/logs/suricata.lint.log $C/crossfire/load/suricata.lint.log
for f in $E/logs/compile-*.log; do b=$(basename $f .log); echo "$b bytes=$(stat -c %s $f) warnings_errors=$(grep -cE 'warning:|error:|ERROR_SEC|HALT_SEC' $f)"; done > $C/crossfire/load/mmt_compile_summary.txt
cp $E/logs/mmt-list.log $C/crossfire/load/mmt_sec_standalone-l.log
( cd $E/mmt-run/rules && sha256sum *.so ) > $C/crossfire/load/mmt_so.sha256
for d in $E/out/mmt/*/; do n=$(basename $d); c=$(grep -c 'too big' $d/run.log 2>/dev/null); [ "${c:-0}" -gt 0 ] && echo "$n $c"; done > $C/crossfire/load/mmt_reports_dropped_lab_and_dataset.txt
cp $E/crossfire_long.tsv $E/b3lab.txt $C/crossfire/
cp $E/detection.csv $E/scores.csv $C/pilot-pcaps/
awk -F'\t' 'NR>1{print $1}' $E/captures.tsv | while read -r cap; do for rs in snort suricata mmt; do d=$E/out/$rs/$cap; [ -f $d/status ] || continue; mkdir -p $C/pilot-pcaps/runs/$rs/$cap; cp $d/status $C/pilot-pcaps/runs/$rs/$cap/; [ -f $d/counts.tsv ] && cp $d/counts.tsv $C/pilot-pcaps/runs/$rs/$cap/; done
  d=$E/fp-msg256k/out/mmt/$cap; [ -d $d ] && { mkdir -p $C/pilot-pcaps/mmt-msgsize262144/$cap; cp $d/status $C/pilot-pcaps/mmt-msgsize262144/$cap/; [ -f $d/counts_raw.tsv ] && cp $d/counts_raw.tsv $C/pilot-pcaps/mmt-msgsize262144/$cap/; }; done
cp $E/fp/committable/*.csv $C/fp/; sed "s#$HOME#~#g" $E/fp/rules.sha256 > $C/fp/rules.sha256; cp $E/fp/logs/fp_run.log $C/fp/
cp $E/fp-msg256k/committable/per_sid.csv $C/fp/mmt_msgsize262144_per_sid.csv; cp $E/fp-msg256k/committable/summary.csv $C/fp/mmt_msgsize262144_summary.csv
cat $E/fp-msg256k/logs/run.log > $C/fp/mmt_msgsize262144_run.log
cp $E/logs/eval3.log $C/eval3.log; sed -i "s#$HOME#~#g" $C/eval3.log
if grep -rEl '([0-9]{1,3}\.){3}[0-9]{1,3}' $C --exclude='*.lint.log' --exclude='*.lint.summary' --exclude='mmt_sec_standalone-l.log' --exclude='crossfire_long.tsv' --exclude='b3lab.txt'; then echo "ADDRESS-LIKE STRINGS FOUND (see list)"; fi
find $C -type f | wc -l
