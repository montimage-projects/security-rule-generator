#!/bin/bash
# sid 1092382 alone, post-reeval: CIC-IDS2018 benign subset (fp_run.sh + fp_score.py), the 321-trace cross-fire, the 6 dataset pcaps.
# Same scripts and settings as reeval.sh (eval2); only the rules file differs (a scratch bundle holding just sid 1092382). At most 3 engine containers.
set -u
H=~/experiments/attack-us26-b2/harness
. $H/env-eval2.sh
REAL=$ATT_BUNDLE; E2=$ATT_EXP
X=~/experiments/attack-us26-b2/eval-1092382; mkdir -p $X/logs $X/bundle/evidence/replay; chmod 700 $X
cp ~/experiments/attack-us26-b2/refresh/retest-1092382/rules-tested/1092382.ntlm_fixed_server_challenge.rules $X/bundle/evidence/replay/suricata.rules
export ATT_EXP=$X ATT_BUNDLE=$X/bundle
sha256sum $X/bundle/evidence/replay/suricata.rules | sed "s#$HOME#~#" > $X/logs/rules.sha256
say(){ echo "[$(date -Is)] $*" | tee -a $X/logs/eval.log; }
PH=${PHASES:-"fp crossfire ds"}; has(){ echo " $PH " | grep -q " $1 "; }
if has fp; then
  FP_EXP=$X/fp PAR=3 bash $H/scripts-b2/fp_run.sh suricata > $X/logs/fp_run.out 2>&1; say "fp run: $(tail -1 $X/fp/logs/fp_run.log)"
  mkdir -p $X/fp/committable
  FP_EXP=$X/fp python3 -I $H/scripts-b2/fp_score.py --rulesets suricata --detection /nonexistent --out $X/fp/committable > $X/fp/score.out 2> $X/fp/score.err; say "fp_score rc=$?"
fi
if has crossfire; then
  J=$X/logs/crossfire-jobs.tsv; : > $J
  while read -r rel; do p=$REAL/lab/${rel#./}; n="b2__$(echo ${rel#./} | sed 's#/#__#g')"; printf 'suricata\t%s\t%s\n' "$n" "$p" >> $J; done < $E2/b2lab.txt
  while read -r rel; do p=$ATT_REPO/examples/2026-12-02-attack-us26/lab/${rel#./}; n="pilot__$(echo ${rel#./} | sed 's#/#__#g')"; printf 'suricata\t%s\t%s\n' "$n" "$p" >> $J; done < $E2/pilotlab.txt
  tr '\t\n' '\0\0' < $J | xargs -0 -n 3 -P 3 bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' $H/scripts > $X/logs/crossfire-run.log 2>&1
  say "crossfire jobs=$(wc -l < $J) rc!=0: $(grep -L $'^rc=0\t' $X/out/suricata/*/status | wc -l)"
  for d in $X/out/suricata/*/; do n=$(basename $d); c=$(zcat $d/alerts.tsv.gz 2>/dev/null | awk -F'\t' '$2==1092382' | wc -l); [ "$c" -gt 0 ] && echo -e "$n\t$c"; done > $X/crossfire_hits.tsv
  say "crossfire traces with 1092382 alerts: $(wc -l < $X/crossfire_hits.tsv)"
fi
if has ds; then
  mkdir -p $X/ds; ATT_EXP=$X/ds PAR=3 CAPS=$E2/captures.tsv bash $H/scripts/run_all.sh suricata > $X/logs/ds.out 2>&1
  for d in $X/ds/out/suricata/*/; do n=$(basename $d); c=$(zcat $d/alerts.tsv.gz 2>/dev/null | awk -F'\t' '$2==1092382' | wc -l); echo -e "$n\t$c\t$(grep -o 'rc=[^[:space:]]*' $d/status)"; done > $X/ds_counts.tsv
  say "ds: $(cat $X/ds_counts.tsv | tr '\n' ' ')"
fi
say ALLDONE
