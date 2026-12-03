#!/usr/bin/env bash
# Score every replayed ruleset (in parallel) and merge into $CIC_EXP/{scores,per_attack,noisy_sids}.csv.
# Usage: score_all.sh [ruleset...]   default: every $CIC_EXP/out/<rs>/thursday with a status file,
#        except the synthetic validation runs (oracle-*, null; see validate_scorer.py)
set -euo pipefail
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
sets=("$@")
if [ ${#sets[@]} -eq 0 ]; then
  for d in "$CIC_EXP"/out/*/thursday/status; do r=$(basename "$(dirname "$(dirname "$d")")")
    case "$r" in oracle-*|null) ;; *) sets+=("$r");; esac; done
fi
printf '%s\n' "${sets[@]}" | xargs -P "${PAR:-4}" -I@ python3 -I "$BIN/score.py" @ > "$CIC_EXP/logs/score_all.log" 2>&1
merge() { first=1; for r in "${sets[@]}"; do f="$CIC_EXP/score-parts/$r.$1.csv"; [ -s "$f" ] || continue
  if [ $first = 1 ]; then cat "$f"; first=0; else tail -n +2 "$f"; fi; done > "$CIC_EXP/$2"; }
merge scores scores.csv; merge per_attack per_attack.csv; merge noisy noisy_sids.csv
wc -l "$CIC_EXP"/{scores,per_attack,noisy_sids}.csv
