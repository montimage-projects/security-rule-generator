#!/usr/bin/env bash
# False-positive replay: every ruleset over every benign capture of the CSE-CIC-IDS2018 subset
# (evidence/fp-subset/README.md: Wednesday 14-02-2018, 204 per-host pcaps, 40.6M packets).
# Each (ruleset, pcap) job goes through run_one.sh unchanged, with ATT_EXP pointed at a separate
# work dir ($FP_EXP) whose et/, et2/ and mmt-run/ are symlinks to the attack run's, so the very
# same rules, configs and engines are used. run_one.sh streams the raw log into alerts.tsv.gz
# and deletes it (stream-aggregate-then-delete).
# Usage: fp_run.sh [ruleset...]   default: et2-max et2-default et-suricata snort suricata mmt
#   PAR=6 (one xargs pool over all jobs, so PAR is the total number of engine processes; keep <= 8)
#   FP_PCAPS=~/datasets/cic-ids2018-benign/wed-14-02/pcap  FP_EXP=$ATT_EXP/fp
#   A job whose status already says rc=0 with an alerts.tsv.gz is skipped (resume after a stop);
#   FORCE=1 replays everything. FP_ONLY=<regex> limits the run to matching capture names (smoke tests).
# Run detached: tmux new -d -s att-fp 'bash fp_run.sh'   then: python3 -I fp_score.py
set -u
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
PAR="${PAR:-6}"
FP_PCAPS="${FP_PCAPS:-$HOME/datasets/cic-ids2018-benign/wed-14-02/pcap}"
FP_EXP="${FP_EXP:-$ATT_EXP/fp}"
sets=("$@"); [ ${#sets[@]} -gt 0 ] || sets=(et2-max et2-default et-suricata snort suricata mmt)
mkdir -p "$FP_EXP/logs" "$FP_EXP/out"
for d in et et2; do [ -e "$ATT_EXP/$d" ] && ln -sfn "$(readlink -f "$ATT_EXP/$d")" "$FP_EXP/$d"; done
# b2: the MMT Docker shim bind-mounts the realpath of the cwd but runs with -w "$PWD", so mmt-run must be a
# real directory, not a symlink: copy the compiled rules (both copies are hashed below)
rm -rf "$FP_EXP/mmt-run"; mkdir -p "$FP_EXP/mmt-run/rules"; cp -p "$ATT_EXP"/mmt-run/rules/*.so "$FP_EXP/mmt-run/rules/"
# provenance: the rules each ruleset replayed (hashes only); re-checked at the end, since the
# rules are read live from the bundle and must not change during the run
rulehash() { sha256sum "$ATT_BUNDLE/evidence/replay/snort.rules" "$ATT_BUNDLE/evidence/replay/suricata.rules" \
    "$ATT_BUNDLE"/mmt-rules/*.xml "$ATT_EXP"/mmt-run/rules/*.so "$FP_EXP"/mmt-run/rules/*.so 2>&1 \
    | sed "s#$HOME#~#"; }
rulehash > "$FP_EXP/rules.sha256"
# jobs: biggest capture first, all rulesets of one capture next to each other (mixes heavy and light engines)
jobs="$FP_EXP/logs/jobs.tsv"; : > "$jobs"
ls -S "$FP_PCAPS"/*.pcap | while read -r p; do
  n=$(basename "$p" .pcap)
  [ -n "${FP_ONLY:-}" ] && ! [[ "$n" =~ $FP_ONLY ]] && continue
  for rs in "${sets[@]}"; do
    st="$FP_EXP/out/$rs/$n/status"
    if [ -z "${FORCE:-}" ] && grep -q $'^rc=0\t' "$st" 2>/dev/null && [ -s "$FP_EXP/out/$rs/$n/alerts.tsv.gz" ]; then continue; fi
    printf '%s\t%s\t%s\n' "$rs" "$n" "$p" >> "$jobs"
  done
done
echo "START $(date -Is) PAR=$PAR jobs=$(wc -l < "$jobs") ${sets[*]}" | tee -a "$FP_EXP/logs/fp_run.log"
tr '\t\n' '\0\0' < "$jobs" | ATT_EXP="$FP_EXP" xargs -0 -n 3 -P "$PAR" \
  bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' "$BIN" >> "$FP_EXP/logs/jobs.log" 2>&1
fails=$(grep -L $'^rc=0\t' "$FP_EXP"/out/*/*/status 2>/dev/null | wc -l)
drift=$(rulehash | diff - "$FP_EXP/rules.sha256" | grep -c '^[<>]')
echo "ALLDONE $(date -Is) failed_status=$fails rules_changed_during_run=$drift" | tee -a "$FP_EXP/logs/fp_run.log"
