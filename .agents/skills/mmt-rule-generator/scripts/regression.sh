#!/usr/bin/env bash
# Run every check/pcap/<name>.pcap through `make _check.<name>` and list failing names.
#
# The harness compares ALL alerts of ALL compiled rules with check/expect/<name>.csv, so a new
# rule that fires on an existing pcap makes that test fail until its alerts are registered
# (scripts/add_check.sh) or the rule is fixed. For each failure this script prints the rule ids
# whose alert lines differ, so you can tell new-rule hits from other breakage.
#
# Before running, every rules/*.xml whose .so is missing or older than the .xml is compiled
# (otherwise a new rule would silently not take part in the run).
# `make check` itself is not used: it relinks compile_rule and can delete it.
#
# Usage: regression.sh [--out FILE]   (writes "name ids..." of failing tests, one per line)
# Compare a baseline run (before adding the rule) with a run after it: only NEW names are regressions.
# Exit: 0 no failures, 2 at least one failure, 1 environment error.
set -u
OUT=""
case "${1:-}" in
  "") ;;
  --out) [ -n "${2:-}" ] || { echo "Error: --out needs a file path, e.g. --out \"\$WORK/regression-baseline.txt\"" >&2; exit 1; }; OUT="$2";;
  -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
  *) echo "Error: unknown option '$1'. Usage: $0 [--out FILE]" >&2; exit 1;;
esac
REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
cd "$REPO" || { echo "Error: cannot cd to $REPO; set MMT_SEC_REPO to the mmt-security checkout." >&2; exit 1; }
export LD_LIBRARY_PATH="${MMT_DPI_DIR:-/opt/mmt/dpi}/lib:${LD_LIBRARY_PATH:-}"
for b in compile_rule mmt_sec_standalone; do
  [ -x "./$b" ] || { echo "Error: ./$b missing in $REPO. See SKILL.md Step 0 to build it." >&2; exit 1; }
done
built=0
for x in rules/*.xml; do
  so="${x%.xml}.so"
  if [ ! -f "$so" ] || [ "$x" -nt "$so" ]; then
    ./compile_rule "$so" "$x" > /tmp/regression-compile.$$ 2>&1
    [ -f "$so" ] || { echo "Error: compiling $x failed:" >&2; tail -5 /tmp/regression-compile.$$ >&2; rm -f /tmp/regression-compile.$$; exit 1; }
    built=$((built+1))
  fi
done
rm -f /tmp/regression-compile.$$
echo "-- compiled $built stale/missing rule(s)"
FAILS=()
total=0
for p in check/pcap/*.pcap; do
  n="$(basename "$p" .pcap)"; total=$((total+1))
  [ -f "check/expect/$n.csv" ] || { echo "SKIP $n (no check/expect/$n.csv)"; continue; }
  out="$(make -s "_check.$n" 2>&1)"; rc=$?
  if [ $rc -ne 0 ] || grep -q "execution log:" <<<"$out"; then
    ids="$(diff <(cut -d, -f5- "check/expect/$n.csv") /tmp/mmt-security-result.csv 2>/dev/null \
      | grep -E '^[<>] ' | cut -c3- | cut -d, -f1 | sort -un | tr '\n' ' ')"
    FAILS+=("$n ${ids% }"); echo "FAIL $n (rule ids in diff: ${ids:-?})"
  else
    echo "OK   $n"
  fi
done
[ -n "$OUT" ] && { printf '%s\n' "${FAILS[@]}" | sed '/^$/d' > "$OUT"; }
echo "-- ${#FAILS[@]} failing of $total"
[ ${#FAILS[@]} -eq 0 ] && exit 0 || exit 2
