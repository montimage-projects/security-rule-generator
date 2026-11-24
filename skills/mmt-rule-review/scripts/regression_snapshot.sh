#!/usr/bin/env bash
# Snapshot the alerts of the whole rule set on every stock check pcap of the test bed.
#
# Usage:
#   regression_snapshot.sh --out <dir> [--replace <id>=<fixed.xml>] [--keep]
#
# Run it twice, once without --replace (the original rule) and once with it (the fixed rule),
# then compare the two directories with regression_diff.py.
#
#   --out      directory to write to; it must not already hold a snapshot
#   --replace  compile <fixed.xml> in place of the test bed's rule file that defines <id>
#
# Every rules/*.xml of the test bed is compiled into a private work dir (nothing is written to
# rules/ or check/), then mmt_sec_standalone runs once per check/pcap/*.pcap and the alert lines,
# normalised like the stock harness does (cut -d, -f5-, sorted), are saved as <out>/<check>.txt.
# `make check` / `make _check.*` are never called and no csv is written in the system temp dir.
# Unlike the stock harness this also records a rule that newly fires on a check whose expect file
# has no line for it.
#
# Output: "SNAP <check> <alert lines>" per check, then "RESULT SNAPSHOT <n> check(s), <m> rule(s)".
# Exit: 0 snapshot written, 1 usage/environment error (a rule that does not compile, a non-zero
#       engine exit, a missing alert file: a crash is never recorded as "no alerts").
# Env: MMT_SEC_REPO (default: git top-level), MMT_DPI_DIR (default /opt/mmt/dpi).
set -u

die() { echo "Error: $*" >&2; exit 1; }
need() { [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."; }
OUT="" ; REPLACE="" ; KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) need "$@"; OUT="$2"; shift 2;;
    --replace) need "$@"; REPLACE="$2"; shift 2;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$OUT" ] || die "missing --out <dir>, e.g. --out \"\$WORK/regression-before\""
RID="" ; RXML=""
if [ -n "$REPLACE" ]; then
  case "$REPLACE" in *=*) ;; *) die "--replace takes <id>=<fixed.xml>, e.g. --replace 1=fixed/1.ssh.xml";; esac
  RID="${REPLACE%%=*}"; RXML="${REPLACE#*=}"
  [[ "$RID" =~ ^[0-9]+$ ]] || die "--replace: '$RID' is not a rule id"
  [ -f "$RXML" ] || die "--replace: the fixed rule file was not found"
  grep -q "property_id=\"$RID\"" "$RXML" || die "--replace: property_id=\"$RID\" not found in the fixed rule file"
  RXML="$(cd "$(dirname "$RXML")" && pwd)/$(basename "$RXML")"
fi

REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
export LD_LIBRARY_PATH="${MMT_DPI_DIR:-/opt/mmt/dpi}/lib:${LD_LIBRARY_PATH:-}"
for b in compile_rule mmt_sec_standalone; do
  [ -x "$REPO/$b" ] || die "$REPO/$b not built. Run 'make compile_rule standalone' in $REPO (needs MMT-DPI in ${MMT_DPI_DIR:-/opt/mmt/dpi}), or set MMT_SEC_REPO."
done
ls "$REPO"/rules/*.xml >/dev/null 2>&1 || die "no rules/*.xml in $REPO; set MMT_SEC_REPO to the mmt-security test bed."
ls "$REPO"/check/pcap/*.pcap >/dev/null 2>&1 || die "no check/pcap/*.pcap in $REPO: nothing to replay."
mkdir -p "$OUT" || die "cannot create --out"
ls "$OUT"/*.txt >/dev/null 2>&1 && die "--out already holds a snapshot (*.txt); use a new directory so that stale checks cannot leak into the comparison"
OUT="$(cd "$OUT" && pwd)"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/mmt-regression-snapshot.XXXXXX")" || die "cannot create a temp dir"
mkdir -p "$WORK/rules" "$WORK/out"
cleanup() { [ "$KEEP" = 1 ] && echo "work dir kept: $WORK" || rm -rf "$WORK"; }
trap cleanup EXIT

# 1. the rule set, with the reviewed rule swapped when asked
REPLACED=""
if [ -n "$RID" ]; then
  REPLACED="$(grep -l "property_id=\"$RID\"" "$REPO"/rules/*.xml)"
  [ -n "$REPLACED" ] || die "--replace: no rules/*.xml of the test bed defines rule $RID; this script reviews a rule of the test bed's own set"
  [ "$(printf '%s\n' "$REPLACED" | wc -l | tr -d ' ')" = 1 ] || die "--replace: rule $RID is defined in several files of the test bed: $(printf '%s\n' "$REPLACED" | sed 's#.*/##' | tr '\n' ' ')"
  # the fixed file stands in for the whole stock file: it must keep every other rule of that file
  for other in $(grep -o 'property_id="[0-9]*"' "$REPLACED" | tr -dc '0-9\n'); do
    grep -q "property_id=\"$other\"" "$RXML" || die "--replace: $(basename "$REPLACED") also defines rule $other, which the fixed file drops; keep it in the fixed file"
  done
fi
rules=0
for x in "$REPO"/rules/*.xml; do
  src="$x"; [ "$x" = "$REPLACED" ] && src="$RXML"
  so="$WORK/rules/$(basename "$x" .xml).so"
  ( cd "$WORK" && "$REPO/compile_rule" "$so" "$src" ) >"$WORK/compile.log" 2>&1
  if [ ! -f "$so" ] || grep -qE 'ERROR_SEC|HALT_SEC' "$WORK/compile.log"; then
    echo "Error: $(basename "$x")$([ "$src" = "$RXML" ] && echo " (replaced by the fixed rule)") does not compile:" >&2
    tail -5 "$WORK/compile.log" | sed 's/^/     | /' >&2
    exit 1
  fi
  rules=$((rules+1))
done

# 2. one engine run per check
checks=0
for p in "$REPO"/check/pcap/*.pcap; do
  n="$(basename "$p" .pcap)"
  rm -rf "$WORK/out/cur"; mkdir -p "$WORK/out/cur"
  ( cd "$WORK" && "$REPO/mmt_sec_standalone" -t "$p" -f "$WORK/out/cur/" ) >"$WORK/run.log" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ] || ! ls "$WORK/out/cur"/mmt-security*.csv >/dev/null 2>&1; then
    echo "Error: engine exit=$rc on check '$n'$([ "$rc" -eq 0 ] && echo " but no alert file was written"): no snapshot. A crash is not '0 alerts'." >&2
    tail -8 "$WORK/run.log" | sed 's/^/     | /' >&2
    rm -f "$OUT"/*.txt
    exit 1
  fi
  cat "$WORK/out/cur"/mmt-security*.csv | cut -d, -f5- | LC_ALL=C sort > "$OUT/$n.txt"
  printf 'SNAP %-48s %s\n' "$n" "$(wc -l < "$OUT/$n.txt" | tr -d ' ')"
  checks=$((checks+1))
done
echo "RESULT SNAPSHOT $checks check(s), $rules rule(s)$([ -n "$RID" ] && echo ", rule $RID replaced by the fixed file")"
