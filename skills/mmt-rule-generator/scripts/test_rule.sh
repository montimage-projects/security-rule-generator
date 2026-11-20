#!/usr/bin/env bash
# Compile one mmt-security rule XML in isolation and run it against pcaps.
#
# Usage:
#   test_rule.sh --rule rules/230.foo.xml --id 230 \
#                [--attack a.pcap]... [--benign b.pcap]... [--min-alerts N] [--valgrind] [--keep]
#
# Checks (each prints PASS/FAIL):
#   sanity    mmt_sec_standalone runs clean on a stock check/pcap/*.pcap with zero rules
#             loaded; a crash here is an environment fault (stale or ABI-mismatched
#             binary), never a rule bug — the script stops with exit 1
#   compile   compile_rule "-Werror" produced the .so with no ERROR_SEC/HALT_SEC/warning
#   info      rule_info lists the rule id
#   runtime   mmt_sec_standalone exits 0 on every pcap (no crash, no undefined symbol)
#   attack    every --attack pcap yields >= N alerts (default 1) with the rule id
#   benign    every --benign pcap yields 0 alerts with the rule id
# Exit: 0 all checks pass, 1 usage/environment error, 2 a check failed.
# Env: MMT_SEC_REPO (default: git top-level), MMT_DPI_DIR (default /opt/mmt/dpi).
set -u

die() { echo "Error: $*" >&2; exit 1; }

RULE="" ; ID="" ; MIN=1 ; VALGRIND=0 ; KEEP=0
ATTACKS=() ; BENIGNS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rule) RULE="$2"; shift 2;;
    --id) ID="$2"; shift 2;;
    --attack) ATTACKS+=("$2"); shift 2;;
    --benign) BENIGNS+=("$2"); shift 2;;
    --min-alerts) MIN="$2"; shift 2;;
    --valgrind) VALGRIND=1; shift;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$RULE" ] || die "missing --rule <file.xml>. Example: $0 --rule rules/230.foo.xml --id 230 --attack x.pcap"
[ -f "$RULE" ] || die "rule file not found: $RULE"
[ -n "$ID" ] || die "missing --id <property_id>; it must match property_id in $RULE"
grep -q "property_id=\"$ID\"" "$RULE" || die "property_id=\"$ID\" not found in $RULE. Pass the id written in the XML."
for p in "${ATTACKS[@]}" "${BENIGNS[@]}"; do [ -f "$p" ] || die "pcap not found: $p"; done
if [ "$VALGRIND" = 1 ] && ! command -v valgrind >/dev/null; then
  echo "NOTE valgrind  not installed: memory check UNTESTED (install with: sudo apt-get install valgrind)"; VALGRIND=0
fi

REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
export LD_LIBRARY_PATH="${MMT_DPI_DIR:-/opt/mmt/dpi}/lib:${LD_LIBRARY_PATH:-}"
for b in compile_rule mmt_sec_standalone rule_info; do
  [ -x "$REPO/$b" ] || die "$REPO/$b not built. Run 'make compile_rule standalone rule_info' in $REPO (needs MMT-DPI in ${MMT_DPI_DIR:-/opt/mmt/dpi}), or set MMT_SEC_REPO."
done
if command -v xmllint >/dev/null; then
  xmllint --noout "$RULE" 2>/tmp/xmllint.$$ || { echo "FAIL xml       not well-formed:"; cat /tmp/xmllint.$$; rm -f /tmp/xmllint.$$; exit 2; }
  rm -f /tmp/xmllint.$$
fi

RULE_ABS="$(cd "$(dirname "$RULE")" && pwd)/$(basename "$RULE")"
WORK="$(mktemp -d /tmp/mmt-rule-test.XXXXXX)"
mkdir -p "$WORK/rules" "$WORK/out"
cleanup() { [ "$KEEP" = 1 ] && echo "work dir kept: $WORK" || rm -rf "$WORK"; }
trap cleanup EXIT
FAILED=0
pass() { printf 'PASS %-9s %s\n' "$1" "$2"; }
fail() { printf 'FAIL %-9s %s\n' "$1" "$2"; FAILED=1; }

# 0. engine sanity — an ABI-mismatched or stale mmt_sec_standalone crashes on
#    every pcap (e.g. "Interrupted by signal 11" in packet_handler) and the crash
#    is then indistinguishable from a rule bug. Run the engine once, on a stock
#    pcap with zero rules loaded, before touching the rule. The binary has no
#    help mode exiting 0 (-h exits 1), so the baseline is a real pcap run; the
#    -l listing is the weaker fallback when the checkout has no stock pcap.
SANITY_PCAP="$(ls -1 "$REPO"/check/pcap/*.pcap 2>/dev/null | head -1)"
mkdir -p "$WORK/sanity/rules" "$WORK/sanity/out"
if [ -n "$SANITY_PCAP" ]; then
  ( cd "$WORK/sanity" && "$REPO/mmt_sec_standalone" -t "$SANITY_PCAP" -f "$WORK/sanity/out/" ) >"$WORK/sanity.log" 2>&1
  SANITY_RC=$?
else
  ( cd "$WORK/sanity" && "$REPO/mmt_sec_standalone" -l ) >"$WORK/sanity.log" 2>&1
  SANITY_RC=$?
fi
if [ "$SANITY_RC" -ne 0 ]; then
  echo "Error: mmt_sec_standalone crashes on baseline traffic (exit=$SANITY_RC) — environment, not the rule." >&2
  echo "       Rebuild it inside the container: 'make compile_rule rule_info standalone' in $REPO," >&2
  echo "       or use the mmt-rulegen-dev:local image." >&2
  tail -10 "$WORK/sanity.log" >&2
  exit 1
fi
if [ -n "$SANITY_PCAP" ]; then
  pass sanity "$(basename "$SANITY_PCAP") baseline run exit=0"
else
  echo "NOTE sanity    no stock check/pcap/*.pcap found: packet-path engine sanity UNTESTED (-l passed)"
fi

# 1. compile (compile_rule exits 0 even when gcc fails, so judge by output + .so)
SO="$WORK/rules/$ID.so"
( cd "$WORK" && "$REPO/compile_rule" "$SO" "$RULE_ABS" "-Werror" ) >"$WORK/compile.log" 2>&1
if [ -f "$SO" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$WORK/compile.log"; then
  pass compile "$(basename "$SO") built with -Werror"
else
  fail compile "see log below"; sed -n '1,40p' "$WORK/compile.log" | grep -vE '^\s+[0-9]+\. /' ; exit 2
fi

# 1b. lint the generated C: an unparenthesised mixed expression such as
#     (a == 2 || b == 18 && c > 0) compiles silently into `a > 2 > b > 18 ...`
( cd "$WORK" && "$REPO/compile_rule" "$WORK/gen.c" "$RULE_ABS" -c ) >/dev/null 2>&1
BAD="$(grep -nE '^\s*return \(' "$WORK/gen.c" 2>/dev/null | awk '{
  line=$0; n=split(line, seg, /&&|\|\|/); bad=0
  for (i=1;i<=n;i++){ s=seg[i]; c=gsub(/==|!=|<=|>=|[^-]>|</, "&", s); if (c>1) bad=1 }
  if (bad) print line }')"
if [ -n "$BAD" ]; then
  fail lint "generated C chains comparisons (missing parentheses in boolean_expression):"
  echo "$BAD" | head -5 | sed 's/^/     /'
  echo "     fix: wrap every comparison in its own parentheses, e.g. ((a == 2)||((b == 18)&amp;&amp;(c &gt; 0)))"
  exit 2
else
  pass lint "generated C has no chained comparisons"
fi

# 2. rule_info
( cd "$WORK" && "$REPO/rule_info" "$SO" ) >"$WORK/info.log" 2>&1
if grep -q "Rule id: $ID\$" "$WORK/info.log"; then
  pass info "$(grep -m1 -A5 "Rule id: $ID\$" "$WORK/info.log" | grep "variables  " | sed 's/^\s*- //')"
else
  fail info "rule_info does not list id $ID"; cat "$WORK/info.log"
fi

# 3-5. runtime per pcap
run_pcap() { # $1 pcap -> prints alert count for $ID; sets RUN_RC
  local pcap="$1" out
  out="$WORK/out/$(basename "$1" .pcap)"
  rm -rf "$out"; mkdir -p "$out"
  local vg=""; [ "$VALGRIND" = 1 ] && vg="valgrind --error-exitcode=99 --leak-check=no -q"
  ( cd "$WORK" && $vg "$REPO/mmt_sec_standalone" -t "$pcap" -f "$out/" ) >"$out.log" 2>&1
  RUN_RC=$?
  cat "$out"/mmt-security*.csv 2>/dev/null | awk -F, -v id="$ID" '$5==id' > "$out.alerts"
  ALERTS=$(wc -l < "$out.alerts")
}
for p in "${ATTACKS[@]}"; do
  P_ABS="$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
  run_pcap "$P_ABS"
  if [ "$RUN_RC" != 0 ]; then fail runtime "$(basename "$p") exit=$RUN_RC"; tail -15 "$WORK/out/$(basename "$p" .pcap).log"; continue; fi
  pass runtime "$(basename "$p") exit=0"
  if [ "$ALERTS" -ge "$MIN" ]; then pass attack "$(basename "$p"): $ALERTS alert(s) for rule $ID (need >= $MIN)"
  else fail attack "$(basename "$p"): $ALERTS alert(s) for rule $ID (need >= $MIN)"; fi
  head -n 2 "$WORK/out/$(basename "$p" .pcap).alerts" | cut -c1-400 | sed 's/^/     sample: /'
done
for p in "${BENIGNS[@]}"; do
  P_ABS="$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
  run_pcap "$P_ABS"
  if [ "$RUN_RC" != 0 ]; then fail runtime "$(basename "$p") exit=$RUN_RC"; tail -15 "$WORK/out/$(basename "$p" .pcap).log"; continue; fi
  pass runtime "$(basename "$p") exit=0"
  if [ "$ALERTS" -eq 0 ]; then pass benign "$(basename "$p"): 0 alerts"
  else fail benign "$(basename "$p"): $ALERTS false-positive alert(s)"; head -n 2 "$WORK/out/$(basename "$p" .pcap).alerts" | cut -c1-400 | sed 's/^/     sample: /'; fi
done
[ ${#ATTACKS[@]} -eq 0 ] && echo "NOTE attack    no --attack pcap given: detection is UNTESTED"
[ ${#BENIGNS[@]} -eq 0 ] && echo "NOTE benign    no --benign pcap given: false positives are UNTESTED"
[ "$FAILED" = 0 ] && { echo "RESULT PASS"; exit 0; } || { echo "RESULT FAIL"; exit 2; }
