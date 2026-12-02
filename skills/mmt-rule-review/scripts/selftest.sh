#!/usr/bin/env bash
# Self-test of this skill's scripts: prove the recall guard, the regression diff, the feedback
# validator and the leak guard behave the way the docs claim, with stub engine binaries in a
# scratch mmt-security tree. No container, no MMT install, host-safe. Run it after editing any
# script or the schema of this skill.
#
# Usage: selftest.sh [--keep]
#
# Fixture: a fake test bed holding stub compile_rule / mmt_sec_standalone / rule_info (and a stub
# `make` that only leaves a marker, to prove it is never called). The compiler stub copies the
# rule XML to the .so; the engine stub reads "stub-alerts <pcap> <id> <n>" comments from every
# ./rules/*.so and writes n alert lines of rule <id> for that pcap. "stub-crash <pcap>" makes the
# engine die on that pcap, "stub-nocompile" makes the compiler fail, "stub-warning" makes it fail
# under -Werror only; STUB_MODE=crash kills every engine run, STUB_MODE=nocsv writes no alert file.
#
# Cases (each prints "PASS case <name>" when the command gives the expected exit code and lines):
#   t1-*      recall_guard.sh: clean fix -> COMPLETE; lost trace, fewer alerts, missed expected
#             count, an accepted count below the original's (ALERTS_REDUCED), moved threshold
#             without boundary trace (--fix-class threshold or --moves-threshold), no attack
#             trace, original at 0 without an expectation, remaining false positive, new false
#             positive, alert on a --silent trace, known evasion, --evasion-attack trace ->
#             PARTIAL with the numbers; --report-type reproduction (FP_NOT_REPRODUCED,
#             FN_NOT_REPRODUCED); missing --fix-class or --report-type, engine crash, missing
#             alert file, rule that does not compile, valgrind error, usage errors -> exit 1
#             and no verdict; the GUARD recall_guard 2 first line; --valgrind proved by a PASS
#             line (stub valgrind) or a NOTE when it is not installed; labels only, never a path
#   snap-*    regression_snapshot.sh: per-check files, --replace, crash, stale --out, test bed
#             left untouched, `make` never called
#   t2-*      regression_diff.py: other rule changed or newly firing -> FAIL; reviewed rule lost
#             on an attack check -> PARTIAL; unclassed check -> FAIL; removed false positives;
#             a benign class on the reviewed rule's own check -> CLASS_CONFLICT
#   fb-*      validate_feedback.py: both shipped examples, one report per type, every rejection
#             (unknown type, missing id, traversal, outside root, symlink, XML mismatch, schema
#             keyword outside the subset), warnings
#   ft-*      validate_feedback.py --from-text: the one-sentence request and its ambiguous forms
#   bundle-*  check_bundle.sh: every shape hit, a clean directory, the skill directory itself,
#             --deny-file hits and a clean run
#   review-*  check_bundle.sh consistency: a stale guard output, a FAIL or missing verdict, a
#             status better than the saved verdicts, a report-type mismatch, the WONT_FIX
#             shape, a conservative PARTIAL -> RESULT INCONSISTENT or CLEAN
#   deps-copies, syntax-*   cyberlab_deps.sh identical to its sibling copies; scripts parse
#   as-*            check_attack_signal.py: a complete report and rule pass; a missing **Signal.**,
#                   a Detection source with no URL or "none found", a rule without its comment and a
#                   subsection that does not name the rule fail (exit 2); no arguments -> exit 1
#                   the shipped templates left unfilled, an empty key, "--" in an XML comment, an Attack
#                   source without a URL and an explanation without **Evasions.** also fail; a report
#                   with one subsection per rule passes; References (#51): ids with their URLs and
#                   "none found" pass, a missing **References.** or CVE line, a malformed id (report or
#                   rule), a rule without its References line, a rule id the report lacks and the
#                   References templates (final-report.md, attack-signal.md) left unfilled fail;
#                   CAPEC (#87): an optional CAPEC line and part pass, a malformed CAPEC id (report or
#                   rule) and a CAPEC id the report lacks fail, a CVE part naming CAPEC is no CAPEC part;
#                   a CAPEC id with no CAPEC keyword is checked too, "; CAPEC catalog" opens no part
#   fi-capec-*      fetch_intel.py --capec on an offline CAPEC STIX fixture (#71, #87): mapped
#                   patterns with id/name/URL, a fetch failure exits 3, a CAPEC id exits 1,
#                   --bundle reads a local copy
#   fi-cve-*        fetch_intel.py <CVE-id> --capec (#87): the CAPEC patterns linked to the CVE's CWE
#                   ids, citing the CVE record and the bundle; no CWE (NVD-CWE-noinfo) or no link ->
#                   "CAPEC: none"; every CVE source failing exits 3; --bundle reads a local copy;
#                   fi-help: --help exits 0
# Exit: 0 every case as expected (RESULT PASS), 2 a case failed, 1 usage/environment error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
A="$S/../assets"
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
command -v python3 >/dev/null || die "python3 not found; validate_feedback.py and regression_diff.py need it"

T="$(mktemp -d "${TMPDIR:-/tmp}/mmt-review-selftest.XXXXXX")" || die "cannot create a temp dir"
T="$(cd "$T" && pwd -P)"   # canonical: the path-confinement cases compare resolved paths
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $T" || rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/pcaps" "$T/rules"

# --- stubs ------------------------------------------------------------------------------------
cat > "$T/bin/engine-stub" <<'EOF'
#!/usr/bin/env bash
[ "${STUB_MODE:-}" = "crash" ] && { echo "Interrupted by signal 11" >&2; exit 139; }
out=""; pcap=""
while [ $# -gt 0 ]; do
  case "$1" in
    -t) pcap="$2"; shift 2;; -f) out="$2"; shift 2;;
    -l) echo "Found 0 rule."; exit 0;;
    *) shift;;
  esac
done
name="$(basename "$pcap")"
echo "INFO_SEC: Analyzing pcap file $pcap"
for so in ./rules/*.so; do
  [ -e "$so" ] || continue
  grep -q "stub-crash $name" "$so" && { echo "Interrupted by signal 11" >&2; exit 139; }
done
[ "${STUB_MODE:-}" = "nocsv" ] && exit 0
mkdir -p "$out"
for so in ./rules/*.so; do
  [ -e "$so" ] || continue
  grep -o "stub-alerts $name [0-9]* [0-9]*" "$so" | while read -r _ _ id n; do
    k=0
    while [ "$k" -lt "$n" ]; do k=$((k+1)); echo "1,2,3,4,$id,\"detected\",\"alert $k of rule $id\""; done
  done
done > "$out/mmt-security-stub.csv"
exit 0
EOF
cat > "$T/bin/compiler-stub" <<'EOF'
#!/bin/sh
grep -q 'stub-nocompile' "$2" && { echo "ERROR_SEC: cannot parse the rule"; exit 0; }
[ "${3:-}" = "-Werror" ] && grep -q 'stub-warning' "$2" && { echo "rule.c:3: warning: unused variable"; exit 0; }
cp "$2" "$1"
exit 0
EOF
cat > "$T/bin/info-stub" <<'EOF'
#!/bin/sh
grep -o 'property_id="[0-9]*"' "$1" | tr -dc '0-9\n' | sed 's/^/Rule id: /'
exit 0
EOF
cat > "$T/bin/make" <<EOF
#!/bin/sh
echo called > "$T/make-called"
exit 0
EOF
chmod +x "$T/bin/"*
new_bed() { # $1 dir: an empty fake test bed with the three stub binaries
  mkdir -p "$1/rules" "$1/check/pcap" "$1/check/expect"
  ln -s "$T/bin/engine-stub" "$1/mmt_sec_standalone"; ln -s "$T/bin/compiler-stub" "$1/compile_rule"; ln -s "$T/bin/info-stub" "$1/rule_info"
}
mkrule() { # $1 file, $2 id, $3... stub directives
  local f="$1" id="$2" d; shift 2
  {
    echo '<beginning>'
    for d in "$@"; do echo "<!-- $d -->"; done
    echo "<property value=\"THEN\" delay_units=\"s\" delay_min=\"0\" delay_max=\"0\" property_id=\"$id\" type_property=\"ATTACK\" description=\"selftest rule $id\">"
    echo '    <event value="COMPUTE" event_id="1" description="t" boolean_expression="(ip.src != ip.dst)"/>'
    echo '</property>'
    echo '</beginning>'
  } > "$f"
}

FAILS=0; LIMIT=0
# guard SECS CMD...: run CMD; with SECS > 0, kill it after SECS seconds (exit 143). bash 3.2-safe.
guard() {
  local secs="$1" pid w rc; shift
  [ "$secs" -gt 0 ] || { "$@"; return; }
  "$@" & pid=$!
  ( sleep "$secs"; kill -TERM "$pid" ) >/dev/null 2>&1 & w=$!
  wait "$pid"; rc=$?
  kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
  return "$rc"
}
# run_case NAME EXPECTED_EXIT REGEX... -- CMD ARGS...   (output in $T/NAME.out; $LIMIT = watchdog secs)
run_case() {
  local name="$1" want="$2" res=() rc re miss=""; shift 2
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do res+=("$1"); shift; done
  shift
  guard "$LIMIT" "$@" > "$T/$name.out" 2>&1; rc=$?
  for re in ${res[@]+"${res[@]}"}; do grep -qE -- "$re" "$T/$name.out" || miss="$miss [$re]"; done
  if [ "$rc" = "$want" ] && [ -z "$miss" ]; then
    printf 'PASS case %-22s exit %s; %s\n' "$name" "$rc" "$(grep -E -- "${res[0]}" "$T/$name.out" | head -1)"
  else
    printf 'FAIL case %-22s exit %s (want %s); missing line(s):%s\n' "$name" "$rc" "$want" "${miss:- none}"
    sed 's/^/     | /' "$T/$name.out" | tail -15
    FAILS=$((FAILS + 1))
  fi
}
# absent NAME REGEX: PASS when $T/NAME.out holds no match (companion of run_case).
absent() {
  if grep -qE -- "$2" "$T/$1.out"; then
    printf 'FAIL case %-22s unwanted line: %s\n' "$1" "$(grep -E -- "$2" "$T/$1.out" | head -1)"; FAILS=$((FAILS + 1))
  else
    printf 'PASS case %-22s no line matching %s\n' "$1" "$2"
  fi
}

# --- T1: recall_guard.sh -----------------------------------------------------------------------
R="$T/bed"; new_bed "$R"; : > "$R/check/pcap/0.base.pcap"
for p in attack slow benign quiet lookups; do : > "$T/pcaps/$p.pcap"; done
P="$T/pcaps"; X="$T/rules"
# the original: 5 alerts on the attack, 2 on the slow attack, 3 false alerts, 4 of 10 lookups.
# The rule-10 lines prove the count is by rule id column, not by line.
ORIG_D=("stub-alerts attack.pcap 1 5" "stub-alerts attack.pcap 10 7" "stub-alerts slow.pcap 1 2" "stub-alerts benign.pcap 1 3" "stub-alerts lookups.pcap 1 4")
mkrule "$X/orig.xml" 1 "${ORIG_D[@]}"
mkrule "$X/clean.xml" 1 "stub-alerts attack.pcap 1 5" "stub-alerts attack.pcap 10 7" "stub-alerts slow.pcap 1 2" "stub-alerts lookups.pcap 1 10"
mkrule "$X/lost.xml" 1 "stub-alerts lookups.pcap 1 4"
mkrule "$X/fewer.xml" 1 "stub-alerts attack.pcap 1 3"
mkrule "$X/onealert.xml" 1 "stub-alerts attack.pcap 1 1"
mkrule "$X/fnshort.xml" 1 "stub-alerts lookups.pcap 1 6"
mkrule "$X/thr.xml" 1 "stub-alerts attack.pcap 1 5"
mkrule "$X/fp.xml" 1 "stub-alerts attack.pcap 1 5" "stub-alerts benign.pcap 1 3"
mkrule "$X/newfp.xml" 1 "stub-alerts attack.pcap 1 5" "stub-alerts quiet.pcap 1 2"
mkrule "$X/crash.xml" 1 "stub-crash attack.pcap"
mkrule "$X/orig-bad.xml" 1 "stub-nocompile"
mkrule "$X/orig-warn.xml" 1 "stub-warning" "${ORIG_D[@]}"
mkrule "$X/fixed-warn.xml" 1 "stub-warning" "stub-alerts attack.pcap 1 5"
G=(env "MMT_SEC_REPO=$R" "$S/recall_guard.sh" --id 1 --report-type false_positive)
ATK=(--attack "guessing=$P/attack.pcap"); BEN=(--benign "four-logins=$P/benign.pcap")

run_case t1-clean 0 '^VERDICT COMPLETE$' '^TRACE guessing +attack +5 +5$' '^TRACE four-logins +benign +3 +0$' '^PASS recall +guessing: 5 -> 5 ' '^PASS benign +four-logins: 3 -> 0 ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-clean "$T"
absent t1-clean 'attack\.pcap|benign\.pcap'
run_case t1-lost 2 '^VERDICT PARTIAL \(RECALL_LOSS\)$' '^TRACE guessing +attack +5 +0$' '^FAIL recall +guessing: 5 -> 0 alert' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/lost.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
run_case t1-fewer 2 '^VERDICT PARTIAL \(RECALL_LOSS\)$' '^FAIL recall +guessing: 5 -> 3 alert' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/fewer.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
run_case t1-fewer-accepted 2 '^VERDICT PARTIAL \(ALERTS_REDUCED\)$' '^NOTE expect +guessing: >= 3 alert\(s\) expected; reason given: one alert per source$' '^PASS recall +guessing: 5 -> 3 ' '^FAIL expect +guessing: the expected count 3 accepts fewer alerts than the original' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/fewer.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --expect-attack guessing=3 --reason "one alert per source"
run_case t1-alerts-reduced-one 2 '^VERDICT PARTIAL \(ALERTS_REDUCED\)$' '^PASS recall +guessing: 5 -> 1 alert\(s\), expected >= 1' '^FAIL expect +guessing: .* accepts fewer alerts than the original' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/onealert.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --expect-attack guessing=1 --reason "one alert per source suffices"
FN=(--report-type false_negative --attack "lookups=$P/lookups.pcap" --expect-attack lookups=10 --reason "ten lookups in the trace")
run_case t1-fn-missed 2 '^VERDICT PARTIAL \(EXPECT_NOT_MET\)$' '^FAIL recall +lookups: 4 -> 6 alert\(s\), expected >= 10 ' 'reason given: ten lookups in the trace' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/fnshort.xml" --fix-class logic "${FN[@]}" "${BEN[@]}"
run_case t1-fn-met 0 '^VERDICT COMPLETE$' '^PASS recall +lookups: 4 -> 10 ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${FN[@]}" "${BEN[@]}"
# an --expect-attack count at (not above) the original's does not reproduce a false_negative report
run_case t1-fn-equal 2 '^VERDICT PARTIAL \(FN_NOT_REPRODUCED\)$' '^FAIL report-type +false_negative report: no attack trace has an --expect-attack above the original' -- "${G[@]}" --report-type false_negative --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic --attack "lookups=$P/lookups.pcap" --expect-attack lookups=4 --reason "the four the original sees" "${BEN[@]}"
# an --expect-attack count at the original's count is met, not reduced: no ALERTS_REDUCED
run_case t1-expect-equal 0 '^VERDICT COMPLETE$' '^PASS recall +guessing: 5 -> 5 ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --expect-attack guessing=5 --reason "same five as the original"
absent t1-expect-equal 'ALERTS_REDUCED'
run_case t1-threshold-nobound 2 '^VERDICT PARTIAL \(THRESHOLD_UNBOUNDED\)$' '^FAIL threshold ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class threshold "${ATK[@]}" "${BEN[@]}"
run_case t1-threshold-bound 0 '^VERDICT COMPLETE$' '^TRACE slow +boundary +2 +2$' '^PASS threshold .* slow ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class threshold "${ATK[@]}" "${BEN[@]}" --boundary-attack "slow=$P/slow.pcap"
run_case t1-threshold-lost 2 '^VERDICT PARTIAL \(RECALL_LOSS, THRESHOLD_UNBOUNDED\)$' '^FAIL recall +slow: 2 -> 0 ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/thr.xml" --fix-class threshold "${ATK[@]}" "${BEN[@]}" --boundary-attack "slow=$P/slow.pcap"
run_case t1-noattack 2 '^VERDICT PARTIAL \(RECALL_UNTESTED\)$' '^FAIL recall +no --attack trace given' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${BEN[@]}"
run_case t1-before0 2 '^VERDICT PARTIAL \(RECALL_UNTESTED\)$' '^TRACE silent +attack +0 +0$' '^FAIL recall +silent: the original rule gives 0 alerts' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic --attack "silent=$P/quiet.pcap" "${BEN[@]}"
run_case t1-fp-remains 2 '^VERDICT PARTIAL \(FP_REMAINS\)$' '^FAIL benign +four-logins: 3 -> 3 alert' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/fp.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
run_case t1-nobenign 2 '^VERDICT PARTIAL \(FP_UNTESTED, FP_NOT_REPRODUCED\)$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}"
run_case t1-evasion 2 '^VERDICT PARTIAL \(KNOWN_EVASION\)$' '^FAIL evasion +one guess per minute stays below the rate \(KNOWN_EVASION\)$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --known-evasion "one guess per minute stays below the rate"
# a benign trace that was silent and now alerts is a NEW false positive, not a remaining one
QUIET=(--benign "idle=$P/quiet.pcap")
run_case t1-new-fp 2 '^VERDICT PARTIAL \(NEW_FALSE_POSITIVE\)$' '^TRACE idle +benign +0 +2$' '^FAIL benign +idle: 0 -> 2 alert\(s\), a new false positive introduced by the fix \(NEW_FALSE_POSITIVE\)$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/newfp.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" "${QUIET[@]}"
run_case t1-benign-quiet 0 '^VERDICT COMPLETE$' '^NOTE benign +idle: 0 -> 0 alert\(s\), silent before and after$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" "${QUIET[@]}"
absent t1-benign-quiet 'false positive'
# --silent: other rules' traffic. It must stay silent and never stands in for a --benign trace
SIL=(--silent "other-scan=$P/quiet.pcap")
run_case t1-silent-quiet 0 '^VERDICT COMPLETE$' '^TRACE other-scan +silent +0 +0$' '^NOTE silent +other-scan: 0 -> 0 alert\(s\), silent before and after$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" "${SIL[@]}"
run_case t1-silent-new-fp 2 '^VERDICT PARTIAL \(NEW_FALSE_POSITIVE\)$' '^FAIL silent +other-scan: 0 -> 2 alert\(s\), a new false positive introduced by the fix ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/newfp.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" "${SIL[@]}"
run_case t1-silent-remains 2 '^VERDICT PARTIAL \(FP_REMAINS, FP_UNTESTED, FP_NOT_REPRODUCED\)$' '^FAIL silent +other-scan: 3 -> 3 alert\(s\), the rule still alerts on this trace \(FP_REMAINS\)$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/fp.xml" --fix-class logic "${ATK[@]}" --silent "other-scan=$P/benign.pcap"
run_case t1-silent-only 2 '^VERDICT PARTIAL \(FP_UNTESTED, FP_NOT_REPRODUCED\)$' '^PASS silent +other-scan: 3 -> 0 alert\(s\)$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" --silent "other-scan=$P/benign.pcap"
# --evasion-attack: evidence of a known evasion; never COMPLETE, never RECALL_UNTESTED or EXPECT_NOT_MET
EV=(--known-evasion "one guess per minute stays below the rate")
run_case t1-evasion-trace 2 '^VERDICT PARTIAL \(KNOWN_EVASION\)$' '^TRACE one-per-minute +evasion +0 +0$' '^NOTE evasion +one-per-minute: 0 -> 0 alert\(s\), evidence of a known evasion' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --evasion-attack "one-per-minute=$P/quiet.pcap" "${EV[@]}"
run_case t1-evasion-kept 2 '^VERDICT PARTIAL \(KNOWN_EVASION\)$' '^NOTE evasion +slow: 2 -> 2 alert' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --evasion-attack "slow=$P/slow.pcap" "${EV[@]}"
run_case t1-evasion-loss 2 '^VERDICT PARTIAL \(RECALL_LOSS, KNOWN_EVASION\)$' '^TRACE slow +evasion +2 +0$' '^FAIL recall +slow: 2 -> 0 alert\(s\), detection reduced on an evasion trace \(RECALL_LOSS\)$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/thr.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --evasion-attack "slow=$P/slow.pcap" "${EV[@]}"
run_case t1-evasion-only 2 '^VERDICT PARTIAL \(RECALL_UNTESTED, KNOWN_EVASION\)$' '^FAIL recall +no --attack trace given' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${BEN[@]}" --evasion-attack "slow=$P/slow.pcap" "${EV[@]}"
run_case t1-evasion-noknown 1 '--evasion-attack slow needs at least one --known-evasion' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --evasion-attack "slow=$P/slow.pcap"
absent t1-evasion-noknown 'VERDICT'
run_case t1-evasion-expect 1 '--expect-attack slow: an --evasion-attack trace takes no expected count' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --evasion-attack "slow=$P/slow.pcap" "${EV[@]}" --expect-attack slow=1 --reason "it should"
# --report-type is required, and the run must reproduce the complaint it answers:
# a false_positive report needs one --benign trace the original alerts on, a
# false_negative report needs one attack trace whose --expect-attack is above the original's
run_case t1-fp-notreproduced 2 '^VERDICT PARTIAL \(FP_NOT_REPRODUCED\)$' '^FAIL report-type +false_positive report: the original rule gives 0 alerts on every --benign trace' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${QUIET[@]}"
run_case t1-fn-notreproduced 2 '^VERDICT PARTIAL \(FN_NOT_REPRODUCED\)$' '^FAIL report-type +false_negative report: no attack trace has an --expect-attack above the original' -- "${G[@]}" --report-type false_negative --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
run_case t1-noreporttype 1 'missing --report-type' -- env "MMT_SEC_REPO=$R" "$S/recall_guard.sh" --id 1 --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-noreporttype 'VERDICT'
run_case t1-badreporttype 1 "--report-type 'noise' is not known" -- "${G[@]}" --report-type noise --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
# the semantics line is always the first line of output
run_case t1-guard-first 0 '^first$' -- bash -c '[ "$(head -1 "$1")" = "GUARD recall_guard 2" ] && echo first' _ "$T/t1-clean.out"
# a fix of another class that also moves a count or a time limit needs its boundary trace too
run_case t1-moves-nobound 2 '^VERDICT PARTIAL \(THRESHOLD_UNBOUNDED\)$' '^FAIL threshold +a moved threshold needs a --boundary-attack trace' '^-- rule 1, fix class state, report type false_positive: ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class state --moves-threshold "${ATK[@]}" "${BEN[@]}"
run_case t1-moves-bound 0 '^VERDICT COMPLETE$' '^PASS threshold .* slow ' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class state --moves-threshold "${ATK[@]}" "${BEN[@]}" --boundary-attack "slow=$P/slow.pcap"
run_case t1-state-nomoves 0 '^VERDICT COMPLETE$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class state "${ATK[@]}" "${BEN[@]}"
absent t1-state-nomoves 'threshold'
# --valgrind: a saved output must prove the memory check ran. The stub valgrind logs each call,
# then runs the engine; STUB_VG=error stands for a memory error (exit 99).
mkdir -p "$T/vgbin" "$T/novg"
cat > "$T/vgbin/valgrind" <<'EOF'
#!/usr/bin/env bash
echo run >> "$STUB_VG_LOG"
[ "${STUB_VG:-}" = error ] && exit 99
while [ $# -gt 0 ]; do case "$1" in -*) shift;; *) break;; esac; done
exec "$@"
EOF
chmod +x "$T/vgbin/valgrind"
VG=(env "MMT_SEC_REPO=$R" "STUB_VG_LOG=$T/vg.log" "PATH=$T/vgbin:$PATH" "$S/recall_guard.sh" --id 1 --report-type false_positive --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic)
run_case t1-valgrind-pass 0 '^PASS valgrind  2 run\(s\) clean ' '^VERDICT COMPLETE$' -- "${VG[@]}" "${ATK[@]}" "${BEN[@]}" --valgrind
run_case t1-valgrind-fixed-only 0 '^2$' -- bash -c 'wc -l < "$1" | tr -d " "' _ "$T/vg.log"
absent t1-clean 'valgrind'
run_case t1-valgrind-error 1 "valgrind reports a memory error on trace 'guessing' with the fixed rule" -- env STUB_VG=error "${VG[@]}" "${ATK[@]}" "${BEN[@]}" --valgrind
absent t1-valgrind-error 'VERDICT|PASS valgrind'
run_case t1-valgrind-notrace 2 '^NOTE valgrind +no trace given: memory check UNTESTED$' -- "${VG[@]}" --valgrind
absent t1-valgrind-notrace 'PASS valgrind'
# without valgrind on the PATH: a PATH that holds only the tools the guard and the stubs need
for t in bash sh env awk tail head mktemp grep cat wc tr sed ls dirname basename mkdir rm cp; do
  tp="$(command -v "$t")" || die "$t not found"
  ln -s "$tp" "$T/novg/$t"
done
run_case t1-valgrind-absent 0 '^NOTE valgrind +not installed: memory check UNTESTED ' '^VERDICT COMPLETE$' -- env "MMT_SEC_REPO=$R" "PATH=$T/novg" "$S/recall_guard.sh" --id 1 --report-type false_positive --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}" --valgrind
absent t1-valgrind-absent 'PASS valgrind'
run_case t1-orig-warning 0 '^VERDICT COMPLETE$' '^PASS compile +original rule 1 built$' -- "${G[@]}" --original "$X/orig-warn.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
# no verdict when the measurement is not valid
run_case t1-nofixclass 1 'missing --fix-class' 'logic threshold state attribute tuning' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" "${ATK[@]}" "${BEN[@]}"
absent t1-nofixclass 'VERDICT'
run_case t1-badfixclass 1 "--fix-class 'rewrite' is not known" -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class rewrite "${ATK[@]}" "${BEN[@]}"
run_case t1-crash 1 "engine exit=139 on trace 'guessing' with the fixed rule" 'Analyzing pcap file <guessing>' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/crash.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-crash 'VERDICT'
absent t1-crash "$P"
run_case t1-sanity-crash 1 'crashes on baseline traffic' 'environment, not the rule' -- env STUB_MODE=crash "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-sanity-crash 'VERDICT'
run_case t1-noalertfile 1 "wrote no alert file for trace 'guessing' with the original rule" -- env STUB_MODE=nocsv "${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-noalertfile 'VERDICT'
run_case t1-orig-nocompile 1 '^ORIGINAL_DOES_NOT_COMPILE rule 1' -- "${G[@]}" --original "$X/orig-bad.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-orig-nocompile 'VERDICT'
run_case t1-fixed-nocompile 1 '^FIXED_DOES_NOT_COMPILE rule 1' '^PASS compile +original rule 1 built$' -- "${G[@]}" --original "$X/orig.xml" --fixed "$X/fixed-warn.xml" --fix-class logic "${ATK[@]}" "${BEN[@]}"
absent t1-fixed-nocompile 'VERDICT'
# usage
GU=("${G[@]}" --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic)
run_case t1-wrong-id 1 'property_id="9" not found in the --original rule' -- env "MMT_SEC_REPO=$R" "$S/recall_guard.sh" --id 9 --report-type false_positive --original "$X/orig.xml" --fixed "$X/clean.xml" --fix-class logic "${ATK[@]}"
run_case t1-dup-label 1 "label 'guessing' is used twice" -- "${GU[@]}" "${ATK[@]}" --benign "guessing=$P/benign.pcap"
run_case t1-bad-label 1 'is not valid' -- "${GU[@]}" --attack "$P/attack.pcap=$P/attack.pcap"
absent t1-bad-label "$P"
run_case t1-nolabel 1 'takes <label>=<pcap>' -- "${GU[@]}" --attack "$P/attack.pcap"
run_case t1-nolabel-evasion 1 '--evasion-attack takes <label>=<pcap>, e.g. --evasion-attack ' -- "${GU[@]}" --evasion-attack "$P/attack.pcap"
run_case t1-missing-pcap 1 "the pcap of trace 'gone' was not found" -- "${GU[@]}" --attack "gone=$P/gone.pcap"
absent t1-missing-pcap "$P"
run_case t1-expect-noreason 1 'has no --reason' -- "${GU[@]}" "${ATK[@]}" --expect-attack guessing=3
run_case t1-expect-zero 1 'must be a number >= 1' -- "${GU[@]}" "${ATK[@]}" --expect-attack guessing=0 --reason "none"
run_case t1-expect-unknown 1 'no --attack or --boundary-attack trace has that label' -- "${GU[@]}" "${ATK[@]}" "${BEN[@]}" --expect-attack four-logins=1 --reason "benign label"
run_case t1-reason-alone 1 'must come right after the --expect-attack' -- "${GU[@]}" "${ATK[@]}" --reason "orphan"
run_case t1-help 0 '^Usage:' 'RECALL_UNTESTED' 'NEW_FALSE_POSITIVE' 'ALERTS_REDUCED' 'FP_NOT_REPRODUCED' 'FN_NOT_REPRODUCED' 'GUARD recall_guard 2' '^  --report-type ' '^  --silent ' '^  --evasion-attack ' '^  --moves-threshold ' 'PASS valgrind' -- "$S/recall_guard.sh" --help
LIMIT=20
run_case t1-novalue 1 '--fix-class needs a value' -- env "MMT_SEC_REPO=$R" "$S/recall_guard.sh" --id 1 --fix-class
LIMIT=0

# --- regression_snapshot.sh --------------------------------------------------------------------
B="$T/bed2"; new_bed "$B"
for c in 1.scan 2.keepalive 3.web; do : > "$B/check/pcap/$c.pcap"; done
mkrule "$B/rules/1.a.xml" 1 "stub-alerts 1.scan.pcap 1 3" "stub-alerts 2.keepalive.pcap 1 2"
mkrule "$B/rules/2.b.xml" 2 "stub-alerts 1.scan.pcap 2 1"
mkrule "$X/snap-fixed.xml" 1 "stub-alerts 1.scan.pcap 1 3"
mkrule "$X/snap-other.xml" 9 "stub-alerts 1.scan.pcap 9 1"
( cd "$B" && find . | LC_ALL=C sort ) > "$T/bed2.before"
SN=(env "MMT_SEC_REPO=$B" "PATH=$T/bin:$PATH" "$S/regression_snapshot.sh")
run_case snap-before 0 '^RESULT SNAPSHOT 3 check\(s\), 2 rule\(s\)$' '^SNAP 1\.scan +4$' '^SNAP 2\.keepalive +2$' '^SNAP 3\.web +0$' -- "${SN[@]}" --out "$T/snap-a"
run_case snap-content 0 '^ok$' -- bash -c '[ "$(cat "$1/1.scan.txt")" = "$(printf "%s\n" "1,\"detected\",\"alert 1 of rule 1\"" "1,\"detected\",\"alert 2 of rule 1\"" "1,\"detected\",\"alert 3 of rule 1\"" "2,\"detected\",\"alert 1 of rule 2\"")" ] && [ ! -s "$1/3.web.txt" ] && echo ok' _ "$T/snap-a"
run_case snap-after 0 '^RESULT SNAPSHOT 3 check\(s\), 2 rule\(s\), rule 1 replaced by the fixed file$' '^SNAP 1\.scan +4$' '^SNAP 2\.keepalive +0$' -- "${SN[@]}" --out "$T/snap-b" --replace "1=$X/snap-fixed.xml"
( cd "$B" && find . | LC_ALL=C sort ) > "$T/bed2.after"
run_case snap-bed-untouched 0 '^untouched$' -- bash -c 'cmp -s "$1" "$2" && [ ! -e "$3" ] && echo untouched' _ "$T/bed2.before" "$T/bed2.after" "$T/make-called"
run_case snap-stale-out 1 'already holds a snapshot' -- "${SN[@]}" --out "$T/snap-a"
run_case snap-crash 1 "engine exit=139 on check '1\.scan'" "A crash is not '0 alerts'" -- env STUB_MODE=crash "${SN[@]}" --out "$T/snap-c"
run_case snap-crash-empty 0 '^empty$' -- bash -c 'ls "$1"/*.txt >/dev/null 2>&1 || echo empty' _ "$T/snap-c"
run_case snap-noalertfile 1 "on check '1\.scan' but no alert file was written" -- env STUB_MODE=nocsv "${SN[@]}" --out "$T/snap-d"
run_case snap-replace-unknown 1 'no rules/\*\.xml of the test bed defines rule 9' -- "${SN[@]}" --out "$T/snap-e" --replace "9=$X/snap-other.xml"
run_case snap-replace-badid 1 'property_id="1" not found in the fixed rule file' -- "${SN[@]}" --out "$T/snap-e" --replace "1=$X/snap-other.xml"
# the baseline is the audited original: --replace swaps $WORK/original.xml in, not the bed's copy
mkrule "$X/snap-orig.xml" 1 "stub-alerts 1.scan.pcap 1 3" "stub-alerts 2.keepalive.pcap 1 7"
run_case snap-before-orig 0 '^RESULT SNAPSHOT 3 check\(s\), 2 rule\(s\), rule 1 replaced by the fixed file$' '^SNAP 2\.keepalive +7$' -- "${SN[@]}" --out "$T/snap-o" --replace "1=$X/snap-orig.xml"
# --add: a rule the test bed does not define (a generated rule's review) joins the rule set;
# an id the test bed already defines is refused — that is --replace's job
mkrule "$X/snap-gen.xml" 230 "stub-alerts 1.scan.pcap 230 2"
run_case snap-add 0 '^RESULT SNAPSHOT 3 check\(s\), 3 rule\(s\), rule\(s\) 230 added$' '^SNAP 1\.scan +6$' -- "${SN[@]}" --out "$T/snap-g" --add "$X/snap-gen.xml"
run_case snap-add-known 1 'rule 1 is already defined by 1\.a\.xml' -- "${SN[@]}" --out "$T/snap-h" --add "$X/snap-orig.xml"
B3="$T/bed3"; new_bed "$B3"; : > "$B3/check/pcap/1.scan.pcap"; mkrule "$B3/rules/5.bad.xml" 5 "stub-nocompile"
run_case snap-nocompile 1 '5\.bad\.xml does not compile' -- env "MMT_SEC_REPO=$B3" "$S/regression_snapshot.sh" --out "$T/snap-f"
run_case snap-noout 1 'missing --out' -- "${SN[@]}"
run_case snap-help 0 '^Usage:' -- "$S/regression_snapshot.sh" --help
# the two real snapshots, end to end: the false positive on the benign check is gone, nothing else moved
printf '%s\n' '# check class' '1.scan attack' '2.keepalive benign' > "$T/classes.txt"
D=(python3 "$S/regression_diff.py")
run_case snap-diff 0 '^VERDICT COMPLETE$' '^CHECK 1\.scan +attack +3 +3$' '^CHECK 2\.keepalive +benign +2 +0$' '^NOTE reviewed +2\.keepalive: benign check, 2 -> 0 alert\(s\), removed false positive' '^EXPECT check/expect/2\.keepalive\.csv$' '^PASS other ' -- "${D[@]}" --before "$T/snap-a" --after "$T/snap-b" --id 1 --classes "$T/classes.txt"

# --- T2: regression_diff.py on hand-written snapshots ------------------------------------------
snap() { # $1 dir, then "<check>:<id>x<n>[,<id>x<n>...]" (a bare "<check>:" is a check with no alert)
  local d="$1" spec check pair id n k; shift
  mkdir -p "$d"
  for spec in "$@"; do
    check="${spec%%:*}"; : > "$d/$check.txt"
    for pair in $(echo "${spec#*:}" | tr ',' ' '); do
      id="${pair%x*}"; n="${pair#*x}"; k=0
      while [ "$k" -lt "$n" ]; do k=$((k+1)); echo "$id,\"detected\",\"alert $k of rule $id\"" >> "$d/$check.txt"; done
    done
  done
}
# rule 1 is reviewed; rule 10 shares its first digit and must never be counted as rule 1
snap "$T/d-base" "scan:1x3,2x1,10x4" "keepalive:1x2" "web:"
snap "$T/d-same" "scan:1x3,2x1,10x4" "keepalive:1x2" "web:"
snap "$T/d-other" "scan:1x3,2x2,10x4" "keepalive:1x2" "web:"
snap "$T/d-other10" "scan:1x3,2x1,10x3" "keepalive:1x2" "web:"
snap "$T/d-attackloss" "scan:1x1,2x1,10x4" "keepalive:1x2" "web:"
snap "$T/d-newrule" "scan:1x3,2x1,10x4" "keepalive:1x2" "web:7x1"
snap "$T/d-newfp" "scan:1x3,2x1,10x4" "keepalive:1x2" "web:1x1"
snap "$T/d-benigndrop" "scan:1x3,2x1,10x4" "keepalive:" "web:"
snap "$T/d-short" "scan:1x3,2x1,10x4" "keepalive:1x2"
printf '%s\n' 'scan attack' 'keepalive benign' 'web benign' > "$T/classes2.txt"
DC=("${D[@]}" --before "$T/d-base" --id 1 --classes "$T/classes2.txt")
run_case t2-identical 0 '^VERDICT COMPLETE$' '^PASS snapshot +3 check' '^CHECK scan +attack +3 +3$' '^PASS reviewed +scan: attack check, 3 -> 3 ' -- "${DC[@]}" --after "$T/d-same"
absent t2-identical '^EXPECT '
run_case t2-other-change 2 '^VERDICT FAIL \(OTHER_RULE_CHANGED\)$' '^FAIL other +scan: rule 2 alerts changed, 1 -> 2 alert line' -- "${DC[@]}" --after "$T/d-other"
run_case t2-other-rule10 2 '^VERDICT FAIL \(OTHER_RULE_CHANGED\)$' '^FAIL other +scan: rule 10 alerts changed, 4 -> 3 ' '^CHECK scan +attack +3 +3$' -- "${DC[@]}" --after "$T/d-other10"
run_case t2-attack-loss 2 '^VERDICT PARTIAL \(RECALL_LOSS\)$' '^CHECK scan +attack +3 +1$' '^FAIL reviewed +scan: attack check, 3 -> 1 alert\(s\), recall lost' '^PASS other ' '^EXPECT check/expect/scan\.csv$' -- "${DC[@]}" --after "$T/d-attackloss"
run_case t2-unclassed 2 '^VERDICT FAIL \(UNCLASSED_CHECK\)$' '^CHECK scan +- +3 +1$' "^FAIL reviewed +scan: 3 -> 1, check not classed; add 'scan attack' or 'scan benign'" -- "${D[@]}" --before "$T/d-base" --after "$T/d-attackloss" --id 1
run_case t2-unclassed-same 2 '^VERDICT FAIL \(UNCLASSED_CHECK\)$' -- "${D[@]}" --before "$T/d-base" --after "$T/d-same" --id 1
run_case t2-newly-firing 2 '^VERDICT FAIL \(OTHER_RULE_CHANGED\)$' '^FAIL other +web: rule 7 newly fires, 0 -> 1 alert line' -- "${DC[@]}" --after "$T/d-newrule"
run_case t2-new-fp 2 '^VERDICT FAIL \(NEW_FALSE_POSITIVE\)$' '^CHECK web +benign +0 +1$' '^FAIL reviewed +web: benign check, 0 -> 1 ' -- "${DC[@]}" --after "$T/d-newfp"
run_case t2-benign-drop 0 '^VERDICT COMPLETE$' '^NOTE reviewed +keepalive: benign check, 2 -> 0 alert\(s\), removed false positive' '^EXPECT check/expect/keepalive\.csv$' -- "${DC[@]}" --after "$T/d-benigndrop"
run_case t2-one-sided 2 '^VERDICT FAIL \(SNAPSHOT_MISMATCH\)$' "^FAIL snapshot +check 'web' is only in the before snapshot" -- "${DC[@]}" --after "$T/d-short"
# a check named after the reviewed rule is that rule's attack check: 'benign' is refused
snap "$T/c-base" "1.scan:1x3" "34.35.36.user_agent:1x1" "web:"
snap "$T/c-same" "1.scan:1x3" "34.35.36.user_agent:1x1" "web:"
printf '%s\n' '1.scan benign' '34.35.36.user_agent attack' 'web benign' > "$T/classes-conflict.txt"
run_case t2-class-conflict 2 '^VERDICT FAIL \(CLASS_CONFLICT\)$' '^FAIL reviewed +1\.scan: classed benign but the check' -- "${D[@]}" --before "$T/c-base" --after "$T/c-same" --id 1 --classes "$T/classes-conflict.txt"
printf '%s\n' '34.35.36.user_agent benign' 'web benign' > "$T/classes-conflict35.txt"
run_case t2-class-conflict-mid 2 '^VERDICT FAIL \(CLASS_CONFLICT\)$' '^FAIL reviewed +34\.35\.36\.user_agent: classed benign' -- "${D[@]}" --before "$T/c-base" --after "$T/c-same" --id 35 --classes "$T/classes-conflict35.txt"
printf '%s\n' '1.scan attack' '34.35.36.user_agent attack' 'web benign' > "$T/classes-no-conflict.txt"
run_case t2-no-conflict-attack 0 '^VERDICT COMPLETE$' '^CHECK 1\.scan +attack +3 +3$' -- "${D[@]}" --before "$T/c-base" --after "$T/c-same" --id 1 --classes "$T/classes-no-conflict.txt"
printf '%s\n' 'scan maybe' > "$T/classes-bad.txt"
run_case t2-bad-classes 1 "--classes line 1: expected '<check name> attack\|benign'" -- "${D[@]}" --before "$T/d-base" --after "$T/d-same" --id 1 --classes "$T/classes-bad.txt"
run_case t2-no-dir 1 '--after is not a directory' -- "${D[@]}" --before "$T/d-base" --after "$T/nowhere" --id 1
run_case t2-usage 1 'the following arguments are required' -- "${D[@]}" --before "$T/d-base"
run_case t2-help 0 'OTHER_RULE_CHANGED' -- "${D[@]}" --help

# --- T3: validate_feedback.py ------------------------------------------------------------------
V=(python3 "$S/validate_feedback.py")
W="$T/work"; mkdir -p "$W/traces" "$T/outside"; : > "$W/traces/a.pcap"; : > "$T/outside/b.pcap"
ln -s "$T/outside" "$W/link"
report() { # $1 file, $2 python expression building the report from the minimal dict r
  python3 -c 'import json,sys
r={"schema_version":1,"rule":{"id":1},"report":{"type":"false_positive"}}
exec(sys.argv[2])
json.dump(r,open(sys.argv[1],"w",encoding="utf-8"),ensure_ascii=False)' "$1" "$2"
}
run_case fb-minimal 0 '^RESULT VALID \(4 warning\(s\)\)$' '^PASS schema rule 96, type false_positive, schema_version 1$' '^WARN MISSING_EVIDENCE evidence\.pcaps: optional' -- "${V[@]}" "$A/rule-feedback.minimal.json"
absent fb-minimal '^FAIL '
run_case fb-example 0 '^RESULT VALID ' '^PASS schema rule 1, type false_positive' -- "${V[@]}" "$A/rule-feedback.example.json"
absent fb-example 'PUBLIC_ADDRESS|MISSING_EVIDENCE|^FAIL '
for t in false_positive false_negative noisy performance crash; do
  report "$W/type-$t.json" "r['report']['type']='$t'"
  run_case "fb-type-$t" 0 '^RESULT VALID ' "^PASS schema rule 1, type $t," -- "${V[@]}" "$W/type-$t.json"
done
report "$W/unknown-type.json" "r['report']['type']='annoying'"
run_case fb-unknown-type 2 '^RESULT INVALID \(1 error\(s\)\)$' '^FAIL SCHEMA /report/type: must be one of: false_positive, false_negative, noisy, performance, crash$' -- "${V[@]}" "$W/unknown-type.json"
report "$W/no-id.json" "del r['rule']['id']"
run_case fb-no-rule-id 2 '^RESULT INVALID ' '^FAIL SCHEMA /rule/id: is required$' -- "${V[@]}" "$W/no-id.json"
report "$W/id-zero.json" "r['rule']['id']=0"
run_case fb-id-zero 2 '^FAIL SCHEMA /rule/id: must be >= 1$' -- "${V[@]}" "$W/id-zero.json"
report "$W/id-string.json" "r['rule']['id']='1'"
run_case fb-id-string 2 '^FAIL SCHEMA /rule/id: must be of type integer$' -- "${V[@]}" "$W/id-string.json"
report "$W/no-version.json" "del r['schema_version']"
run_case fb-no-version 2 '^FAIL SCHEMA /schema_version: is required$' -- "${V[@]}" "$W/no-version.json"
report "$W/version-2.json" "r['schema_version']=2"
run_case fb-version-2 2 '^FAIL SCHEMA /schema_version: must be one of: 1$' -- "${V[@]}" "$W/version-2.json"
report "$W/extra.json" "r['rule']['url']='https://example.org/rule.xml'"
run_case fb-unknown-field 2 '^FAIL SCHEMA /rule/url: is not a known field' -- "${V[@]}" "$W/extra.json"
report "$W/origin.json" "r['rule']['origin']='https://example.org/repo.git'"
run_case fb-origin-url 2 '^FAIL SCHEMA /rule/origin: must be one of: upstream, fork, generated$' -- "${V[@]}" "$W/origin.json"
printf '{"schema_version": 1, ' > "$W/broken.json"
run_case fb-not-json 2 '^FAIL SCHEMA /: is not valid JSON' -- "${V[@]}" "$W/broken.json"
# paths
pc() { echo "r['evidence']={'pcaps':[{'label':'t','kind':'benign','path':'$1'}]}"; }
report "$W/inside.json" "$(pc traces/a.pcap)"
run_case fb-path-inside 0 '^RESULT VALID ' '^PASS paths ' -- "${V[@]}" "$W/inside.json"
absent fb-path-inside 'MISSING_FILE'
report "$W/inside-abs.json" "$(pc "$W/traces/a.pcap")"
run_case fb-path-inside-abs 0 '^RESULT VALID ' -- "${V[@]}" "$W/inside-abs.json"
report "$W/gone.json" "$(pc traces/gone.pcap)"
run_case fb-path-missing 0 '^WARN MISSING_FILE /evidence/pcaps/0/path: ' -- "${V[@]}" "$W/gone.json"
report "$W/traversal.json" "$(pc ../outside/b.pcap)"
run_case fb-traversal 2 '^FAIL PATH_TRAVERSAL /evidence/pcaps/0/path: ' '^RESULT INVALID ' -- "${V[@]}" "$W/traversal.json"
report "$W/traversal2.json" "$(pc traces/../../outside/b.pcap)"
run_case fb-traversal-inner 2 '^FAIL PATH_TRAVERSAL /evidence/pcaps/0/path: ' -- "${V[@]}" "$W/traversal2.json"
report "$W/outside.json" "$(pc "$T/outside/b.pcap")"
run_case fb-outside-root 2 '^FAIL PATH_OUTSIDE_ROOT /evidence/pcaps/0/path: ' '^RESULT INVALID ' -- "${V[@]}" "$W/outside.json"
absent fb-outside-root "$T/outside"
run_case fb-outside-root-flag 2 '^FAIL PATH_OUTSIDE_ROOT /evidence/pcaps/0/path: ' -- "${V[@]}" "$W/inside-abs.json" --root "$T/outside"
report "$W/symlink.json" "$(pc link/b.pcap)"
run_case fb-symlink-outside 2 '^FAIL PATH_OUTSIDE_ROOT /evidence/pcaps/0/path: ' -- "${V[@]}" "$W/symlink.json"
report "$W/rulefile-up.json" "r['rule']['file']='rules/../../1.xml'"
run_case fb-rulefile-traversal 2 '^FAIL PATH_TRAVERSAL /rule/file: ' -- "${V[@]}" "$W/rulefile-up.json"
report "$W/rulefile-abs.json" "r['rule']['file']='/etc/rules/1.xml'"
run_case fb-rulefile-absolute 2 '^FAIL PATH_OUTSIDE_ROOT /rule/file: ' -- "${V[@]}" "$W/rulefile-abs.json"
report "$W/rulefile-gen.json" "r['rule'].update(origin='generated', file='link/1.xml')"
run_case fb-rulefile-generated 2 '^FAIL PATH_OUTSIDE_ROOT /rule/file: ' -- "${V[@]}" "$W/rulefile-gen.json"
# the XML of a report is only compared
report "$W/xml-same.json" "r['rule']['xml']=open('$X/orig.xml').read().replace('\n','  \r\n')"
run_case fb-xml-match 0 '^PASS xml rule\.xml is identical to the original$' '^RESULT VALID ' -- "${V[@]}" "$W/xml-same.json" --original "$X/orig.xml"
report "$W/xml-diff.json" "r['rule']['xml']=open('$X/orig.xml').read().replace('delay_max=\"0\"','delay_max=\"60\"')"
run_case fb-xml-mismatch 2 '^FAIL XML_MISMATCH /rule/xml: differs from the --original rule' '^RESULT INVALID ' -- "${V[@]}" "$W/xml-diff.json" --original "$X/orig.xml"
run_case fb-xml-absent 0 '^NOTE xml the report carries no rule\.xml' -- "${V[@]}" "$W/inside.json" --original "$X/orig.xml"
# the schema is read, not mirrored: a keyword the interpreter does not implement stops the run
python3 -c 'import json,sys
s=json.load(open(sys.argv[1])); s["properties"]["rule"]["properties"]["id"]["oneOf"]=[{"minimum":1}]
json.dump(s,open(sys.argv[2],"w"))' "$A/rule-feedback.schema.json" "$W/schema-oneof.json"
run_case fb-schema-keyword 1 "#/properties/rule/properties/id: schema keyword 'oneOf' is not supported" -- "${V[@]}" "$A/rule-feedback.minimal.json" --schema "$W/schema-oneof.json"
absent fb-schema-keyword 'RESULT VALID'
python3 -c 'import json,sys
s=json.load(open(sys.argv[1])); s["properties"]["report"]["properties"]["type"]["enum"].remove("noisy")
json.dump(s,open(sys.argv[2],"w"))' "$A/rule-feedback.schema.json" "$W/schema-nonoisy.json"
run_case fb-schema-is-read 2 '^FAIL SCHEMA /report/type: must be one of: false_positive, false_negative, performance, crash$' -- "${V[@]}" "$W/type-noisy.json" --schema "$W/schema-nonoisy.json"
# warnings: a public address is flagged by field, not echoed; private and documentation ones pass
PUB="8.8.$((4+4)).8"
report "$W/public.json" "r['report']['text']='alerts from $PUB and 2001:4860:4860::8888 all day'; r['evidence']={'top_sources':[{'address':'10.1.2.3','count':5},{'address':'192.0.2.7','count':1},{'address':'2001:db8::1','count':1}]}"
run_case fb-public-address 0 '^WARN PUBLIC_ADDRESS /report/text: ' '^RESULT VALID ' -- "${V[@]}" "$W/public.json"
absent fb-public-address "8\.8\.8\.8|PUBLIC_ADDRESS /evidence"
# unusual text is data: kept as is, never interpreted
report "$W/odd.json" "r['report']['text']='<script>alert(1)</script> \"quoted\" \$(id) ; rm -rf — règle n°1 误报'"
run_case fb-unusual-text 0 '^RESULT VALID ' -- "${V[@]}" "$W/odd.json"
# the reject side of the schema's size and shape checks: pattern, maxLength, maxItems, report cap
report "$W/badpath.json" "$(pc 'traces/$(id).pcap')"
run_case fb-path-pattern 2 '^FAIL SCHEMA /evidence/pcaps/0/path: does not match the pattern' '^RESULT INVALID ' -- "${V[@]}" "$W/badpath.json"
report "$W/badlabel.json" "r['evidence']={'pcaps':[{'label':'a b','kind':'benign','path':'traces/a.pcap'}]}"
run_case fb-label-pattern 2 '^FAIL SCHEMA /evidence/pcaps/0/label: does not match the pattern' '^RESULT INVALID ' -- "${V[@]}" "$W/badlabel.json"
# a trailing newline is not the end of a JSON Schema $-anchored pattern: \Z, not re.search's $
report "$W/newline.json" "r['evidence']={'pcaps':[{'label':'a\n','kind':'benign','path':'traces/a.pcap\n'}]}"
run_case fb-newline 2 '^FAIL SCHEMA /evidence/pcaps/0/label: does not match' '^FAIL SCHEMA /evidence/pcaps/0/path: does not match' '^RESULT INVALID ' -- "${V[@]}" "$W/newline.json"
report "$W/longtext.json" "r['report']['text']='x'*4001"
run_case fb-longtext 2 '^FAIL SCHEMA /report/text: is longer than 4000 characters' '^RESULT INVALID ' -- "${V[@]}" "$W/longtext.json"
report "$W/manypcaps.json" "r['evidence']={'pcaps':[{'label':'t%d'%i,'kind':'benign','path':'traces/a.pcap'} for i in range(51)]}"
run_case fb-manypcaps 2 '^FAIL SCHEMA /evidence/pcaps: has more than 50 items' '^RESULT INVALID ' -- "${V[@]}" "$W/manypcaps.json"
report "$W/toobig.json" "r['report']['text']='x'*1100000"
run_case fb-toobig 2 '^FAIL SCHEMA /: the report is larger than 1048576 bytes' '^RESULT INVALID ' -- "${V[@]}" "$W/toobig.json"
run_case fb-missing-file 1 'cannot read the report' -- "${V[@]}" "$W/nope.json"
run_case fb-usage 1 'give a REPORT\.json to validate' -- "${V[@]}"
run_case fb-help 0 'XML_MISMATCH' -- "${V[@]}" --help

# --- --from-text: the one-sentence request -----------------------------------------------------
OWNER="review and fix the rule 96, there are so many false positive"
run_case ft-owner 0 '^PASS from-text rule 96, type false_positive -> feedback\.json$' -- "${V[@]}" --from-text "$OWNER" --out "$W/feedback.json"
run_case ft-owner-same 0 '^same$' -- bash -c 'cmp -s "$1" "$2" && echo same' _ "$W/feedback.json" "$A/rule-feedback.minimal.json"
run_case ft-owner-valid 0 '^RESULT VALID ' '^PASS schema rule 96, type false_positive' -- "${V[@]}" "$W/feedback.json"
run_case ft-stdout 0 '^same$' -- bash -c '"$@" | cmp -s - "$0" && echo same' "$A/rule-feedback.minimal.json" "${V[@]}" --from-text "$OWNER"
ft() { # NAME SENTENCE EXPECTED_ID EXPECTED_TYPE
  run_case "$1" 0 '^ok$' -- bash -c 'out="$("${@:4}" --from-text "$1")" || exit 1; python3 -c "import json,sys
r=json.loads(sys.argv[1]); assert r==dict(schema_version=1,rule=dict(id=int(sys.argv[3])),report=dict(type=sys.argv[4],text=sys.argv[2])), r
print(\"ok\")" "$out" "$1" "$2" "$3"' _ "$2" "$3" "$4" "${V[@]}"
}
ft ft-missed "Rule 77 missed the obfuscated lookups in our test" 77 false_negative
ft ft-not-detect "rule #44 does not detect the scan from port 80" 44 false_negative
ft ft-noisy "rule 20 is too noisy during backups" 20 noisy
ft ft-noisy-fp "rule 44 is noisy: all of them are false positives" 44 false_positive
ft ft-slow "rule 15 makes the probe slow" 15 performance
ft ft-crash "the engine crashes when rule 30 is loaded" 30 crash
ft ft-unusual "règle: rule 7 «faux positif» <b>false positive</b> \"x\" \$(id)" 7 false_positive
run_case ft-no-id 2 '^FAIL AMBIGUOUS_REQUEST no rule id found' -- "${V[@]}" --from-text "there are so many false positive"
absent ft-no-id '"schema_version"'
run_case ft-no-type 2 '^FAIL AMBIGUOUS_REQUEST the kind of complaint is not clear: say one of false_positive, false_negative, noisy, performance, crash' -- "${V[@]}" --from-text "please review the rule 96"
run_case ft-two-rules 2 '^FAIL AMBIGUOUS_REQUEST several rules named \(1, 44\)' -- "${V[@]}" --from-text "rules 1 and 44 give false positives"
run_case ft-two-types 2 '^FAIL AMBIGUOUS_REQUEST the sentence reads as several kinds of complaint \(false_positive, false_negative\)' -- "${V[@]}" --from-text "rule 1 has false positives and missed an attack"
run_case ft-no-write 0 '^none$' -- bash -c '"${@:2}" --from-text "please review the rule 96" --out "$1" >/dev/null 2>&1; [ -e "$1" ] || echo none' _ "$W/not-written.json" "${V[@]}"
run_case ft-with-report 1 'takes no REPORT' -- "${V[@]}" "$W/inside.json" --from-text "$OWNER"
# --from-text - reads the sentence from stdin: shell metacharacters pass through literally
printf '%s' 'review and fix the rule 77, missed attack: $(uname -a) `id` ${jndi:ldap://x/a}' > "$T/sentence.txt"
run_case ft-stdin 0 '^PASS from-text rule 77, type false_negative' -- bash -c '"$@" --from-text - --out "$0/stdin-report.json" < "$0/sentence.txt"' "$T" "${V[@]}"
run_case ft-stdin-literal 0 '^literal$' -- python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); t=open(sys.argv[2]).read(); print("literal" if r["report"]["text"]==t else "mismatch: %r" % r["report"]["text"])' "$T/stdin-report.json" "$T/sentence.txt"

# --- T5: check_bundle.sh -----------------------------------------------------------------------
# Every fixture string is assembled here, so this file never holds a shape the guard looks for.
SL="/"; C="$T/bundle-clean"; L="$T/bundle-leak"
mkdir -p "$C/rules" "$L"
mkrule "$C/rules/1.fixed.xml" 1
printf '%s\n' "# Rule 1 review" "trace: four key-based logins, 174 frames" "see landing-page${SL}data${SL}attack-references.json" \
  "run 2026-11-24-review-ssh, commit 0123456789abcdef0123456789abcdef01234567" "docs at https:${SL}${SL}example.org${SL}home${SL}page" > "$C/report.md"
DIGEST="$(printf 'a1b2c3d4%.0s' 1 2 3 4 5 6 7 8)"
printf '%s\n' "clean line" "sha256 $DIGEST" > "$L/digest.md"
printf '%s\n' "lab $(printf '%s%s' 2026 1124)-fixture-ssh-run" > "$L/labid.md"
printf '%s\n' "a" "b" "pcap at ${SL}Users${SL}someone${SL}captures" "log in ${SL}home${SL}someone" "scratch ${SL}private${SL}tmp${SL}x" > "$L/hostpath.md"
printf '%s\n' "replayed ${SL}data${SL}ssh trace" > "$L/mount.md"
: > "$L/trace.pcap"; : > "$L/trace.pcapng"
CB=(bash "$S/check_bundle.sh")
run_case bundle-clean 0 '^RESULT CLEAN$' -- "${CB[@]}" "$C"
run_case bundle-leak 2 '^RESULT LEAK \(8 hit\(s\)\)$' '/digest\.md:2: digest$' '/labid\.md:1: lab-id$' '/hostpath\.md:3: host-path$' '/hostpath\.md:4: host-path$' '/hostpath\.md:5: host-path$' '/mount\.md:1: mount-path$' '/trace\.pcap:0: capture-file$' '/trace\.pcapng:0: capture-file$' -- "${CB[@]}" "$L"
absent bundle-leak "$DIGEST|fixture-ssh"
run_case bundle-both 2 '^RESULT LEAK \(1 hit\(s\)\)$' -- "${CB[@]}" "$C" "$L/mount.md"
run_case bundle-self 0 '^RESULT CLEAN$' -- bash -c 'cd "$1/.." && bash scripts/check_bundle.sh .' _ "$S"
run_case bundle-usage 1 'give at least one directory or file' -- "${CB[@]}"
run_case bundle-notfound 1 'not found' -- "${CB[@]}" "$T/nowhere"
run_case bundle-help 0 '^Usage:' 'capture-file' 'deny' 'consistency' -- "${CB[@]}" --help
# --deny-file: operator terms matched case-insensitively in file names and content, never printed
printf '%s\n' 'labnet-capture' 'mmt-rules-vault' > "$T/deny.txt"
mkdir -p "$T/bundle-deny"
printf 'measured on the LABNET-CAPTURE run\n' > "$T/bundle-deny/d.md"
: > "$T/bundle-deny/mmt-rules-vault-note.md"
run_case bundle-deny-hit 2 'd\.md:1: deny-term' 'note\.md:0: deny-term' '^RESULT LEAK \(2 hit\(s\)\)$' -- "${CB[@]}" --deny-file "$T/deny.txt" "$T/bundle-deny"
absent bundle-deny-hit 'labnet|vault'
run_case bundle-deny-clean 0 '^NOTE deny-file 2 term\(s\) loaded' '^RESULT CLEAN$' -- "${CB[@]}" --deny-file "$T/deny.txt" "$C"
run_case bundle-deny-missing 1 'deny-file not found' -- "${CB[@]}" --deny-file "$T/nope.txt" "$C"

# --- review-bundle consistency ------------------------------------------------------------------
# Minimal review bundles: a feedback.json marks the directory. The fixtures keep every file free
# of the leak shapes above, so only the consistency verdict differs.
BV="$T/review-bundles"; mkdir -p "$BV"
mkfeedback() { printf '{"schema_version":1,"rule":{"id":%s},"report":{"type":"%s"}}\n' "$2" "$3" > "$1/feedback.json"; }
mkreport() { printf '# Rule %s — a fixture rule: %s\n' "$2" "$3" > "$1/report.md"; }
mkguard() { # $1 bundle dir, $2 report type, $3 verdict line (empty = none)
  { echo 'GUARD recall_guard 2'
    echo 'PASS sanity    engine baseline run exit=0'
    echo 'PASS compile   original rule 1 built'
    echo 'PASS compile   fixed rule 1 built with -Werror'
    echo "-- rule 1, fix class state, report type $2: alerts per trace (before = original rule, after = fixed rule)"
    echo 'PASS valgrind  2 run(s) clean (fixed rule, one per trace)'
    echo 'TRACE guessing                 attack          5      5'
    [ -n "$3" ] && echo "$3"
  } > "$1/recall-guard.txt"
}
mkdiff() { { echo 'PASS snapshot 3 check(s) in both snapshots'; echo 'PASS other    no alert line of any other rule changed'; [ -n "$2" ] && echo "$2"; } > "$1/regression-diff.txt"; }
mkbundle() { # $1 name $2 rule id $3 report type $4 status $5 guard verdict $6 diff verdict
  local b="$BV/$1"; mkdir -p "$b/rules"
  mkfeedback "$b" "$2" "$3"; mkreport "$b" "$2" "$4"; mkguard "$b" "$3" "$5"; mkdiff "$b" "$6"
  # a COMPLETE/PARTIAL bundle: the fixed <id>.<name>.xml plus the superseded original
  mkrule "$b/rules/$2.a.xml" "$2"; mkrule "$b/rules/$2.a.upstream.xml" "$2"
  printf -- '- `rules/%s.a.upstream.xml` — the upstream original, superseded, kept for comparison\n' "$2" > "$b/README.md"
}
mkbundle ok-partial 1 false_positive PARTIAL 'VERDICT PARTIAL (KNOWN_EVASION)' 'VERDICT COMPLETE'
mkbundle ok-conservative 1 false_positive PARTIAL 'VERDICT COMPLETE' 'VERDICT COMPLETE'
run_case review-clean 0 '^RESULT CLEAN$' -- "${CB[@]}" "$BV/ok-partial" "$BV/ok-conservative"
mkbundle bad-overclaim 1 false_positive COMPLETE 'VERDICT PARTIAL (KNOWN_EVASION)' 'VERDICT COMPLETE'
run_case review-overclaim 2 'status COMPLETE is better than the worst saved verdict PARTIAL' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-overclaim"
mkbundle bad-failverdict 1 false_positive PARTIAL 'VERDICT PARTIAL (KNOWN_EVASION)' 'VERDICT FAIL (OTHER_RULE_CHANGED)'
run_case review-failverdict 2 'no VERDICT COMPLETE\|PARTIAL line \(found FAIL\)' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-failverdict"
mkbundle bad-stale 1 false_positive PARTIAL 'VERDICT PARTIAL (KNOWN_EVASION)' 'VERDICT PARTIAL (RECALL_LOSS)'
sed -i.bak -e '/^GUARD recall_guard 2$/d' -e '/^PASS valgrind /d' "$BV/bad-stale/recall-guard.txt" && rm "$BV/bad-stale/recall-guard.txt.bak"
run_case review-stale-guard 2 "no 'GUARD recall_guard 2' line" "no 'PASS valgrind' line" '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-stale"
mkbundle bad-noverdict 1 false_positive PARTIAL '' 'VERDICT COMPLETE'
run_case review-missing-verdict 2 'no VERDICT COMPLETE\|PARTIAL line' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-noverdict"
mkbundle bad-type 1 false_positive PARTIAL 'VERDICT PARTIAL (KNOWN_EVASION)' 'VERDICT COMPLETE'
sed -i.bak 's/report type false_positive/report type false_negative/' "$BV/bad-type/recall-guard.txt" && rm "$BV/bad-type/recall-guard.txt.bak"
run_case review-type-mismatch 2 "guard ran as report type 'false_negative' but feedback.json reports 'false_positive'" '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-type"
WF="$BV/wontfix"; mkdir -p "$WF/rules"
mkfeedback "$WF" 9 false_positive WONT_FIX; mkreport "$WF" 9 WONT_FIX
mkrule "$WF/rules/9.idle.xml" 9
printf '%s\n' '# candidates' '## candidate original' 'guessing 5' '## candidate tune' 'guessing 4' > "$WF/candidates.txt"
run_case review-wontfix 0 '^RESULT CLEAN$' -- "${CB[@]}" "$WF"
printf '%s\n' '- rules/9.idle.xml — the upstream original, superseded' >> "$WF/README.md"
run_case review-wontfix-superseded 2 "a file says 'superseded'" '^RESULT INCONSISTENT' -- "${CB[@]}" "$WF"
# a COMPLETE/PARTIAL bundle must mark its upstream original 'superseded'; the checker's own
# earlier original.xml/fixed.xml wording described a layout the catalog builder never reads
cp -R "$BV/ok-partial" "$BV/bad-nomarker" && rm "$BV/bad-nomarker/README.md"
run_case review-missing-marker 2 "names .*upstream.xml 'superseded'" '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-nomarker"
cp -R "$BV/ok-partial" "$BV/bad-origlayout" && rm -rf "$BV/bad-origlayout/rules" && mkdir "$BV/bad-origlayout/rules"
mkrule "$BV/bad-origlayout/rules/original.xml" 1; mkrule "$BV/bad-origlayout/rules/fixed.xml" 1
run_case review-origlayout 2 'exactly one superseded original' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-origlayout"
# the fix keeps the original's file name and property_id: a twin beside the upstream file
# would load two rules with one id
cp -R "$BV/ok-partial" "$BV/bad-fixedname" && rm "$BV/bad-fixedname/rules/1.a.xml" && mkrule "$BV/bad-fixedname/rules/fixed.xml" 1
run_case review-fixedname 2 'keeps the original.s file name 1\.a\.xml' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-fixedname"
cp -R "$BV/ok-partial" "$BV/bad-fixedname2" && rm "$BV/bad-fixedname2/rules/1.a.xml" && mkrule "$BV/bad-fixedname2/rules/1.a.fixed.xml" 1
run_case review-fixedname2 2 'keeps the original.s file name 1\.a\.xml' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-fixedname2"
# a marker line naming both files does not count: 'superseded' must single out the original
cp -R "$BV/ok-partial" "$BV/bad-bothnames" && printf -- '- `rules/1.a.xml` and `rules/1.a.upstream.xml` — the original, superseded\n' > "$BV/bad-bothnames/README.md"
run_case review-bothnames 2 "names .*upstream.xml 'superseded'" '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-bothnames"
cp -R "$BV/ok-partial" "$BV/bad-diffid" && mkrule "$BV/bad-diffid/rules/1.a.xml" 9
run_case review-diffid 2 'property_id 9 is not the superseded original.s 1' '^RESULT INCONSISTENT' -- "${CB[@]}" "$BV/bad-diffid"
# WONT_FIX documents why no fix survived: a FAIL diff or an unproven guard is evidence, not dirt
WF2="$BV/wontfix-faildiff"; mkdir -p "$WF2/rules"
mkfeedback "$WF2" 9 false_positive WONT_FIX; mkreport "$WF2" 9 WONT_FIX
mkrule "$WF2/rules/9.idle.xml" 9
printf '%s\n' '# candidates' '## candidate original' 'guessing 5' '## candidate tune' 'guessing 4' > "$WF2/candidates.txt"
mkdiff "$WF2" 'VERDICT FAIL (OTHER_RULE_CHANGED)'
run_case review-wontfix-faildiff 0 '^RESULT CLEAN$' -- "${CB[@]}" "$WF2"
WF3="$BV/wontfix-novg"; mkdir -p "$WF3/rules"
mkfeedback "$WF3" 9 false_positive WONT_FIX; mkreport "$WF3" 9 WONT_FIX
mkrule "$WF3/rules/9.idle.xml" 9
printf '%s\n' '# candidates' '## candidate original' 'guessing 5' '## candidate tune' 'guessing 4' > "$WF3/candidates.txt"
{ echo 'GUARD recall_guard 2'
  echo '-- rule 9, fix class state, report type false_positive: alerts per trace (before = original rule, after = fixed rule)'
  echo 'TRACE guessing                 attack          0      0'
  echo 'VERDICT PARTIAL (FP_NOT_REPRODUCED)'
} > "$WF3/recall-guard.txt"
run_case review-wontfix-novg 0 '^RESULT CLEAN$' -- "${CB[@]}" "$WF3"

# --- shared copy + syntax ----------------------------------------------------------------------
# cyberlab_deps.sh is one file copied into every skill: a fix must land in every copy.
run_case deps-copies 0 '^identical$' -- bash -c 'n=0; for s in "$(dirname "$1")"/../../*/scripts/cyberlab_deps.sh; do [ "$s" -ef "$1" ] && continue; [ -e "$s" ] || continue; cmp -s "$1" "$s" || { echo "drift: $s"; exit 1; }; n=$((n+1)); done; [ "$n" -gt 0 ] || { echo "no sibling copies"; exit 1; }; echo identical' _ "$S/cyberlab_deps.sh"
for f in "$S"/*.sh; do run_case "syntax-$(basename "$f" .sh)" 0 '^ok$' -- bash -c 'bash -n "$1" && echo ok' _ "$f"; done
for f in "$S"/*.py; do run_case "syntax-$(basename "$f" .py)" 0 '^ok$' -- python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read()); print("ok")' "$f"; done

# --- attack-and-signal explanation (references/attack-signal.md, check_attack_signal.py) ---
AS="$S/check_attack_signal.py"; ASD="$T/as"; mkdir -p "$ASD/bare"
cat > "$ASD/good.md" <<'ASEOF'
# Rule 900 — demo: COMPLETE

## How the attack works and how the rule detects it
**Attack.** The attacker sends many login attempts with guessed passwords to one server.

**Signal.** The server answers each failure with reply 530 to the same client; normal users rarely fail five times in a minute.

**Rule logic.** Five failure replies from one server to one client within 60 seconds raise one alert.

**Look-alikes.** A user who mistypes a password once or twice stays below the threshold.

**Evasions.** Guessing slower than five failures a minute is not detected.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — the technique
- Detection: none found — searched: vendor guides and public rule sets

**References.**
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CVE: none found — searched: the advisory and NVD; password guessing exploits no vulnerability

## Checks
ASEOF
sed '/^\*\*Signal\./d' "$ASD/good.md" > "$ASD/nosignal.md"
sed 's#^- Detection:.*#- Detection: see the vendor guide#' "$ASD/good.md" > "$ASD/nosource.md"
{ echo '## How the attack works and how the rule detects it'; echo '### Rule 901 — another rule'; sed -n '/^\*\*Attack/,/^- CVE/p' "$ASD/good.md"; } > "$ASD/otherid.md"
cat > "$ASD/900.demo.xml" <<'ASEOF'
<beginning>
<!-- Attack: password guessing against a login service.
     Signal: five 530 replies from one server to one client within 60 s; distinctive because users rarely fail that often.
     Sources: https://attack.mitre.org/techniques/T1110/001/
     References: ATT&CK T1110.001; CVE none found -->
<property value="THEN" delay_units="s" delay_min="0+" delay_max="60" property_id="900" type_property="ATTACK" description="demo">
  <event value="COMPUTE" event_id="1" description="first" boolean_expression="(ip.src != ip.dst)"/>
  <event value="COMPUTE" event_id="2" description="second" boolean_expression="(ip.src == ip.src.1)"/>
</property>
</beginning>
ASEOF
sed '/<!--/,/-->/d' "$ASD/900.demo.xml" > "$ASD/bare/900.demo.xml"
printf '%s\n' '# Attack: password guessing against an FTP server.' '# Signal: five 530 replies to one client within 60 s; distinctive because users rarely fail that often.' '# Sources: https://attack.mitre.org/techniques/T1110/001/' '# References: ATT&CK T1110.001; CVE none found' 'alert ftp any 21 -> any any (msg:"demo"; content:"530"; sid:900; rev:1;)' > "$ASD/900.demo.rules"
cat > "$ASD/tmpl-rule.xml" <<'ASEOF'
<beginning>
<!-- Attack: <one sentence>.
     Signal: <protocol, direction, field/value, window>; distinctive because <reason>.
     Sources: <attack URL>; <detection URL, or "detection: none found">
     References: ATT&CK <technique ids, comma-separated, or none found>; CVE <cve ids, comma-separated, or none found> -->
<property value="THEN" delay_units="s" delay_min="0+" delay_max="60" property_id="900" type_property="ATTACK" description="demo">
  <event value="COMPUTE" event_id="1" description="first" boolean_expression="(ip.src != ip.dst)"/>
  <event value="COMPUTE" event_id="2" description="second" boolean_expression="(ip.src == ip.src.1)"/>
</property>
</beginning>
ASEOF
mkdir -p "$ASD/tmpl"; cp "$ASD/tmpl-rule.xml" "$ASD/tmpl/900.demo.xml"
cat > "$ASD/tmpl-report.md" <<'ASEOF'
## How the attack works and how the rule detects it
**Attack.** <how the attack works, from the design step's explanation file>

**Signal.** <protocol, direction, field/bytes, value, window; why normal traffic does not look like this>

**Rule logic.** <events, order, back-references, window>

**Look-alikes.** <benign traffic that resembles the signal, and whether the rule tells it apart>

**Evasions.** <known ways around the signal, and which the rule misses>

**Sources.**
- Attack: <URL fetched in this run> — <what it explains>
- Detection: <URL> — <what it says about detection> (or: none found — searched: <where>)

**References.**
- ATT&CK: <technique id> <its attack.mitre.org url> — <technique name> (or: none found — searched: <where>)
- CVE: <cve id> <its cve.org or nvd url> — <what it is> (or: none found — searched: <where>)
ASEOF
mkdir -p "$ASD/empty" "$ASD/dash"
printf '%s\n' '# Attack:' '# Signal: five 530 replies to one client within 60 s; distinctive because users rarely fail that often.' '# Sources: https://attack.mitre.org/techniques/T1110/001/' '# References: ATT&CK T1110.001; CVE none found' 'alert ftp any 21 -> any any (msg:"demo"; content:"530"; sid:900; rev:1;)' > "$ASD/empty/900.demo.rules"
sed 's#Sources: https#Sources: -- https#' "$ASD/900.demo.xml" > "$ASD/dash/900.demo.xml"
sed 's#^- Attack:.*#- Attack: none found — searched: everywhere#' "$ASD/good.md" > "$ASD/noattackurl.md"
sed '/^\*\*Evasions\./d' "$ASD/good.md" > "$ASD/noevasions.md"
cp "$ASD/900.demo.xml" "$ASD/901.other.xml"
{ echo '## How the attack works and how the rule detects it'; for id in 900 901; do echo "### Rule $id — demo $id"; sed -n '/^\*\*Attack/,/^- CVE/p' "$ASD/good.md"; done; } > "$ASD/multi.md"
# References (#51): ids with URLs, "none found" on both lines, and the failures
sed 's#^- CVE:.*#- CVE: CVE-2021-44228 https://www.cve.org/CVERecord?id=CVE-2021-44228 — a demo CVE record#' "$ASD/good.md" > "$ASD/refs-ids.md"
sed 's#^- ATT&CK:.*#- ATT\&CK: none found — searched: attack.mitre.org#' "$ASD/good.md" > "$ASD/refs-none.md"
sed '/^\*\*References\./,/^- CVE/d' "$ASD/good.md" > "$ASD/norefs.md"
sed '/^- CVE:/d' "$ASD/good.md" > "$ASD/nocve.md"
sed 's#^- ATT&CK: T1110.001#- ATT\&CK: T104#' "$ASD/good.md" > "$ASD/badtech.md"
mkdir -p "$ASD/norefline" "$ASD/badcve" "$ASD/otherref" "$ASD/tmplref"
sed '/References:/d; s#T1110/001/$#T1110/001/ -->#' "$ASD/900.demo.xml" > "$ASD/norefline/900.demo.xml"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE CVE-21-1#' "$ASD/900.demo.rules" > "$ASD/badcve/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1046; CVE none found#' "$ASD/900.demo.rules" > "$ASD/otherref/900.demo.rules"
sed 's#References:.*-->#References: ATT\&CK <technique ids, comma-separated, or none found>; CVE <cve ids, comma-separated, or none found> -->#' "$ASD/900.demo.xml" > "$ASD/tmplref/900.demo.xml"
grep -e '^- ATT&CK: T…' -e '^- CVE: CVE-…' "$S/../references/attack-signal.md" > "$ASD/spec-refs.txt"
{ sed '/^- ATT&CK:/,$d' "$ASD/good.md"; cat "$ASD/spec-refs.txt"; } > "$ASD/tmpl-spec-refs.md"
# CAPEC (#87): an optional CAPEC line and part, checked when present
awk '{print} /^- ATT&CK:/{print "- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing"}' "$ASD/good.md" > "$ASD/capec-ids.md"
awk '{print} /^- ATT&CK:/{print "- CAPEC: none found — searched: fetch_intel.py T1110.001 --capec"}' "$ASD/good.md" > "$ASD/capec-none.md"
sed 's#CAPEC: CAPEC-49#CAPEC: CAPEC-049#' "$ASD/capec-ids.md" > "$ASD/capec-bad.md"
mkdir -p "$ASD/capec" "$ASD/capecbad" "$ASD/capectext"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC CAPEC-49; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capec/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC CAPEC-4x; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecbad/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE none found — searched: NVD, CAPEC#' "$ASD/900.demo.rules" > "$ASD/capectext/900.demo.rules"
mkdir -p "$ASD/capecbare" "$ASD/capecbarebad" "$ASD/capeccat"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC-49; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecbare/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE none found; CAPEC-049#' "$ASD/900.demo.rules" > "$ASD/capecbarebad/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE none found — searched: NVD; CAPEC catalog#' "$ASD/900.demo.rules" > "$ASD/capeccat/900.demo.rules"
mkdir -p "$ASD/capeccolon" "$ASD/capecnonebare" "$ASD/capecsearch"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC: CAPEC-49; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capeccolon/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC none; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecnonebare/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC none found — searched: CAPEC-catalog; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecsearch/900.demo.rules"
run_case as-pass 0 '^PASS .*Signal' '^PASS 900\.demo\.rules: comment Sources' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/900.demo.xml" --rule "$ASD/900.demo.rules"
run_case as-explanation 0 '^PASS .*Look-alikes' '^RESULT PASS$' -- python3 "$AS" --explanation "$ASD/good.md"
run_case as-nosignal 2 'Signal\.\*\* missing' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/nosignal.md" --rule "$ASD/900.demo.xml"
run_case as-nosource 2 '^FAIL .*Sources Detection' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/nosource.md" --rule "$ASD/900.demo.xml"
run_case as-nocomment 2 '^FAIL 900\.demo\.xml: comment Attack' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/bare/900.demo.xml"
run_case as-otherid 2 'no ### subsection names rule 900' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/otherid.md" --rule "$ASD/900.demo.xml"
run_case as-usage 1 'give --explanation' -- python3 "$AS"
run_case as-tmpl-rule 2 'comment Attack: holds an unfilled placeholder' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/tmpl/900.demo.xml"
run_case as-tmpl-report 2 'Attack\.\*\* holds an unfilled placeholder' 'Sources Detection: holds an unfilled placeholder' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/tmpl-report.md"
run_case as-emptykey 2 'comment Attack: missing' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/empty/900.demo.rules"
run_case as-badxml 2 'XML does not parse' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/dash/900.demo.xml"
run_case as-noattackurl 2 'Sources Attack: needs a URL' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/noattackurl.md" --rule "$ASD/900.demo.xml"
run_case as-explanation-fail 2 'Evasions\.\*\* missing' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/noevasions.md"
run_case as-multi 0 'demo 901' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/multi.md" --rule "$ASD/900.demo.xml" --rule "$ASD/901.other.xml"
run_case as-refs-ids 0 '^PASS .*References ATT&CK: T1110\.001' '^PASS .*References CVE: CVE-2021-44228' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/refs-ids.md" --rule "$ASD/900.demo.xml"
run_case as-refs-none 0 '^PASS .*References ATT&CK: none found' '^RESULT PASS$' -- python3 "$AS" --explanation "$ASD/refs-none.md"
run_case as-norefs 2 'References\.\*\* missing' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/norefs.md" --rule "$ASD/900.demo.xml"
run_case as-nocve 2 '^FAIL .*References CVE: no line' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/nocve.md"
run_case as-badtech 2 'References ATT&CK: malformed id .T104' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/badtech.md"
run_case as-norefline 2 '^FAIL 900\.demo\.xml: comment References: missing' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/norefline/900.demo.xml"
run_case as-badcve 2 'comment References CVE: malformed id .CVE-21-1' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/badcve/900.demo.rules"
run_case as-refs-mismatch 2 'comment References: names T1046' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/otherref/900.demo.rules"
run_case as-tmpl-refs-report 2 'References ATT&CK: holds an unfilled placeholder' 'References CVE: holds an unfilled placeholder' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/tmpl-report.md"
run_case as-tmpl-refs-rule 2 'comment References: holds an unfilled placeholder' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/tmplref/900.demo.xml"
run_case as-tmpl-spec-refs 2 '^FAIL .*References ATT&CK: needs an id' '^FAIL .*References CVE: needs an id' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/tmpl-spec-refs.md"
run_case as-capec-ids 0 '^PASS .*References CAPEC: CAPEC-49' '^PASS 900\.demo\.rules: comment References CAPEC: CAPEC-49' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/capec-ids.md" --rule "$ASD/capec/900.demo.rules"
run_case as-capec-none 0 '^PASS .*References CAPEC: none found' '^RESULT PASS$' -- python3 "$AS" --explanation "$ASD/capec-none.md"
run_case as-capec-bad 2 'References CAPEC: malformed id .CAPEC-049' '^RESULT FAIL$' -- python3 "$AS" --explanation "$ASD/capec-bad.md"
run_case as-capec-badrule 2 'comment References CAPEC: malformed id .CAPEC-4x' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/capec-ids.md" --rule "$ASD/capecbad/900.demo.rules"
run_case as-capec-mismatch 2 'comment References: names CAPEC-49' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capec/900.demo.rules"
run_case as-capec-cvetext 0 '^PASS 900\.demo\.rules: comment References CVE: none found' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capectext/900.demo.rules"
run_case as-capec-bare 2 'comment References: names CAPEC-49' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capecbare/900.demo.rules"
run_case as-capec-barebad 2 'comment References CAPEC: malformed id .CAPEC-049' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capecbarebad/900.demo.rules"
run_case as-capec-catalog 0 '^PASS 900\.demo\.rules: comment References CVE: none found' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capeccat/900.demo.rules"
run_case as-capec-colon 0 '^PASS 900\.demo\.rules: comment References CAPEC: CAPEC-49' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/capec-ids.md" --rule "$ASD/capeccolon/900.demo.rules"
run_case as-capec-nonebare 2 'comment References CAPEC: needs ids' '^RESULT FAIL$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capecnonebare/900.demo.rules"
run_case as-capec-searched 0 '^PASS 900\.demo\.rules: comment References CAPEC: none found' '^RESULT PASS$' -- python3 "$AS" --report "$ASD/good.md" --rule "$ASD/capecsearch/900.demo.rules"

# --- fetch_intel.py (#71, #87): offline CAPEC STIX bundle and CVE record fixtures ----------------
cat > "$T/capec.json" <<'FIEOF'
{"type":"bundle","objects":[
 {"type":"attack-pattern","name":"Port Scanning","external_references":[
   {"source_name":"capec","external_id":"CAPEC-300","url":"https://capec.mitre.org/data/definitions/300.html"},
   {"source_name":"ATTACK","external_id":"T1046"}]},
 {"type":"attack-pattern","name":"Password Brute Forcing","external_references":[
   {"source_name":"capec","external_id":"CAPEC-49","url":"https://capec.mitre.org/data/definitions/49.html"},
   {"source_name":"ATTACK","external_id":"T1110.001"},
   {"source_name":"cwe","external_id":"CWE-307"}]}]}
FIEOF
mkdir -p "$T/fi/cve" "$T/fi/nvd"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[{"descriptions":[{"lang":"en","type":"CWE","cweId":"CWE-307","description":"CWE-307 Improper Restriction of Excessive Authentication Attempts"}]}],"references":[]}}}' > "$T/fi/cve/CVE-2099-0001.json"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[],"references":[]}}}' > "$T/fi/cve/CVE-2099-0002.json"
printf '%s\n' '{"vulnerabilities":[{"cve":{"descriptions":[{"lang":"en","value":"demo"}],"weaknesses":[{"description":[{"lang":"en","value":"NVD-CWE-noinfo"}]}],"metrics":{},"references":[]}}]}' > "$T/fi/nvd/CVE-2099-0002.json"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[{"descriptions":[{"lang":"en","type":"CWE","cweId":"CWE-79","description":"CWE-79 Improper Neutralization of Input"}]}],"references":[]}}}' > "$T/fi/cve/CVE-2099-0003.json"
FI=(env "FETCH_INTEL_CAPEC_URL=file://$T/capec.json" "FETCH_INTEL_CVE_URL=file://$T/fi/cve/{id}.json" "FETCH_INTEL_NVD_URL=file://$T/fi/nvd/{id}.json" python3 "$S/fetch_intel.py")
run_case fi-capec 0 '^## CAPEC attack patterns mapped to T1046' 'CAPEC-300 Port Scanning — https://capec.mitre.org/data/definitions/300.html' "Source: file://$T/capec.json" -- "${FI[@]}" T1046 --capec
run_case fi-capec-bundle 0 'CAPEC-300 Port Scanning' "Source: $T/capec.json" -- python3 "$S/fetch_intel.py" T1046 --capec --bundle "$T/capec.json"
run_case fi-capec-fail 3 'could not fetch T1046' -- env "FETCH_INTEL_CAPEC_URL=file://$T/no-such.json" python3 "$S/fetch_intel.py" T1046 --capec
run_case fi-capec-nontech 1 '--capec applies to an ATT&CK technique id' -- python3 "$S/fetch_intel.py" CAPEC-300 --capec
run_case fi-cve-capec 0 'CAPEC-49 Password Brute Forcing — https://capec.mitre.org/data/definitions/49.html \(via CWE-307\)' "Source: file://$T/fi/cve/CVE-2099-0001.json" "Source: file://$T/capec.json" -- "${FI[@]}" CVE-2099-0001 --capec
run_case fi-cve-nocwe 0 'CAPEC: none — the CVE-2099-0002 record names no CWE id' "Source: file://$T/fi/nvd/CVE-2099-0002.json" -- "${FI[@]}" CVE-2099-0002 --capec
run_case fi-cve-nolink 0 'CAPEC: none — no CAPEC attack pattern links to CWE-79 in this bundle' -- "${FI[@]}" CVE-2099-0003 --capec
run_case fi-cve-bundle 0 'CAPEC-49 Password Brute Forcing' "Source: $T/capec.json" -- "${FI[@]}" CVE-2099-0001 --capec --bundle "$T/capec.json"
run_case fi-cve-fail 3 'could not fetch CVE-2099-0009' -- "${FI[@]}" CVE-2099-0009 --capec
run_case fi-help 0 '^Usage:' 'CVE-2021-44228 --capec' -- python3 "$S/fetch_intel.py" --help

if [ "$FAILS" = 0 ]; then echo "RESULT PASS"; exit 0; fi
echo "RESULT FAIL ($FAILS case(s))"; exit 2
