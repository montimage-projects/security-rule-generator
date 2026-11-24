#!/usr/bin/env bash
# Recall guard: replay the ORIGINAL and the FIXED version of one mmt-security rule over the same
# traces and decide whether the fix may be called COMPLETE. A fix never weakens detection silently.
#
# Usage:
#   recall_guard.sh --original orig.xml --fixed fixed.xml --id 1 \
#                   --fix-class <logic|threshold|state|attribute|tuning> \
#                   [--attack <label>=<pcap>]... [--benign <label>=<pcap>]... \
#                   [--boundary-attack <label>=<pcap>]... \
#                   [--expect-attack <label>=<n> --reason "<text>"]... \
#                   [--known-evasion "<text>"]... [--valgrind] [--keep]
#
#   --attack           a trace the rule must detect
#   --benign           a trace the rule must stay silent on (the reported false positive)
#   --boundary-attack  an attack trace that sits between the old and the new threshold; needed
#                      for --fix-class threshold, counted as an attack trace everywhere else
#   --expect-attack    the alert count the fixed rule must reach on that attack trace, with the
#                      written --reason right after it: the expected count of a false-negative
#                      report, or an accepted lower count (for example de-duplication)
#   --known-evasion    an evasion of the fixed rule that a trace shows or that no trace covers
#   --valgrind         run the fixed rule under valgrind (memory errors stop the run)
#
# Each rule is compiled in isolation (the fixed one with -Werror) and replayed with the test bed's
# own compile_rule / mmt_sec_standalone. Output: PASS|FAIL|NOTE lines, one "TRACE <label> <kind>
# <before> <after>" line per trace (alert counts of the rule id; only labels are printed, never
# file paths), then one verdict line:
#   VERDICT COMPLETE           every attack trace keeps its alerts, every benign trace is silent
#   VERDICT PARTIAL (<codes>)  with one or more of
#     RECALL_UNTESTED      no attack trace, or the original gives 0 alerts on an attack trace
#                          that has no --expect-attack
#     RECALL_LOSS          an attack trace alerts less than before, without --expect-attack
#     EXPECT_NOT_MET       an attack trace stays below its --expect-attack count
#     FP_REMAINS           a benign trace still alerts
#     FP_UNTESTED          no benign trace
#     THRESHOLD_UNBOUNDED  --fix-class threshold without a boundary trace that still alerts
#     KNOWN_EVASION        a --known-evasion was given
# No verdict is printed when the measurement itself is not valid:
#   ORIGINAL_DOES_NOT_COMPILE / FIXED_DOES_NOT_COMPILE, a non-zero engine exit, a missing alert file.
# Exit: 0 COMPLETE, 2 PARTIAL, 1 usage/environment error (no verdict).
# Env: MMT_SEC_REPO (default: git top-level), MMT_DPI_DIR (default /opt/mmt/dpi).
set -u

die() { echo "Error: $*" >&2; exit 1; }
need() { [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."; }
LABEL_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
FIX_CLASSES="logic threshold state attribute tuning"

ORIG="" ; FIXED="" ; ID="" ; CLASS="" ; VALGRIND=0 ; KEEP=0 ; PENDING=-1
T_LABEL=() ; T_KIND=() ; T_PCAP=() ; T_BEFORE=() ; T_AFTER=()
E_LABEL=() ; E_N=() ; E_REASON=() ; EVASIONS=()
add_trace() { # $1 kind, $2 "<label>=<pcap>"
  local label="${2%%=*}" pcap="${2#*=}" l
  case "$2" in *=*) ;; *) die "--$1 takes <label>=<pcap>, e.g. --$1 password-guessing=traces/a.pcap";; esac
  [[ "$label" =~ $LABEL_RE ]] || die "--$1: the label before '=' is not valid: letters, digits, '.', '_' and '-' only, at most 64 (it is printed in reports instead of the file path)"
  for l in ${T_LABEL[@]+"${T_LABEL[@]}"}; do [ "$l" = "$label" ] && die "label '$label' is used twice; give every trace its own label"; done
  [ -f "$pcap" ] || die "the pcap of trace '$label' was not found"
  T_LABEL+=("$label"); T_KIND+=("$1"); T_PCAP+=("$(cd "$(dirname "$pcap")" && pwd)/$(basename "$pcap")")
}
while [ $# -gt 0 ]; do
  case "$1" in
    --original) need "$@"; ORIG="$2"; shift 2;;
    --fixed) need "$@"; FIXED="$2"; shift 2;;
    --id) need "$@"; ID="$2"; shift 2;;
    --fix-class) need "$@"; CLASS="$2"; shift 2;;
    --attack) need "$@"; add_trace attack "$2"; shift 2;;
    --benign) need "$@"; add_trace benign "$2"; shift 2;;
    --boundary-attack) need "$@"; add_trace boundary "$2"; shift 2;;
    --expect-attack) need "$@"
      case "$2" in *=*) ;; *) die "--expect-attack takes <label>=<n>, e.g. --expect-attack lookups=10 --reason \"ten lookups in the trace\"";; esac
      [[ "${2#*=}" =~ ^[1-9][0-9]*$ ]] || die "--expect-attack ${2%%=*}: the count must be a number >= 1 (an attack trace expected to give 0 alerts is a lost trace)"
      E_LABEL+=("${2%%=*}"); E_N+=("${2#*=}"); E_REASON+=(""); PENDING=$(( ${#E_LABEL[@]} - 1 )); shift 2;;
    --reason) need "$@"
      [ "$PENDING" -ge 0 ] || die "--reason must come right after the --expect-attack it explains"
      [ -n "$2" ] || die "--reason must not be empty"
      E_REASON[$PENDING]="$2"; PENDING=-1; shift 2;;
    --known-evasion) need "$@"; [ -n "$2" ] || die "--known-evasion must not be empty"; EVASIONS+=("$2"); shift 2;;
    --valgrind) VALGRIND=1; shift;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$ORIG" ] || die "missing --original <file.xml>: the rule as fetched from its origin"
[ -n "$FIXED" ] || die "missing --fixed <file.xml>: the candidate fix"
[ -f "$ORIG" ] || die "--original rule file not found"
[ -f "$FIXED" ] || die "--fixed rule file not found"
[[ "$ID" =~ ^[0-9]+$ ]] || die "missing or non-numeric --id <property_id>"
[ -n "$CLASS" ] || die "missing --fix-class: say what kind of fix this is, one of: $FIX_CLASSES (there is no default; 'threshold' needs a --boundary-attack trace)"
case " $FIX_CLASSES " in *" $CLASS "*) ;; *) die "--fix-class '$CLASS' is not known; use one of: $FIX_CLASSES";; esac
grep -q "property_id=\"$ID\"" "$ORIG" || die "property_id=\"$ID\" not found in the --original rule"
grep -q "property_id=\"$ID\"" "$FIXED" || die "property_id=\"$ID\" not found in the --fixed rule; a fix keeps the rule id"
kind_of() { # $1 label -> prints the kind, or nothing
  local i=0
  while [ "$i" -lt "${#T_LABEL[@]}" ]; do [ "${T_LABEL[$i]}" = "$1" ] && { echo "${T_KIND[$i]}"; return; }; i=$((i+1)); done
}
i=0
while [ "$i" -lt "${#E_LABEL[@]}" ]; do
  [ -n "${E_REASON[$i]}" ] || die "--expect-attack ${E_LABEL[$i]}=${E_N[$i]} has no --reason \"<text>\"; write why that count is the right one"
  case "$(kind_of "${E_LABEL[$i]}")" in
    attack|boundary) ;;
    *) die "--expect-attack ${E_LABEL[$i]}: no --attack or --boundary-attack trace has that label";;
  esac
  i=$((i+1))
done
if [ "$VALGRIND" = 1 ] && ! command -v valgrind >/dev/null; then
  echo "NOTE valgrind  not installed: memory check UNTESTED (install with: sudo apt-get install valgrind)"; VALGRIND=0
fi

REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
export LD_LIBRARY_PATH="${MMT_DPI_DIR:-/opt/mmt/dpi}/lib:${LD_LIBRARY_PATH:-}"
for b in compile_rule mmt_sec_standalone rule_info; do
  [ -x "$REPO/$b" ] || die "$REPO/$b not built. Run 'make compile_rule standalone rule_info' in $REPO (needs MMT-DPI in ${MMT_DPI_DIR:-/opt/mmt/dpi}), or set MMT_SEC_REPO."
done
ORIG_ABS="$(cd "$(dirname "$ORIG")" && pwd)/$(basename "$ORIG")"
FIXED_ABS="$(cd "$(dirname "$FIXED")" && pwd)/$(basename "$FIXED")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/mmt-recall-guard.XXXXXX")" || die "cannot create a temp dir"
mkdir -p "$WORK/orig/rules" "$WORK/fixed/rules" "$WORK/sanity/rules" "$WORK/sanity/out"
cleanup() { [ "$KEEP" = 1 ] && echo "work dir kept: $WORK" || rm -rf "$WORK"; }
trap cleanup EXIT
# show_log FILE [PCAP LABEL]: the log tail with every path replaced, so that saved output never
# carries a capture or host path.
show_log() {
  local line
  tail -12 "$1" | while IFS= read -r line; do
    [ $# -ge 3 ] && line="${line//"$2"/<$3>}"
    line="${line//"$WORK"/<work>}"; line="${line//"$REPO"/<testbed>}"
    printf '     | %s\n' "$line"
  done
}

# 0. engine sanity, as in mmt-rule-generator's test_rule.sh: a stale or ABI-mismatched engine
#    crashes on every pcap, and that must never be read as "0 alerts".
SANITY_PCAP="$(ls -1 "$REPO"/check/pcap/*.pcap 2>/dev/null | head -1)"
if [ -n "$SANITY_PCAP" ]; then
  ( cd "$WORK/sanity" && "$REPO/mmt_sec_standalone" -t "$SANITY_PCAP" -f "$WORK/sanity/out/" ) >"$WORK/sanity.log" 2>&1
else
  ( cd "$WORK/sanity" && "$REPO/mmt_sec_standalone" -l ) >"$WORK/sanity.log" 2>&1
fi
SANITY_RC=$?
if [ "$SANITY_RC" -ne 0 ]; then
  echo "Error: mmt_sec_standalone crashes on baseline traffic (exit=$SANITY_RC): environment, not the rule." >&2
  echo "       Rebuild it inside the container: 'make compile_rule rule_info standalone' in the test bed." >&2
  show_log "$WORK/sanity.log" >&2
  exit 1
fi
printf 'PASS %-9s %s\n' sanity "engine baseline run exit=0"

# 1. compile each version alone. compile_rule exits 0 even when gcc fails: judge by output + .so.
compile() { # $1 orig|fixed, $2 xml, $3 extra flag ("" or -Werror), $4 bad-output regex
  local so="$WORK/$1/rules/$ID.so"
  if [ -n "$3" ]; then ( cd "$WORK/$1" && "$REPO/compile_rule" "$so" "$2" "$3" ) >"$WORK/$1/compile.log" 2>&1
  else ( cd "$WORK/$1" && "$REPO/compile_rule" "$so" "$2" ) >"$WORK/$1/compile.log" 2>&1; fi
  [ -f "$so" ] && ! grep -qE "$4" "$WORK/$1/compile.log" || return 1
  ( cd "$WORK/$1" && "$REPO/rule_info" "$so" ) >"$WORK/$1/info.log" 2>&1
  grep -q "Rule id: $ID\$" "$WORK/$1/info.log" || { echo "rule_info does not list rule id $ID" >>"$WORK/$1/compile.log"; return 1; }
}
if ! compile orig "$ORIG_ABS" "" 'ERROR_SEC|HALT_SEC|error:'; then
  echo "ORIGINAL_DOES_NOT_COMPILE rule $ID: nothing to compare the fix with. Check the origin and the engine version of the test bed."
  show_log "$WORK/orig/compile.log"
  exit 1
fi
printf 'PASS %-9s %s\n' compile "original rule $ID built"
if ! compile fixed "$FIXED_ABS" "-Werror" 'ERROR_SEC|HALT_SEC|warning:|error:'; then
  echo "FIXED_DOES_NOT_COMPILE rule $ID: fix the rule first (mmt-rule-generator's test_rule.sh shows the full compile checks)."
  show_log "$WORK/fixed/compile.log"
  exit 1
fi
printf 'PASS %-9s %s\n' compile "fixed rule $ID built with -Werror"

# 2. replay. A non-zero engine exit or a missing alert file is an environment error, never a 0.
run_engine() { # $1 orig|fixed, $2 trace index -> COUNT
  local side="$1" i="$2" out="$WORK/$1/out/$2" vg="" rc
  mkdir -p "$out"
  [ "$VALGRIND" = 1 ] && [ "$side" = fixed ] && vg="valgrind --error-exitcode=99 --leak-check=no -q"
  ( cd "$WORK/$side" && $vg "$REPO/mmt_sec_standalone" -t "${T_PCAP[$i]}" -f "$out/" ) >"$out.log" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ] || ! ls "$out"/mmt-security*.csv >/dev/null 2>&1; then
    local what="original"; [ "$side" = fixed ] && what="fixed"
    if [ "$rc" -eq 0 ]; then echo "Error: the engine wrote no alert file for trace '${T_LABEL[$i]}' with the $what rule: the run is not a measurement." >&2
    elif [ "$rc" -eq 99 ] && [ -n "$vg" ]; then echo "Error: valgrind reports a memory error on trace '${T_LABEL[$i]}' with the fixed rule (exit=99): no verdict." >&2
    else echo "Error: engine exit=$rc on trace '${T_LABEL[$i]}' with the $what rule: a crash is not '0 alerts', no verdict." >&2; fi
    show_log "$out.log" "${T_PCAP[$i]}" "${T_LABEL[$i]}" >&2
    exit 1
  fi
  COUNT="$(cat "$out"/mmt-security*.csv | awk -F, -v id="$ID" '$5==id' | wc -l | tr -d ' ')"
}
i=0
while [ "$i" -lt "${#T_LABEL[@]}" ]; do
  run_engine orig "$i"; T_BEFORE+=("$COUNT")
  run_engine fixed "$i"; T_AFTER+=("$COUNT")
  i=$((i+1))
done

# 3. table + verdict
REASONS=""
partial() { case " $REASONS " in *" $1 "*) ;; *) REASONS="$REASONS $1";; esac; }
pass() { printf 'PASS %-9s %s\n' "$1" "$2"; }
fail() { printf 'FAIL %-9s %s (%s)\n' "$1" "$2" "$3"; partial "$3"; }
note() { printf 'NOTE %-9s %s\n' "$1" "$2"; }
echo "-- rule $ID, fix class $CLASS: alerts per trace (before = original rule, after = fixed rule)"
printf -- '--    %-24s %-9s %6s %6s\n' label kind before after
i=0
while [ "$i" -lt "${#T_LABEL[@]}" ]; do
  printf 'TRACE %-24s %-9s %6s %6s\n' "${T_LABEL[$i]}" "${T_KIND[$i]}" "${T_BEFORE[$i]}" "${T_AFTER[$i]}"
  i=$((i+1))
done
N_ATTACK=0 ; N_BENIGN=0 ; BOUNDED=""
i=0
while [ "$i" -lt "${#T_LABEL[@]}" ]; do
  l="${T_LABEL[$i]}"; b="${T_BEFORE[$i]}"; a="${T_AFTER[$i]}"
  if [ "${T_KIND[$i]}" = benign ]; then
    N_BENIGN=$((N_BENIGN+1))
    [ "$b" -eq 0 ] && note benign "$l: the original rule gives 0 alerts, so this trace does not reproduce the false positive"
    if [ "$a" -eq 0 ]; then pass benign "$l: $b -> 0 alert(s)"; else fail benign "$l: $b -> $a alert(s), the false positive is not removed" FP_REMAINS; fi
  else
    N_ATTACK=$((N_ATTACK+1))
    want="" ; j=0
    while [ "$j" -lt "${#E_LABEL[@]}" ]; do [ "${E_LABEL[$j]}" = "$l" ] && { want="${E_N[$j]}"; why="${E_REASON[$j]}"; }; j=$((j+1)); done
    if [ -n "$want" ]; then
      note expect "$l: >= $want alert(s) expected; reason given: $why"
      if [ "$a" -ge "$want" ]; then pass recall "$l: $b -> $a alert(s), expected >= $want"
      else fail recall "$l: $b -> $a alert(s), expected >= $want" EXPECT_NOT_MET; fi
    elif [ "$b" -eq 0 ]; then
      fail recall "$l: the original rule gives 0 alerts (after: $a) and no --expect-attack states what the fix must reach" RECALL_UNTESTED
    elif [ "$a" -lt "$b" ]; then
      fail recall "$l: $b -> $a alert(s), detection reduced" RECALL_LOSS
    else
      pass recall "$l: $b -> $a alert(s)"
    fi
    [ "${T_KIND[$i]}" = boundary ] && [ "$a" -ge 1 ] && BOUNDED="$BOUNDED $l"
  fi
  i=$((i+1))
done
[ "$N_ATTACK" -gt 0 ] || fail recall "no --attack trace given: detection after the fix is not measured" RECALL_UNTESTED
[ "$N_BENIGN" -gt 0 ] || fail benign "no --benign trace given: false positives are not measured" FP_UNTESTED
if [ "$CLASS" = threshold ]; then
  if [ -n "$BOUNDED" ]; then pass threshold "boundary trace(s) still alert:$BOUNDED (the operator states they sit between the old and the new threshold)"
  else fail threshold "a threshold change needs a --boundary-attack trace between the old and the new threshold that still alerts" THRESHOLD_UNBOUNDED; fi
fi
for e in ${EVASIONS[@]+"${EVASIONS[@]}"}; do fail evasion "$e" KNOWN_EVASION; done
if [ -z "$REASONS" ]; then echo "VERDICT COMPLETE"; exit 0; fi
echo "VERDICT PARTIAL ($(echo $REASONS | sed 's/ /, /g'))"
exit 2
