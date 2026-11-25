#!/usr/bin/env bash
# Recall guard: replay the ORIGINAL and the FIXED version of one mmt-security rule over the same
# traces and decide whether the fix may be called COMPLETE. A fix never weakens detection silently.
#
# Usage:
#   recall_guard.sh --original orig.xml --fixed fixed.xml --id 1 \
#                   --fix-class <logic|threshold|state|attribute|tuning> \
#                   --report-type <false_positive|false_negative> \
#                   [--moves-threshold] \
#                   [--attack <label>=<pcap>]... [--benign <label>=<pcap>]... \
#                   [--silent <label>=<pcap>]... [--boundary-attack <label>=<pcap>]... \
#                   [--evasion-attack <label>=<pcap>]... \
#                   [--expect-attack <label>=<n> --reason "<text>"]... \
#                   [--known-evasion "<text>"]... [--valgrind] [--keep]
#
#   --report-type    the kind of complaint the run answers: false_positive needs at least
#                    one --benign trace the original alerts on (the reported false
#                    positive, reproduced); false_negative needs at least one attack
#                    trace whose --expect-attack sits above the original's count (the
#                    reported miss, reproduced)
#   --attack           a trace the rule must detect
#   --benign           benign traffic of the kind the rule watches; the rule must stay silent
#                      on it (the reported false positive goes here)
#   --silent           traffic of another rule (another attack, another scan type); this rule
#                      must stay silent on it. It does not stand in for a --benign trace.
#   --boundary-attack  an attack trace that sits between the old and the new threshold; needed
#                      when a threshold moves, counted as an attack trace everywhere else
#   --evasion-attack   an attack trace shown as evidence of a known evasion: listed in the
#                      table, not expected to alert. Needs at least one --known-evasion, so the
#                      verdict is PARTIAL at best. Takes no --expect-attack.
#   --expect-attack    the alert count the fixed rule must reach on that attack trace, with the
#                      written --reason right after it: the expected count of a false-negative
#                      report, or a lower count the operator accepts (for example
#                      de-duplication). A count below the original's never yields COMPLETE
#                      (ALERTS_REDUCED)
#   --known-evasion    an evasion of the fixed rule that a trace shows or that no trace covers
#   --moves-threshold  the fix also moves a count or a time limit, whatever its --fix-class;
#                      the boundary-trace rule then applies (--fix-class threshold implies it)
#   --valgrind         run the fixed rule under valgrind (memory errors stop the run)
#
# Each rule is compiled in isolation (the fixed one with -Werror) and replayed with the test bed's
# own compile_rule / mmt_sec_standalone. The first output line is always "GUARD recall_guard 2":
# a saved run carries the semantics version it was measured with. Then PASS|FAIL|NOTE lines, one
# "TRACE <label> <kind> <before> <after>" line per trace (alert counts of the rule id; only
# labels are printed, never file paths; kind is attack, boundary, evasion, benign or silent),
# then one verdict line.
# With --valgrind a "PASS valgrind  <n> run(s) clean" line proves the memory check ran; without
# valgrind installed a "NOTE valgrind ... UNTESTED" line says it did not.
#   VERDICT COMPLETE           every attack trace keeps its alerts, every benign trace is silent
#   VERDICT PARTIAL (<codes>)  with one or more of
#     RECALL_UNTESTED      no attack trace, or the original gives 0 alerts on an attack trace
#                          that has no --expect-attack
#     RECALL_LOSS          an attack or evasion trace alerts less than before, without
#                          --expect-attack
#     EXPECT_NOT_MET       an attack trace stays below its --expect-attack count
#     ALERTS_REDUCED       an --expect-attack below the original's count on an attack trace:
#                          the accepted fix is weaker than the original there
#     FP_REMAINS           a benign or silent trace alerted before and still alerts
#     NEW_FALSE_POSITIVE   a benign or silent trace goes from 0 alerts to some: the fix
#                          introduced a false positive
#     FP_UNTESTED          no benign trace
#     FP_NOT_REPRODUCED    --report-type false_positive and no --benign trace reproduces
#                          the reported false positive (the original stays silent on all)
#     FN_NOT_REPRODUCED    --report-type false_negative and no attack trace has an
#                          --expect-attack above the original's count
#     THRESHOLD_UNBOUNDED  --fix-class threshold or --moves-threshold without a boundary trace
#                          that still alerts
#     KNOWN_EVASION        a --known-evasion was given
# No verdict is printed when the measurement itself is not valid:
#   ORIGINAL_DOES_NOT_COMPILE / FIXED_DOES_NOT_COMPILE, a non-zero engine exit, a missing alert file.
# Exit: 0 COMPLETE, 2 PARTIAL, 1 usage/environment error (no verdict).
# Env: MMT_SEC_REPO (default: git top-level), MMT_DPI_DIR (default /opt/mmt/dpi).
set -u

echo "GUARD recall_guard 2"

die() { echo "Error: $*" >&2; exit 1; }
need() { [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."; }
LABEL_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
FIX_CLASSES="logic threshold state attribute tuning"

ORIG="" ; FIXED="" ; ID="" ; CLASS="" ; RTYPE="" ; VALGRIND=0 ; KEEP=0 ; PENDING=-1 ; MOVES=0
T_LABEL=() ; T_KIND=() ; T_PCAP=() ; T_BEFORE=() ; T_AFTER=()
E_LABEL=() ; E_N=() ; E_REASON=() ; EVASIONS=()
add_trace() { # $1 kind, $2 "<label>=<pcap>"
  local label="${2%%=*}" pcap="${2#*=}" l flag="$1"
  case "$1" in boundary|evasion) flag="$1-attack";; esac
  case "$2" in *=*) ;; *) die "--$flag takes <label>=<pcap>, e.g. --$flag password-guessing=traces/a.pcap";; esac
  [[ "$label" =~ $LABEL_RE ]] || die "--$flag: the label before '=' is not valid: letters, digits, '.', '_' and '-' only, at most 64 (it is printed in reports instead of the file path)"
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
    --report-type) need "$@"; RTYPE="$2"; shift 2;;
    --attack) need "$@"; add_trace attack "$2"; shift 2;;
    --benign) need "$@"; add_trace benign "$2"; shift 2;;
    --silent) need "$@"; add_trace silent "$2"; shift 2;;
    --boundary-attack) need "$@"; add_trace boundary "$2"; shift 2;;
    --evasion-attack) need "$@"; add_trace evasion "$2"; shift 2;;
    --moves-threshold) MOVES=1; shift;;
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
[ -n "$CLASS" ] || die "missing --fix-class: say what kind of fix this is, one of: $FIX_CLASSES (there is no default; 'threshold' needs a --boundary-attack trace; add --moves-threshold when a fix of another class also moves a count or a time limit)"
case " $FIX_CLASSES " in *" $CLASS "*) ;; *) die "--fix-class '$CLASS' is not known; use one of: $FIX_CLASSES";; esac
[ -n "$RTYPE" ] || die "missing --report-type: the complaint this run answers, one of: false_positive, false_negative (a false_positive run must reproduce the reported alert on a --benign trace, a false_negative run must set an --expect-attack above the original's count on an attack trace)"
case "$RTYPE" in false_positive|false_negative) ;; *) die "--report-type '$RTYPE' is not known; use false_positive or false_negative";; esac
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
    evasion) die "--expect-attack ${E_LABEL[$i]}: an --evasion-attack trace takes no expected count; pass it as --attack if the fixed rule must detect it";;
    *) die "--expect-attack ${E_LABEL[$i]}: no --attack or --boundary-attack trace has that label";;
  esac
  i=$((i+1))
done
i=0
while [ "$i" -lt "${#T_LABEL[@]}" ]; do
  [ "${T_KIND[$i]}" = evasion ] && [ "${#EVASIONS[@]}" -eq 0 ] && die "--evasion-attack ${T_LABEL[$i]} needs at least one --known-evasion \"<text>\" that says which evasion the trace shows"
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
# every fixed-rule run above went through valgrind and returned 0, or the script has stopped
if [ "$VALGRIND" = 1 ]; then
  if [ "$i" -gt 0 ]; then printf 'PASS %-9s %s\n' valgrind "$i run(s) clean (fixed rule, one per trace)"
  else printf 'NOTE %-9s %s\n' valgrind "no trace given: memory check UNTESTED"; fi
fi

# 3. table + verdict
REASONS=""
partial() { case " $REASONS " in *" $1 "*) ;; *) REASONS="$REASONS $1";; esac; }
pass() { printf 'PASS %-9s %s\n' "$1" "$2"; }
fail() { printf 'FAIL %-9s %s (%s)\n' "$1" "$2" "$3"; partial "$3"; }
note() { printf 'NOTE %-9s %s\n' "$1" "$2"; }
echo "-- rule $ID, fix class $CLASS, report type $RTYPE: alerts per trace (before = original rule, after = fixed rule)"
printf -- '--    %-24s %-9s %6s %6s\n' label kind before after
i=0
while [ "$i" -lt "${#T_LABEL[@]}" ]; do
  printf 'TRACE %-24s %-9s %6s %6s\n' "${T_LABEL[$i]}" "${T_KIND[$i]}" "${T_BEFORE[$i]}" "${T_AFTER[$i]}"
  i=$((i+1))
done
N_ATTACK=0 ; N_BENIGN=0 ; N_FPREPRO=0 ; N_FNREPRO=0 ; BOUNDED=""
i=0
while [ "$i" -lt "${#T_LABEL[@]}" ]; do
  l="${T_LABEL[$i]}"; b="${T_BEFORE[$i]}"; a="${T_AFTER[$i]}"
  k="${T_KIND[$i]}"
  if [ "$k" = benign ] || [ "$k" = silent ]; then
    if [ "$k" = benign ]; then
      N_BENIGN=$((N_BENIGN+1))
      [ "$b" -gt 0 ] && N_FPREPRO=$((N_FPREPRO+1))
    fi
    if [ "$a" -eq 0 ] && [ "$b" -eq 0 ]; then note "$k" "$l: 0 -> 0 alert(s), silent before and after"
    elif [ "$a" -eq 0 ]; then pass "$k" "$l: $b -> 0 alert(s)"
    elif [ "$b" -eq 0 ]; then fail "$k" "$l: 0 -> $a alert(s), a new false positive introduced by the fix" NEW_FALSE_POSITIVE
    else fail "$k" "$l: $b -> $a alert(s), the rule still alerts on this trace" FP_REMAINS; fi
  elif [ "$k" = evasion ]; then
    if [ "$b" -gt 0 ] && [ "$a" -lt "$b" ]; then fail recall "$l: $b -> $a alert(s), detection reduced on an evasion trace" RECALL_LOSS
    else note evasion "$l: $b -> $a alert(s), evidence of a known evasion (see the FAIL evasion lines)"; fi
  else
    N_ATTACK=$((N_ATTACK+1))
    want="" ; j=0
    while [ "$j" -lt "${#E_LABEL[@]}" ]; do [ "${E_LABEL[$j]}" = "$l" ] && { want="${E_N[$j]}"; why="${E_REASON[$j]}"; }; j=$((j+1)); done
    if [ -n "$want" ]; then
      [ "$want" -gt "$b" ] && N_FNREPRO=$((N_FNREPRO+1))
      note expect "$l: >= $want alert(s) expected; reason given: $why"
      if [ "$a" -ge "$want" ]; then pass recall "$l: $b -> $a alert(s), expected >= $want"
      else fail recall "$l: $b -> $a alert(s), expected >= $want" EXPECT_NOT_MET; fi
      if [ "$want" -lt "$b" ]; then fail expect "$l: the expected count $want accepts fewer alerts than the original's $b: the fix is weaker than the original on this trace" ALERTS_REDUCED; fi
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
if [ "$RTYPE" = false_positive ]; then
  [ "$N_FPREPRO" -gt 0 ] || fail report-type "false_positive report: the original rule gives 0 alerts on every --benign trace, so the reported false positive is not reproduced" FP_NOT_REPRODUCED
else
  [ "$N_FNREPRO" -gt 0 ] || fail report-type "false_negative report: no attack trace has an --expect-attack above the original's count, so the reported miss is not reproduced" FN_NOT_REPRODUCED
fi
if [ "$CLASS" = threshold ] || [ "$MOVES" = 1 ]; then
  if [ -n "$BOUNDED" ]; then pass threshold "boundary trace(s) still alert:$BOUNDED (the operator states they sit between the old and the new threshold)"
  else fail threshold "a moved threshold needs a --boundary-attack trace between the old and the new threshold that still alerts" THRESHOLD_UNBOUNDED; fi
fi
for e in ${EVASIONS[@]+"${EVASIONS[@]}"}; do fail evasion "$e" KNOWN_EVASION; done
if [ -z "$REASONS" ]; then echo "VERDICT COMPLETE"; exit 0; fi
echo "VERDICT PARTIAL ($(echo $REASONS | sed 's/ /, /g'))"
exit 2
