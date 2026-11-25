#!/usr/bin/env bash
# Leak guard + review-bundle consistency: scan review bundles, the skill itself or a draft PR
# body for the SHAPES of private data and for a report that overclaims its saved outputs,
# before anything is committed or published. Run it on every bundle before it enters
# examples/ and on the text of a pull request before it is opened.
#
# Usage: check_bundle.sh [--deny-file <path>] <dir-or-file>...
#
#   --deny-file   a file outside this repository holding one forbidden term per line
#                 (the private dataset's name, its path fragment, lab or run identifiers).
#                 Each term is matched case-insensitively as a substring of every scanned
#                 file's name and content; the terms themselves are never printed. The
#                 shape checks alone cannot prove that half of the no-private-data rule:
#                 pass the deny file to cover the names only the operator knows.
#
# Leak shapes (no dataset, repository or host name is written in this script: only shapes):
#   digest        64 hexadecimal characters in a row (a capture or file checksum)
#   lab-id        an 8-digit date starting with 20, then two or more dash-separated words
#                 (the identifier a lab run gets)
#   host-path     an absolute path below a user home root (macOS or Linux) or the private
#                 temp root
#   mount-path    an absolute path below the container's capture mount
#   capture-file  a file with a capture extension (pcap, pcapng, cap): captures are never
#                 committed, a bundle describes its traces in words
#   deny-term     a line of the --deny-file
#
# Consistency (a scanned directory holding feedback.json is a review bundle):
#   - report.md's first line must be "# Rule <id> — <name>: COMPLETE|PARTIAL|WONT_FIX" and
#     the status must be no better than the worst of the saved verdicts (COMPLETE < PARTIAL)
#   - a COMPLETE or PARTIAL bundle must save recall-guard.txt and regression-diff.txt from
#     the current guard: a "GUARD recall_guard 2" line, a "PASS valgrind" line and a
#     VERDICT COMPLETE or PARTIAL line in each; a FAIL or missing verdict fails the bundle.
#     The "report type <t>" printed by the guard must equal feedback.json's report.type.
#     Its rules/ holds the fixed <id>.<name>.xml plus exactly one <id>.<name>.upstream.xml,
#     and the fixed file keeps the upstream file's name minus '.upstream' and its
#     property_id — the fix replaces the original, it is not a twin. The upstream file is
#     named 'superseded' on a README.md or report.md line that does not also name the
#     fixed file (the catalog build publishes the fixed file only when the original is
#     marked that way)
#   - a WONT_FIX bundle publishes the unchanged original only: exactly one rules/*.xml,
#     no "superseded" marker anywhere, and a candidates.txt holding the before counts plus
#     the measured after counts of every rejected candidate fix. The verdict checks above
#     do not apply to it: a FAIL regression diff or an unproven guard is what a WONT_FIX
#     report documents
#
# Output: one "<file>:<line>: <shape>" per leak hit (line 0 = the file itself or its name;
# the matched text is not printed), one "FAIL <file>: <reason>" per consistency failure,
# then "RESULT CLEAN", "RESULT LEAK (<n> hit(s))" and/or "RESULT INCONSISTENT (<n> check(s))".
# Exit: 0 clean, 2 at least one hit or consistency failure, 1 usage error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
need() { [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."; }
DENY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --deny-file) need "$@"; DENY="$2"; shift 2;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    --) shift; break;;
    *) break;;
  esac
done
[ $# -ge 1 ] || die "give at least one directory or file to scan, e.g. $0 examples/<run> skills/mmt-rule-review"
for t in "$@"; do [ -e "$t" ] || die "not found: $t"; done

DTERMS=()
if [ -n "$DENY" ]; then
  [ -f "$DENY" ] || die "--deny-file not found: $DENY"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -n "${line//[[:space:]]/}" ] && DTERMS+=("$line")
  done < "$DENY"
  echo "NOTE deny-file ${#DTERMS[@]} term(s) loaded (matched case-insensitively, never printed)"
fi

maskpath() { # $1 path -> the path, every deny term replaced by *** (a term never prints)
  local p="$1" t
  for t in ${DTERMS[@]+"${DTERMS[@]}"}; do
    p="$(awk -v p="$p" -v t="$t" 'BEGIN{lt=tolower(t);o=""
      while((i=index(tolower(p),lt))>0){o=o substr(p,1,i-1) "***";p=substr(p,i+length(t))}
      printf "%s",o p}')"
  done
  printf '%s' "$p"
}

# The patterns are assembled here so that this file does not contain what it searches for.
SL="/"
HEX='[0-9A-Fa-f]'
LEFT='(^|[^A-Za-z0-9._~-])'   # a path only counts when it starts here: absolute, not a sub-path
P_DIGEST="(^|[^0-9A-Fa-f])${HEX}{64}(\$|[^0-9A-Fa-f])"
P_LABID='(^|[^A-Za-z0-9])20[0-9]{6}-[a-z0-9]+-[a-z0-9]+'
P_HOST="${LEFT}${SL}(Users|home|private${SL}tmp)${SL}"
P_MOUNT="${LEFT}${SL}data${SL}"

HITS=0
scan() { # $1 file
  local f="$1" mf shape pattern n term
  mf="$(maskpath "$f")"
  case "$f" in
    *.pcap|*.pcapng|*.cap) echo "$mf:0: capture-file"; HITS=$((HITS+1)); return;;
  esac
  for shape in digest lab-id; do
    [ "$shape" = digest ] && pattern="$P_DIGEST" || pattern="$P_LABID"
    if printf '%s\n' "$f" | grep -qE -- "$pattern"; then echo "$mf:0: $shape"; HITS=$((HITS+1)); fi
  done
  for term in ${DTERMS[@]+"${DTERMS[@]}"}; do
    if printf '%s\n' "$f" | grep -qiF -- "$term"; then echo "$mf:0: deny-term"; HITS=$((HITS+1)); fi
  done
  for shape in digest lab-id host-path mount-path; do
    case "$shape" in digest) pattern="$P_DIGEST";; lab-id) pattern="$P_LABID";; host-path) pattern="$P_HOST";; *) pattern="$P_MOUNT";; esac
    # -I: binary files are skipped, the extension rule above covers captures
    for n in $(grep -nIE -- "$pattern" "$f" 2>/dev/null | cut -d: -f1); do
      echo "$mf:$n: $shape"; HITS=$((HITS+1))
    done
  done
  for term in ${DTERMS[@]+"${DTERMS[@]}"}; do
    for n in $(grep -niIF -- "$term" "$f" 2>/dev/null | cut -d: -f1); do
      echo "$mf:$n: deny-term"; HITS=$((HITS+1))
    done
  done
}

CFAILS=0
cfail() { echo "FAIL $(maskpath "$1"): $2"; CFAILS=$((CFAILS+1)); }
rank() { case "$1" in COMPLETE) echo 0;; PARTIAL) echo 1;; *) echo -1;; esac; }
verdict_of() { # $1 file -> COMPLETE|PARTIAL|FAIL or empty (last VERDICT line wins)
  grep -E '^VERDICT (COMPLETE|PARTIAL|FAIL)' "$1" 2>/dev/null | tail -1 | awk '{print $2}'
}

review_bundle() { # $1 directory holding feedback.json
  local B="$1" fb="$1/feedback.json" rep="$1/report.md" ftype status gfile dfile gv dv gtype worst n ups nup nfx ubn fbn marked doc uid fid
  ftype="$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1], encoding="utf-8"))["report"]["type"])
except Exception: sys.exit(1)' "$fb" 2>/dev/null)" || { cfail "$fb" "unreadable JSON or no report.type"; ftype=""; }
  status="$(head -1 "$rep" 2>/dev/null | grep -oE '(COMPLETE|PARTIAL|WONT_FIX)$')"
  head -1 "$rep" 2>/dev/null | grep -qE '^# Rule ' || status=""
  [ -n "$status" ] || { cfail "$rep" "missing, or its first line is not '# Rule <id> — <name>: COMPLETE|PARTIAL|WONT_FIX'"; return; }
  gfile="$B/recall-guard.txt"; dfile="$B/regression-diff.txt"; gv=""; dv=""
  if [ "$status" = WONT_FIX ]; then
    n="$(find "$B/rules" -name '*.xml' -type f 2>/dev/null | wc -l | tr -d ' ')"
    [ "$n" = "1" ] || cfail "$B/rules" "a WONT_FIX bundle publishes the unchanged original rule only ($n xml file(s), want 1)"
    grep -rqil 'superseded' "$B" 2>/dev/null && cfail "$B" "a file says 'superseded': WONT_FIX publishes the unchanged original, nothing is superseded"
    [ -f "$B/candidates.txt" ] || cfail "$B/candidates.txt" "missing: a WONT_FIX bundle keeps the before counts and the measured after counts of every rejected candidate fix"
    [ "$(grep -c '^## candidate ' "$B/candidates.txt" 2>/dev/null)" -ge 2 ] || cfail "$B/candidates.txt" "needs the '## candidate original' section (before counts) plus at least one rejected candidate's measured after counts"
  else
    [ -f "$gfile" ] || cfail "$gfile" "missing: a $status review saves the recall_guard run"
    [ -f "$dfile" ] || cfail "$dfile" "missing: a $status review saves the regression diff"
    # rules/ holds the fixed <id>.<name>.xml plus exactly one superseded original
    # <id>.<name>.upstream.xml, marked 'superseded' on a README.md or report.md
    # line that does not also name the fixed file (the catalog build publishes the
    # fixed file only when the original is marked that way).
    ups="$(find "$B/rules" -name '*.upstream.xml' -type f 2>/dev/null)"
    nup="$(printf '%s\n' "$ups" | grep -c '\.upstream\.xml')"
    [ "$nup" = "1" ] || cfail "$B/rules" "a $status bundle keeps exactly one superseded original, <id>.<name>.upstream.xml ($nup upstream.xml file(s) found)"
    nfx="$(find "$B/rules" -name '*.xml' -type f ! -name '*.upstream.xml' 2>/dev/null | wc -l | tr -d ' ')"
    [ "$nfx" = "1" ] || cfail "$B/rules" "a $status bundle publishes the fixed rule <id>.<name>.xml ($nfx non-upstream .xml file(s) found)"
    if [ "$nup" = "1" ]; then
      ubn="$(basename "$ups")"; fbn="${ubn%.upstream.xml}.xml"
      # the fix replaces the original, so it keeps its file name and property_id:
      # rules/<id>.<name>.xml beside <id>.<name>.upstream.xml — never a twin like fixed.xml
      [ -f "$B/rules/$fbn" ] || cfail "$B/rules/$fbn" "missing: the fixed rule keeps the original's file name $fbn, beside $ubn"
      if [ -f "$B/rules/$fbn" ]; then
        uid="$(grep -oE 'property_id="[0-9]+"' "$ups" | head -1 | cut -d'"' -f2)"
        fid="$(grep -oE 'property_id="[0-9]+"' "$B/rules/$fbn" | head -1 | cut -d'"' -f2)"
        [ -n "$fid" ] && [ "$fid" = "$uid" ] || cfail "$B/rules/$fbn" "property_id ${fid:-none} is not the superseded original's ${uid:-none}: the fix keeps the original's id and file name"
      fi
      marked=0
      for doc in "$B/README.md" "$B/report.md"; do
        [ -f "$doc" ] || continue
        grep -iF 'superseded' "$doc" | grep -F "$ubn" | grep -qvF "$fbn" && marked=1
      done
      [ "$marked" = 1 ] || cfail "$B/README.md" "no README.md or report.md line names $ubn 'superseded' without also naming the fixed file $fbn"
    fi
  fi
  if [ -f "$gfile" ]; then
    grep -q '^GUARD recall_guard 2$' "$gfile" || cfail "$gfile" "no 'GUARD recall_guard 2' line: the saved output comes from an older guard; re-measure"
    [ "$status" = WONT_FIX ] || grep -q '^PASS valgrind ' "$gfile" || cfail "$gfile" "no 'PASS valgrind' line: re-measure with --valgrind in the container"
    gtype="$(grep -oE 'report type [a-z_]+' "$gfile" | head -1 | awk '{print $3}')"
    [ -n "$gtype" ] || cfail "$gfile" "no 'report type <t>' line: re-measure with the current guard"
    [ -n "$ftype" ] && [ -n "$gtype" ] && [ "$gtype" != "$ftype" ] && cfail "$gfile" "the guard ran as report type '$gtype' but feedback.json reports '$ftype'"
    if [ "$status" != WONT_FIX ]; then
      gv="$(verdict_of "$gfile")"
      case "$gv" in COMPLETE|PARTIAL) ;; *) cfail "$gfile" "no VERDICT COMPLETE|PARTIAL line${gv:+ (found $gv)}: a FAIL or missing verdict cannot support a $status report";; esac
    fi
  fi
  if [ "$status" != WONT_FIX ] && [ -f "$dfile" ]; then
    dv="$(verdict_of "$dfile")"
    case "$dv" in COMPLETE|PARTIAL) ;; *) cfail "$dfile" "no VERDICT COMPLETE|PARTIAL line${dv:+ (found $dv)}: a FAIL or missing verdict cannot support a $status report";; esac
  fi
  if [ -n "$gv" ] && [ -n "$dv" ]; then
    worst="$gv"; [ "$(rank "$dv")" -gt "$(rank "$gv")" ] && worst="$dv"
    [ "$(rank "$status")" -lt "$(rank "$worst")" ] && cfail "$rep" "status $status is better than the worst saved verdict $worst: report the worst of guard and regression, or worse"
  fi
}

for t in "$@"; do
  if [ -d "$t" ]; then
    while IFS= read -r f; do scan "$f"; done < <(find "$t" -type f -not -path '*/.git/*' | LC_ALL=C sort)
    [ -f "$t/feedback.json" ] && review_bundle "$t"
  else
    scan "$t"
    [ "$(basename "$t")" = "feedback.json" ] && review_bundle "$(dirname "$t")"
  fi
done
rc=0
if [ "$HITS" -gt 0 ]; then echo "RESULT LEAK ($HITS hit(s))"; rc=2; fi
if [ "$CFAILS" -gt 0 ]; then echo "RESULT INCONSISTENT ($CFAILS check(s))"; rc=2; fi
[ "$rc" = 0 ] && echo "RESULT CLEAN"
exit "$rc"
