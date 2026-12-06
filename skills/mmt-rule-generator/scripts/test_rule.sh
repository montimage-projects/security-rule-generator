#!/usr/bin/env bash
# Compile one mmt-security rule XML in isolation and run it against pcaps.
#
# Usage:
#   test_rule.sh --rule rules/230.foo.xml --id 230 \
#                [--attack a.pcap]... [--benign b.pcap]... [--min-alerts N] [--valgrind] [--keep]
#                [--profiles rule-test [--cyberlab DIR]] [--label K=V]... [--max-parallel N]
#   --label K=V (repeatable) and --max-parallel N matter only when MMT_SEC_REPO is a dir made by
#   mmt_shim.sh install: they are exported as SRG_DOCKER_LABEL / SRG_MAX_CONTAINERS, so every container
#   the shim starts for this run carries the labels and at most N run at once (scripts/srg_docker.sh).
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
# Capture profiles (--profiles rule-test, cyberlab skills/cyberlab/references/capture-profiles.md):
#   needs --attack and --benign traces in a cyberlab <lab>/out/ dir. With --cyberlab DIR (the cyberlab
#   scripts dir, $CL from cyberlab_deps.sh acquire) it first runs 'DIR/cyberlab profile <lab> --set
#   rule-test <trace>...' once per lab, naming the traces given from that lab (exit 2 there: some traces not profiled, reported below; any other failure
#   is exit 1); without it the profiled traces must already exist. Then, for checksum-bad and pcapng:
#   profile-provenance  out/profiles/<profile>/<trace>.pcap or .pcapng (the record's "output") and
#             <trace>.profile.json: profile name, source trace and sha256 = the original's, sha256 = the
#             profiled file's, source verify PASS, no failed cyberlab cross-check (rule_profiles.py).
#             No record -> FAIL profile; checksum-bad on a trace with no TCP/UDP segment -> NOTE profile
#   profile   one run per profiled trace (mmt documents no checksum switch, printed as a NOTE), verdict
#             (attack >= N alerts, benign 0) compared with the original's: same -> PASS; a pcapng
#             difference -> FAIL (the reader, not the rule); a checksum-bad difference -> NOTE
# Exit: 0 all checks pass, 1 usage/environment error, 2 a check failed.
# Env: MMT_SEC_REPO (default: git top-level), MMT_DPI_DIR (default /opt/mmt/dpi).
set -u

die() { echo "Error: $*" >&2; exit 1; }

RULE="" ; ID="" ; MIN=1 ; VALGRIND=0 ; KEEP=0 ; PROFILES="" ; CLDIR=""
ATTACKS=() ; BENIGNS=() ; LABS=()
S="$(cd "$(dirname "$0")" && pwd)"
. "$S/srg_docker.sh" || die "missing $S/srg_docker.sh; reinstall the skill."
LBLS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --rule) RULE="$2"; shift 2;;
    --id) ID="$2"; shift 2;;
    --attack) ATTACKS+=("$2"); shift 2;;
    --benign) BENIGNS+=("$2"); shift 2;;
    --min-alerts) MIN="$2"; shift 2;;
    --profiles|--cyberlab)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in --profiles) PROFILES="$2";; --cyberlab) CLDIR="$2";; esac
      shift 2;;
    --label) [ $# -ge 2 ] || die "$1 needs a value (key=value)"; srg_label_add "$2"; LBLS="${LBLS:+$LBLS,}$2"; shift 2;;
    --max-parallel) [ $# -ge 2 ] || die "$1 needs a value (a number of containers)"; srg_max_set "$2"; shift 2;;
    --valgrind) VALGRIND=1; shift;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -z "$LBLS" ] || { SRG_DOCKER_LABEL="${SRG_DOCKER_LABEL:+$SRG_DOCKER_LABEL,}$LBLS"; export SRG_DOCKER_LABEL; }
[ -n "$RULE" ] || die "missing --rule <file.xml>. Example: $0 --rule rules/230.foo.xml --id 230 --attack x.pcap"
[ -f "$RULE" ] || die "rule file not found: $RULE"
[ -n "$ID" ] || die "missing --id <property_id>; it must match property_id in $RULE"
grep -q "property_id=\"$ID\"" "$RULE" || die "property_id=\"$ID\" not found in $RULE. Pass the id written in the XML."
for p in "${ATTACKS[@]}" "${BENIGNS[@]}"; do [ -f "$p" ] || die "pcap not found: $p"; done
NA=${#ATTACKS[@]}
if [ -n "$PROFILES" ]; then
  [ ${#BENIGNS[@]} -gt 0 ] || NA=0
  command -v python3 >/dev/null 2>&1 || die "python3 not found; --profiles reads the cyberlab profile records (stdlib only)."
fi
if [ -n "$PROFILES" ]; then
  [ "$PROFILES" = rule-test ] || die "--profiles takes 'rule-test' (cyberlab's checksum-bad and pcapng profiles), got '$PROFILES'"
  [ "$NA" -gt 0 ] || die "--profiles needs both --attack and --benign cyberlab traces."
  for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"}; do
    d="$(cd "$(dirname "$p")" && pwd)"
    [ "$(basename "$d")" = out ] || die "--profiles: $p is not in a cyberlab lab's out/ dir; profiled traces live in <lab>/out/profiles/<profile>/, so pass the traces from <lab>/out/."
    l="$(dirname "$d")"; case " ${LABS[*]-} " in *" $l "*) ;; *) LABS+=("$l");; esac
  done
  [ -z "$CLDIR" ] || [ -x "$CLDIR/cyberlab" ] || die "--cyberlab $CLDIR holds no executable cyberlab script; pass the cyberlab scripts dir (CL from cyberlab_deps.sh acquire)."
elif [ -n "$CLDIR" ]; then
  die "--cyberlab is used only with --profiles rule-test"
fi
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
run_pcap() { # $1 pcap [$2 label] -> sets ALERTS (alert count for $ID) and RUN_RC
  local pcap="$1" out
  out="$WORK/out/${2:-$(basename "$1" .pcap)}"
  rm -rf "$out"; mkdir -p "$out"
  local vg=""; [ "$VALGRIND" = 1 ] && vg="valgrind --error-exitcode=99 --leak-check=no -q"
  ( cd "$WORK" && $vg "$REPO/mmt_sec_standalone" -t "$pcap" -f "$out/" ) >"$out.log" 2>&1
  RUN_RC=$?
  cat "$out"/mmt-security*.csv 2>/dev/null | awk -F, -v id="$ID" '$5==id' > "$out.alerts"
  ALERTS=$(wc -l < "$out.alerts")
}
mkdir -p "$WORK/verdict"; i=0
for p in "${ATTACKS[@]}"; do
  i=$((i+1))
  P_ABS="$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
  run_pcap "$P_ABS"
  if [ "$RUN_RC" != 0 ]; then fail runtime "$(basename "$p") exit=$RUN_RC"; tail -15 "$WORK/out/$(basename "$p" .pcap).log"; continue; fi
  pass runtime "$(basename "$p") exit=0"
  if [ "$ALERTS" -ge "$MIN" ]; then pass attack "$(basename "$p"): $ALERTS alert(s) for rule $ID (need >= $MIN)"; echo ok > "$WORK/verdict/attack$i"
  else echo miss > "$WORK/verdict/attack$i"; fail attack "$(basename "$p"): $ALERTS alert(s) for rule $ID (need >= $MIN)"; fi
  head -n 2 "$WORK/out/$(basename "$p" .pcap).alerts" | cut -c1-400 | sed 's/^/     sample: /'
done
i=0
for p in "${BENIGNS[@]}"; do
  i=$((i+1))
  P_ABS="$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
  run_pcap "$P_ABS"
  if [ "$RUN_RC" != 0 ]; then fail runtime "$(basename "$p") exit=$RUN_RC"; tail -15 "$WORK/out/$(basename "$p" .pcap).log"; continue; fi
  pass runtime "$(basename "$p") exit=0"
  if [ "$ALERTS" -eq 0 ]; then pass benign "$(basename "$p"): 0 alerts"; echo ok > "$WORK/verdict/benign$i"
  else echo miss > "$WORK/verdict/benign$i"; fail benign "$(basename "$p"): $ALERTS false-positive alert(s)"; head -n 2 "$WORK/out/$(basename "$p" .pcap).alerts" | cut -c1-400 | sed 's/^/     sample: /'; fi
done
# 6. capture profiles (--profiles rule-test): cyberlab's checksum-bad and pcapng copies of the traces
if [ -n "$PROFILES" ]; then
  want_of() { case "$1:$2" in attack:ok) echo ">= $MIN alert(s)";; attack:*) echo "< $MIN alert(s)";; *:ok) echo "0 alerts";; *) echo "false-positive alert(s)";; esac; }
  echo "NOTE profile   mmt-probe/mmt-security document no checksum switch: one run per profile; compare the checksum-bad verdict with the original before relying on either"
  CLLOG=""
  if [ -n "$CLDIR" ]; then
    CLLOG="$WORK/cyberlab-profile.log"; : > "$CLLOG"
    for l in "${LABS[@]}"; do
      names=()
      for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"}; do
        [ "$(cd "$(dirname "$p")/.." && pwd)" = "$l" ] || continue
        case " ${names[*]-} " in *" $(basename "$p") "*) ;; *) names+=("$(basename "$p")");; esac
      done
      "$CLDIR/cyberlab" profile "$l" --set rule-test "${names[@]}" >> "$CLLOG" 2>&1; rc=$?
      case "$rc" in
        0) pass profile "cyberlab profile $l --set rule-test ${names[*]}: RESULT PASS";;
        2) printf 'NOTE %-9s %s\n' profile "cyberlab profile $l --set rule-test ${names[*]}: exit 2, some traces not profiled (lines below)";;
        *) tail -n 5 "$CLLOG" >&2; die "cyberlab profile $l --set rule-test ${names[*]} failed (exit $rc); fix the cyberlab environment and re-run.";;
      esac
    done
  fi
  for prof in checksum-bad pcapng; do
    for role in attack benign; do
      if [ "$role" = attack ]; then set -- "${ATTACKS[@]}"; else set -- "${BENIGNS[@]}"; fi
      i=0
      for p in "$@"; do
        i=$((i+1)); name="$(basename "$p")"
        out="$(python3 -I "$S/rule_profiles.py" check --profile "$prof" --pcap "$p" ${CLLOG:+--log "$CLLOG"})" || die "python3 failed while checking the $prof profile of $name"
        status="$(head -n 1 <<<"$out")"; path="$(sed -n 's/^PATH //p' <<<"$out")"
        echo "$status"; case "$status" in FAIL*) FAILED=1;; esac
        [ -n "$path" ] || continue
        pn="$prof/$(basename "$path")"
        ref="$(cat "$WORK/verdict/$role$i" 2>/dev/null)"
        [ -n "$ref" ] || { printf 'NOTE %-9s %s\n' profile "$pn: not run (the original's run failed)"; continue; }
        b="$(basename "$path")"; b="${b%.pcapng}"; b="${b%.pcap}"
        run_pcap "$path" "$role${i}_${b}_$prof"
        if [ "$RUN_RC" != 0 ]; then fail runtime "$pn exit=$RUN_RC"; tail -15 "$WORK/out/$role${i}_${b}_$prof.log"; continue; fi
        if [ "$role" = attack ]; then [ "$ALERTS" -ge "$MIN" ] && v=ok || v=miss; else [ "$ALERTS" -eq 0 ] && v=ok || v=miss; fi
        if [ "$v" = "$ref" ]; then
          pass profile "$pn: $((ALERTS)) alert(s) for rule $ID, same verdict as the original ($(want_of "$role" "$v"))"
        elif [ "$prof" = checksum-bad ]; then
          printf 'NOTE %-9s %s\n' profile "$pn: $((ALERTS)) alert(s) for rule $ID where the original gave $(want_of "$role" "$ref"): wrong TCP/UDP checksums change the verdict and MMT has no checksum switch; compare before relying on either verdict"
        else
          fail profile "$pn: $((ALERTS)) alert(s) for rule $ID where the original gave $(want_of "$role" "$ref"): only the file format differs, so this points at the pcapng reader, not the rule"
        fi
      done
    done
  done
fi
[ ${#ATTACKS[@]} -eq 0 ] && echo "NOTE attack    no --attack pcap given: detection is UNTESTED"
[ ${#BENIGNS[@]} -eq 0 ] && echo "NOTE benign    no --benign pcap given: false positives are UNTESTED"
[ "$FAILED" = 0 ] && { echo "RESULT PASS"; exit 0; } || { echo "RESULT FAIL"; exit 2; }
