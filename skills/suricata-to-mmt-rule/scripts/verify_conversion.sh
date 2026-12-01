#!/usr/bin/env bash
# Verify a Suricata -> mmt-security conversion on one cyberlab attack/benign trace pair.
#
# Usage:
#   verify_conversion.sh --suricata-rule orig.rules --sid SID --rule rules/<id>.<name>.xml --id ID \
#                        --attack lab/out/attack.pcap --benign lab/out/benign.pcap \
#                        [--min-alerts N] [--var NAME=VALUE]... [--evidence FILE] [--valgrind] [--gate-only]
#
# Checks, one "PASS|FAIL|NOTE <check> <detail>" line each:
#   provenance  each pcap has <pcap without .pcap>.provenance.json written by cyberlab with
#               trace = the pcap's basename, sha256 = the pcap's, origin "lab capture".
#               Missing sidecar -> NOTE, result at most PARTIAL. Crafted origin, sha256 or trace
#               mismatch, bad JSON -> FAIL, and the script stops here, before any Docker call.
#               cyberlab writes the sidecar before it verifies the trace, so verify.json next to
#               the pcap must also hold an entry for it with the same sha256 and every check ok;
#               a missing, stale or failed entry -> FAIL.
#   todo        the converted rule has no "TODO:" marker left from the draft -> else FAIL.
#   cap         suricata_parse.py re-run on the original rule: status cap COMPLETE, else NOTE and the
#               result is at most PARTIAL (an APPROX row capped PARTIAL, a TODO, a dropped GAP).
#   mmt         mmt-rule-generator's test_rule.sh (compile -Werror, generated-C lint, rule_info,
#               runtime, attack >= N alerts, benign 0) in ${MMT_IMAGE} (--network none --cap-drop ALL
#               --read-only, no-new-privileges, your uid, inputs read-only), or directly when this
#               already runs in a disposable Linux container with /opt/mmt/dpi.
#   suricata    the ORIGINAL rule in ${SURICATA_IMAGE}, default pinned by digest
#               (SURICATA_DEFAULT below): rule loaded with
#               0 failures, attack >= N alerts with this sid, benign 0. The container runs with
#               --network none --cap-drop ALL --read-only, inputs read-only.
#   equiv       both engines alert >= N times on the attack, MMT at least as often as Suricata
#               (MMT alerts per packet, Suricata per transaction: fewer MMT alerts means a match
#               Suricata made was missed), and both stay silent on the benign trace.
# Ends with "RESULT PASS|FAIL|PARTIAL". --gate-only stops after the provenance check and ends with
# "RESULT GATE-PASS" instead of PASS: a gate-only evidence file never reads as a verified rule.
# Pass --min-alerts = the number of attack requests/variants in the mission.
# Variables: HOME_NET, EXTERNAL_NET and every $VAR in the rule header that --var does not bind are
# set to any in Suricata, the same as suricata_parse.py assumes (lab traffic is RFC 1918 on both
# sides). Both nets are always bound: with HOME_NET=any alone, the yaml default
# EXTERNAL_NET = !$HOME_NET negates the whole address space and Suricata refuses to start. Pass the same --var list to suricata_parse.py and here (NAME ending in _PORTS -> port group).
# Env: MMT_IMAGE (required outside a Linux MMT container), SURICATA_IMAGE, MMT_SEC_REPO
#      (mmt-security checkout, default: git top-level of the cwd), MRG (mmt-rule-generator
#      skill dir, default: ../mmt-rule-generator next to this skill, then ~/.agents/skills/).
# Exit: 0 pass (or gate pass), 1 usage/environment error, 2 a check failed, 3 PARTIAL.
# Test hook (selftest.sh): --decide MMT_ATTACK SURICATA_ATTACK MMT_BENIGN SURICATA_BENIGN [--min-alerts N]
#      prints the equiv line for those counts and exits 0 (PASS) or 2 (FAIL); nothing else runs.
#            --print-vars --suricata-rule FILE --sid SID [--var NAME=VALUE]...
#      prints the "NOTE suricata variable" lines (the Suricata bindings) and exits 0; nothing else runs.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
CMDLINE="$(basename "$0")$(printf ' %q' "$@")"
SRULE=""; SID=""; RULE=""; ID=""; ATTACK=""; BENIGN=""; MIN=1; EVID=""; GATE_ONLY=0; VG=(); DECIDE=()
PRINT_VARS=0
VARS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --suricata-rule|--sid|--rule|--id|--attack|--benign|--min-alerts|--var|--evidence)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in
        --suricata-rule) SRULE="$2";; --sid) SID="$2";; --rule) RULE="$2";; --id) ID="$2";;
        --attack) ATTACK="$2";; --benign) BENIGN="$2";; --min-alerts) MIN="$2";;
        --var) VARS+=("${2#\$}");; --evidence) EVID="$2";;
      esac
      shift 2;;
    --valgrind) VG=(--valgrind); shift;;
    --gate-only) GATE_ONLY=1; shift;;
    --print-vars) PRINT_VARS=1; shift;;
    --decide) [ $# -ge 5 ] || die "--decide needs 4 counts"; DECIDE=("$2" "$3" "$4" "$5"); shift 5;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
# (d) differential equivalence: $1 mmt attack, $2 suricata attack, $3 mmt benign, $4 suricata benign
num() { case "$1" in ''|*[!0-9]*) echo -1;; *) echo "$1";; esac; }
equiv() {
  local ma sa mb sb why=""
  ma="$(num "$1")"; sa="$(num "$2")"; mb="$(num "$3")"; sb="$(num "$4")"
  [ "$ma" -ge "$MIN" ] && [ "$sa" -ge "$MIN" ] || why="an engine alerted fewer than $MIN times on the attack"
  [ -z "$why" ] && [ "$ma" -lt "$sa" ] && why="MMT alerted less often than Suricata: a match Suricata made was missed"
  [ -z "$why" ] && { [ "$mb" -eq 0 ] && [ "$sb" -eq 0 ] || why="an engine alerted on the benign trace"; }
  if [ -z "$why" ]; then
    echo "PASS equiv     attack: mmt $ma / suricata $sa alerts; benign: mmt $mb / suricata $sb"; return 0
  fi
  echo "FAIL equiv     attack: mmt $ma / suricata $sa alerts; benign: mmt $mb / suricata $sb (-1 = not measured): $why"
  return 2
}
case "$MIN" in ''|*[!0-9]*|0) die "--min-alerts must be a positive integer, got '$MIN'";; esac
if [ ${#DECIDE[@]} -eq 4 ]; then equiv "${DECIDE[@]}"; exit $?; fi
if [ "$PRINT_VARS" = 0 ]; then
  if [ -z "$ATTACK" ] || [ -z "$BENIGN" ]; then die "missing --attack/--benign. Pass the cyberlab traces, e.g. --attack <lab>/out/attack.pcap --benign <lab>/out/benign.pcap"; fi
  for p in "$ATTACK" "$BENIGN"; do [ -f "$p" ] || die "pcap not found: $p. Run the cyberlab mission first (references/verification.md)."; done
fi
if [ "$GATE_ONLY" = 0 ]; then
  [ -f "$SRULE" ] || die "missing or unreadable --suricata-rule '${SRULE}'. Save the original Suricata rule to a file and pass it."
  case "$SID" in ''|*[!0-9]*) die "--sid must be the numeric sid of the original rule, got '${SID}'";; esac
  grep -Eq "sid:[[:space:]]*${SID}[[:space:]]*;" "$SRULE" || die "sid:${SID}; not found in $SRULE. Pass the sid written in the Suricata rule."
fi
if [ "$GATE_ONLY" = 0 ] && [ "$PRINT_VARS" = 0 ]; then
  [ -f "$RULE" ] || die "missing or unreadable --rule '${RULE}'. Pass the converted rules/<id>.<name>.xml."
  case "$ID" in ''|*[!0-9]*) die "--id must be the numeric property_id of the converted rule, got '${ID}'";; esac
fi
for v in ${VARS[@]+"${VARS[@]}"}; do
  case "$v" in [A-Za-z_]*=*) ;; *) die "--var needs NAME=VALUE, got '$v'";; esac
done
command -v python3 >/dev/null 2>&1 || die "python3 not found; it reads the provenance and eve.json (stdlib only)."

# Suricata variables: --var binding if given, else any (what suricata_parse.py assumes), for HOME_NET,
# EXTERNAL_NET and every $VAR of the rule header. Both nets are always bound: once HOME_NET=any the
# yaml default EXTERNAL_NET = !$HOME_NET negates the whole address space and Suricata aborts at startup.
SETS=()
bind_vars() {
  local hvars n v bound
  hvars="$(python3 -I - "$SRULE" "$SID" <<'PY'
import re, sys
names = set()
for line in re.sub(r"\\\n", " ", open(sys.argv[1], encoding="utf-8", errors="replace").read()).splitlines():
    if re.search(r"\bsid\s*:\s*%s\s*;" % re.escape(sys.argv[2]), line):
        names = set(re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", line.split("(", 1)[0]))
        break
print("\n".join(sorted(names | {"HOME_NET", "EXTERNAL_NET"})))
PY
)"
  for n in $hvars; do
    bound=0; for v in ${VARS[@]+"${VARS[@]}"}; do [ "${v%%=*}" = "$n" ] && bound=1; done
    [ "$bound" = 1 ] || VARS+=("$n=any")
  done
  for v in ${VARS[@]+"${VARS[@]}"}; do
    case "${v%%=*}" in *_PORTS) SETS+=(--set "vars.port-groups.$v");; *) SETS+=(--set "vars.address-groups.$v");; esac
    say "NOTE suricata  variable ${v} (assumption, also recorded in the report)"
  done
}
if [ "$PRINT_VARS" = 1 ]; then say() { printf '%s\n' "$*"; }; bind_vars; exit 0; fi

OUT=""; FAILED=0; PARTIAL=0
LOG="$(mktemp "${TMPDIR:-/tmp}/verify-conversion.XXXXXX")" || die "cannot create a temp file"
trap 'rm -f "$LOG"; [ -n "$OUT" ] && rm -rf "$OUT"' EXIT
say() { printf '%s\n' "$*" | tee -a "$LOG"; }
finish() {
  if [ "$FAILED" != 0 ]; then say "RESULT FAIL"; rc=2
  elif [ "$PARTIAL" != 0 ]; then say "RESULT PARTIAL"; rc=3
  elif [ "$GATE_ONLY" = 1 ]; then say "RESULT GATE-PASS"; rc=0
  else say "RESULT PASS"; rc=0; fi
  if [ -n "$EVID" ]; then
    { echo "# verify_conversion.sh evidence, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
      echo "# command: $CMDLINE"
      for f in "$SRULE" "$RULE" "$ATTACK" "$BENIGN"; do
        [ -n "$f" ] && [ -f "$f" ] && echo "SHA256 $(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$f") $f"
      done
      cat "$LOG"; } > "$EVID" || die "cannot write evidence file $EVID"
  fi
  exit "$rc"
}

# (a) provenance gate -- decided before any Docker call
prov() {
  python3 -I - "$1" <<'PY'
import hashlib, json, os, sys
p = sys.argv[1]; name = os.path.basename(p)
side = (p[:-5] if p.endswith(".pcap") else p) + ".provenance.json"
if not os.path.isfile(side):
    print(f"NOTE provenance {name}: no {os.path.basename(side)}: origin unknown, result at most PARTIAL; get the trace from cyberlab")
    sys.exit(3)
try:
    d = json.load(open(side))
except Exception as e:
    print(f"FAIL provenance {name}: {os.path.basename(side)} is not valid JSON ({e})"); sys.exit(2)
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
if d.get("trace") != name:
    print(f"FAIL provenance {name}: sidecar trace is {d.get('trace')!r}, not {name!r}"); sys.exit(2)
if d.get("sha256") != h:
    print(f"FAIL provenance {name}: sha256 {h[:12]} differs from the sidecar's {str(d.get('sha256'))[:12]} (pcap changed after capture)"); sys.exit(2)
if d.get("origin") != "lab capture":
    print(f"FAIL provenance {name}: origin {d.get('origin')!r}; this skill needs a cyberlab lab capture, never a crafted trace"); sys.exit(2)
# cyberlab writes the sidecar BEFORE it verifies the trace and keeps a trace that failed verify,
# so the sidecar alone does not prove the trace met its expectations: require verify.json too.
vj = os.path.join(os.path.dirname(p) or ".", "verify.json")
def vfail(msg):
    print(f"FAIL provenance {name}: cyberlab verify: {msg}"); sys.exit(2)
if not os.path.isfile(vj):
    vfail("no verify.json next to the pcap; use the traces from the cyberlab out/ dir, or copy its verify.json with them")
try:
    e = json.load(open(vj)).get(name)
except Exception as x:
    vfail(f"verify.json is not a valid JSON object ({x})")
if not isinstance(e, dict):
    vfail(f"no {name!r} entry in verify.json; run `cyberlab verify <lab> {name}`")
if e.get("sha256") != h:
    vfail(f"verify.json sha256 {str(e.get('sha256'))[:12]} is not the pcap's {h[:12]} (stale entry); run `cyberlab verify <lab> {name}`")
checks = e.get("checks")
if not isinstance(checks, list) or not checks:
    vfail("no checks recorded in verify.json")
bad = [c for c in checks if not isinstance(c, dict) or c.get("ok") is not True]
if bad:
    first = bad[0].get("check", "?") if isinstance(bad[0], dict) else bad[0]
    vfail(f"{len(bad)} of {len(checks)} check(s) failed, first: {first}; fix the lab and re-run the mission")
print(f"PASS provenance {name}: lab capture, sha256 {h[:12]} matches, cyberlab verify {len(checks)} check(s) ok, lab {d.get('lab', '?')}, {d.get('frames', '?')} frames, created {d.get('created_at', '?')}")
PY
}
for p in "$ATTACK" "$BENIGN"; do
  line="$(prov "$p")"; prc=$?
  [ -n "$line" ] || die "python3 failed while reading the provenance of $p"
  say "$line"
  case "$prc" in 0) ;; 3) PARTIAL=1;; *) FAILED=1;; esac
done
[ "$FAILED" != 0 ] && finish
[ "$GATE_ONLY" = 1 ] && finish

# static check of the converted rule, before any Docker call
if grep -n 'TODO:' "$RULE" >/dev/null; then
  say "FAIL todo      $(basename "$RULE"): $(grep -c 'TODO:' "$RULE") TODO marker(s) left from the draft; write the helper or record the accepted divergence in the report and remove the marker"
  FAILED=1
else
  say "PASS todo      $(basename "$RULE"): no TODO marker left"
fi
# status cap of the original rule (parse.json): a conversion is never better than its mapping
PV=(); for v in ${VARS[@]+"${VARS[@]}"}; do PV+=(--var "$v"); done
CAP="$(python3 -I "$S/suricata_parse.py" --file "$SRULE" --sid "$SID" ${PV[@]+"${PV[@]}"} 2>/dev/null \
  | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["rules"][0]["summary"]["status_cap"])' 2>/dev/null)"
case "$CAP" in
  COMPLETE) say "PASS cap       suricata_parse.py: status cap COMPLETE";;
  PARTIAL|BLOCKED) say "NOTE cap       suricata_parse.py: status cap $CAP (APPROX rows capped PARTIAL, a TODO or a dropped GAP): result at most PARTIAL"; PARTIAL=1;;
  *) say "FAIL cap       suricata_parse.py could not parse sid $SID in $SRULE"; FAILED=1;;
esac

# resolve mmt-rule-generator
if [ -z "${MRG:-}" ]; then
  for d in "$S/../../mmt-rule-generator" "$HOME/.agents/skills/mmt-rule-generator"; do
    [ -f "$d/scripts/test_rule.sh" ] && { MRG="$(cd "$d" && pwd)"; break; }
  done
fi
[ -f "${MRG:-/nonexistent}/scripts/test_rule.sh" ] || die "mmt-rule-generator not found. Set MRG=<its skill dir> or, when asm has the deps subcommand, run 'asm deps acquire github:montimage-projects/security-rule-generator:skills/mmt-rule-generator'."
REPO="${MMT_SEC_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
[ -f "$REPO/src/main_gen_plugin.c" ] || die "$REPO is not an mmt-security checkout. cd into it or set MMT_SEC_REPO."
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
A_ABS="$(abs "$ATTACK")"; B_ABS="$(abs "$BENIGN")"; RULE_ABS="$(abs "$RULE")"; SRULE_ABS="$(abs "$SRULE")"
REPO="$(cd "$REPO" && pwd)"; MRG="$(cd "$MRG" && pwd)"

# (b) mmt-security
INSIDE=0; [ "$(uname -s)" = Linux ] && [ -d /opt/mmt/dpi ] && INSIDE=1
if [ "$INSIDE" = 1 ] && [ -z "${MMT_IMAGE:-}" ]; then
  say "NOTE mmt       running test_rule.sh directly (Linux, /opt/mmt/dpi present)"
  MOUT="$(MMT_SEC_REPO="$REPO" bash "$MRG/scripts/test_rule.sh" --rule "$RULE_ABS" --id "$ID" --attack "$A_ABS" --benign "$B_ABS" --min-alerts "$MIN" ${VG[@]+"${VG[@]}"} 2>&1)"; mrc=$?
else
  [ -n "${MMT_IMAGE:-}" ] || die "MMT_IMAGE is not set. Build an image FROM mmt/mmt-security:<tag> with python3 libxml2-utils valgrind tshark (references/verification.md) and export MMT_IMAGE=<its tag>."
  command -v docker >/dev/null 2>&1 || die "docker not found; MMT and Suricata run only in Linux containers."
  docker image inspect "$MMT_IMAGE" >/dev/null 2>&1 || die "image $MMT_IMAGE not found locally. Build it (references/verification.md) or fix MMT_IMAGE."
  MOUNTS=(-v "$REPO:$REPO:ro" -v "$MRG:$MRG:ro" -v "$RULE_ABS:$RULE_ABS:ro" -v "$A_ABS:$A_ABS:ro" -v "$B_ABS:$B_ABS:ro")
  say "INFO mmt       image $MMT_IMAGE ($(docker image inspect --format '{{.Id}}' "$MMT_IMAGE" | cut -c1-19))"
  MOUT="$(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only \
          --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,exec,nosuid,size=512m -e HOME=/tmp -e TMPDIR=/tmp \
          "${MOUNTS[@]}" -e MMT_SEC_REPO="$REPO" -w "$REPO" "$MMT_IMAGE" \
          bash "$MRG/scripts/test_rule.sh" --rule "$RULE_ABS" --id "$ID" --attack "$A_ABS" --benign "$B_ABS" --min-alerts "$MIN" ${VG[@]+"${VG[@]}"} 2>&1)"; mrc=$?
fi
printf '%s\n' "$MOUT" | grep -E '^(PASS|FAIL|NOTE|RESULT)' | sed -E 's/^RESULT +/INFO mmt-result /; s/^(PASS|FAIL|NOTE) +/\1 mmt-/' | tee -a "$LOG"
case "$mrc" in
  0) ;; 2) FAILED=1;;
  *) printf '%s\n' "$MOUT" | tail -5 >&2; die "test_rule.sh could not run (exit $mrc, output above). Fix the MMT image or checkout and re-run.";;
esac
MMT_A="$(printf '%s\n' "$MOUT" | sed -n 's/^PASS attack .*: \([0-9]*\) alert.*/\1/p;s/^FAIL attack .*: \([0-9]*\) alert.*/\1/p' | head -1)"
MMT_B="$(printf '%s\n' "$MOUT" | sed -n 's/^PASS benign .*: \([0-9]*\) alert.*/\1/p;s/^FAIL benign .*: \([0-9]*\) false-positive.*/\1/p' | head -1)"

# (c) Suricata, original rule
SURICATA_DEFAULT="jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51"
SIMG="${SURICATA_IMAGE:-$SURICATA_DEFAULT}"
command -v docker >/dev/null 2>&1 || die "docker not found; Suricata runs only in a container."
docker image inspect "$SIMG" >/dev/null 2>&1 || die "image $SIMG not found locally. Run 'docker pull $SIMG' or set SURICATA_IMAGE."
SUID="$(docker run --rm --network none --entrypoint id "$SIMG" -u suricata 2>/dev/null)" || SUID=65534
SGID="$(docker run --rm --network none --entrypoint id "$SIMG" -g suricata 2>/dev/null)" || SGID=65534
bind_vars
say "INFO suricata  image $SIMG ($(docker image inspect --format '{{.Id}}' "$SIMG" | cut -c1-19))"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/verify-suricata.XXXXXX")" || die "cannot create a temp dir"
suri() { # $1 role, $2 pcap -> echo alert count, or "LOADFAIL"
  local d="$OUT/$1"; mkdir -p "$d"; chmod 777 "$d"
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --user "$SUID:$SGID" \
    --tmpfs /tmp --tmpfs /var/run/suricata --tmpfs /var/log/suricata --tmpfs /var/lib/suricata \
    -v "$SRULE_ABS:/rules/orig.rules:ro" -v "$2:/in/trace.pcap:ro" -v "$d:/out" --entrypoint suricata "$SIMG" \
    -r /in/trace.pcap -S /rules/orig.rules -k none -l /out --init-errors-fatal ${SETS[@]+"${SETS[@]}"} >"$d/stdout.log" 2>&1 || { echo LOADFAIL; return; }
  grep -Eq '[1-9][0-9]* rules successfully loaded, 0 rules failed' "$d/suricata.log" 2>/dev/null || { echo LOADFAIL; return; }
  python3 -I - "$d/eve.json" "$SID" <<'PY'
import json, sys
n = 0
for line in open(sys.argv[1]):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get("event_type") == "alert" and str(e.get("alert", {}).get("signature_id")) == sys.argv[2]:
        n += 1
print(n)
PY
}
SUR_A="$(suri attack "$A_ABS")"; SUR_B="$(suri benign "$B_ABS")"
for role in attack benign; do
  if [ "$role" = attack ]; then n="$SUR_A"; p="$ATTACK"; else n="$SUR_B"; p="$BENIGN"; fi
  if [ "$n" = LOADFAIL ] || [ -z "$n" ]; then
    say "FAIL suricata-load $(basename "$p"): the rule did not load or Suricata failed; see the log below"
    tail -5 "$OUT/$role/stdout.log" "$OUT/$role/suricata.log" 2>/dev/null | sed 's/^/     /' | tee -a "$LOG"
    FAILED=1; continue
  fi
  if [ "$role" = attack ]; then
    if [ "$n" -ge "$MIN" ]; then say "PASS suricata-attack $(basename "$p"): $n alert(s) for sid $SID (need >= $MIN)"
    else say "FAIL suricata-attack $(basename "$p"): $n alert(s) for sid $SID (need >= $MIN)"; FAILED=1; fi
  else
    if [ "$n" -eq 0 ]; then say "PASS suricata-benign $(basename "$p"): 0 alerts for sid $SID"
    else say "FAIL suricata-benign $(basename "$p"): $n alert(s) for sid $SID"; FAILED=1; fi
  fi
done

# (d) differential equivalence
line="$(equiv "$MMT_A" "$SUR_A" "$MMT_B" "$SUR_B")" || FAILED=1
say "$line"
ma="$(num "$MMT_A")"; sa="$(num "$SUR_A")"
[ "$ma" -gt "$sa" ] && [ "$sa" -ge 0 ] && say "NOTE equiv     MMT alerted more often: it alerts per packet, Suricata per HTTP transaction/stream"
finish
