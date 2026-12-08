#!/usr/bin/env bash
# Test one Snort 3 rule file: pre-lint, shape, lint, cyberlab provenance, runtime, attack and benign alert counts.
#
# Usage:
#   test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid>[,<sid>...] --attack A [--attack A2]... --benign B [--benign B2]...
#                [--min-alerts N] [--label K=V]... [--max-parallel N] [--extra X]... [--evidence DIR] [--keep] [--profiles rule-test [--cyberlab DIR]]
#                [--snaplen N]
#   Repeat --attack / --benign / --extra once per trace (each takes exactly one pcap).
#   Several alerting rules in one file (#133): --sid a,b,c (or --sid repeated) tests them all with one
#   replay of the whole file per trace and a verdict per sid. Every --attack trace gates every listed sid
#   unless it is scoped: --attack a[,b]=PCAP gates only those sids (the others print NOTE attack, never
#   FAIL). Each listed sid needs at least one trace that gates it; every --benign trace gates every sid.
#   flowbits:noalert helpers are recognised and never need to alert. With one sid the output is unchanged.
#   --label K=V (repeatable) labels every container this run starts and --max-parallel N caps how many run
#   at once (both exported to snort.sh as SRG_DOCKER_LABEL / SRG_MAX_CONTAINERS, see scripts/srg_docker.sh).
#
# Checks, one "PASS|FAIL|NOTE <check> <detail>" line each, after an "INFO image ..." line:
#   prelint     text check on the host, before any container starts: no classic (Snort 2 / Suricata)
#               content modifier written as a separate option (nocase; depth:N; offset:N; distance:N;
#               within:N; fast_pattern;). Snort 3 rejects each one as an unknown rule keyword and takes
#               them only as content parameters (content:"...",depth N;). Quoted strings and comments
#               are not read. A finding prints one FAIL prelint line per option, then RESULT FAIL
#               (exit 2): no INFO line, no container.
#   rule        one alerting rule with sid:<sid>; and rev:, plus only flowbits:noalert helper rules
#               with local sids (>= 1000000); NOTE when <sid> is below 1000000
#   lint        snort.sh lint (exit 0, no duplicate-sid or flowbits warning, text rules = baseline + N)
#   provenance  every --attack/--benign pcap has <pcap without .pcap>.provenance.json from cyberlab:
#               trace = basename, sha256 = the pcap's, origin "lab capture" or "crafted (synthetic)"
#               (crafted adds NOTE crafted: timing/rate/order/framing UNTESTED), and passed cyberlab's
#               verify: a verify.json next to the pcap (cyberlab out/ dir) must hold an entry for it with
#               sha256 = the pcap's and every check ok; without one, the sidecar must carry
#               "cyberlab_verify": "pass" (written by register_test.sh on tests/ copies). --extra pcaps never count.
#   runtime     snort.sh replay: exit 0, packets analyzed > 0, no DAQ read error (one container per pcap)
#   attack      every --attack pcap: alerts with gid 1 and exactly sid <sid> >= N (default 1), per gated sid
#   benign      every --benign pcap: 0 such alerts, per sid
# Capture profiles (--profiles rule-test, cyberlab skills/cyberlab/references/capture-profiles.md):
#   needs --attack and --benign traces in a cyberlab <lab>/out/ dir. With --cyberlab DIR (the cyberlab
#   scripts dir, $CL from cyberlab_deps.sh acquire) it first runs 'DIR/cyberlab profile <lab> --set
#   rule-test <trace>...' once per lab, naming the traces given from that lab (exit 2 there: some traces not profiled, reported below; any other failure
#   is exit 1); without it the profiled traces must already exist. After the checks above:
#   profile     original default(-k all): each --attack/--benign trace replayed again in Snort's default
#               checksum mode (-k all: packets with a wrong checksum are skipped); NOTE when its verdict differs from -k none
#   profile-provenance  for checksum-bad, then pcapng, each trace's out/profiles/<profile>/<trace>.pcap
#               or .pcapng (the record's "output") and <trace>.profile.json: profile name, source
#               trace and sha256 = the original's, sha256 = the profiled file's, source verify PASS, no
#               failed cyberlab cross-check (rule_profiles.py). No record -> FAIL profile (run cyberlab
#               profile); checksum-bad on a trace with no TCP/UDP segment -> NOTE profile (not applicable)
#   profile     each profiled trace replayed in the default mode and with -k none, verdict
#               (attack >= N alerts, benign 0) compared with the original's in the same mode: same ->
#               PASS; differs with -k none -> FAIL; differs in the default mode only -> NOTE naming
#               the flag the evaluation needs (checksum-bad) or the pcapng reader (pcapng)
#   Run labels add _original_<mode> / _<profile>_<mode>; summary.txt adds the SHA256 of each profiled
#   trace and --evidence keeps cyberlab-profile.log.
# Truncated datasets (--snaplen N, #101): a dataset cut to a short snap length (Kitsune: 200 bytes per
# packet) keeps an IP length larger than the captured bytes; Snort 3 does not decode such a frame past
# IP (116:6) and its HTTP, TLS and stream inspectors give up on the gaps. --snaplen N (a positive integer;
# needs Wireshark's editcap on the host) cuts every replayed --attack, --benign and --extra trace with
# 'editcap -s N' into a copy under the work dir and replays the copy; provenance stays checked on the
# originals. Before any container starts it runs:
#   snaplen     host text check (scripts/snaplen.py lint): one "NOTE snaplen <rule>:<line>: '<keyword>' ..."
#               line per app-layer or stream keyword (http_* buffers, ssl_state, file_data, service, sip_*,
#               dce_*, stream_size, flow:only_stream, a service in the rule header such as alert http; the
#               full list: snaplen.py --help),
#               recommending per-packet header and byte tests; a NOTE never changes the RESULT
#   then, per replayed trace, "NOTE snaplen <trace>: cut to N bytes per packet (editcap -s N), sha256 ...";
#   summary.txt adds "SNAPLEN N" and a "SHA256-CUT <sha256> <original> cut to N bytes" line per copy.
#   --snaplen with --profiles is a usage error: the profiled copies are not cut, so they would not compare
#   like with like. Without --snaplen nothing changes.
# No-lab mode: no --attack and no --benign (cyberlab unavailable) runs rule + lint (+ runtime on
# --extra pcaps), prints NOTE provenance/attack/benign UNTESTED and RESULT PARTIAL (exit 3).
# Giving only one of --attack / --benign is a usage error.
# --evidence DIR writes lint.log, <label>.alerts.json, <label>.stdout.log and summary.txt (every
# line above plus the sha256 of the rule and each pcap); <label> = <role><n>_<pcap basename>.
# Exit: 0 all pass, 1 usage/environment error (Docker, image build, python3), 2 a check failed,
#       3 PARTIAL (no-lab mode, nothing failed).
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
. "$S/srg_docker.sh" || die "missing $S/srg_docker.sh; reinstall the skill."
LBLS=""
RULE=""; SID=""; MIN=1; EVID=""; KEEP=0; PROFILES=""; CLDIR=""; SNAPLEN=""
ATTACKS=(); BENIGNS=(); EXTRAS=(); SIDARGS=(); SIDS=(); AFOR=(); LABS=(); PROFILED=(); CUTS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rule|--sid|--attack|--benign|--extra|--min-alerts|--evidence|--profiles|--cyberlab|--snaplen)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in
        --rule) RULE="$2";; --sid) SIDARGS+=("$2");; --attack) ATTACKS+=("$2");; --benign) BENIGNS+=("$2");;
        --extra) EXTRAS+=("$2");; --min-alerts) MIN="$2";; --evidence) EVID="$2";;
        --profiles) PROFILES="$2";; --cyberlab) CLDIR="$2";; --snaplen) SNAPLEN="$2"; [ -n "$2" ] || die "--snaplen must be a positive integer (the target capture's snap length in bytes), got ''";;
      esac
      shift 2;;
    --label) [ $# -ge 2 ] || die "$1 needs a value (key=value)"; srg_label_add "$2"; LBLS="${LBLS:+$LBLS,}$2"; shift 2;;
    --max-parallel) [ $# -ge 2 ] || die "$1 needs a value (a number of containers)"; srg_max_set "$2"; shift 2;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -z "$LBLS" ] || { SRG_DOCKER_LABEL="${SRG_DOCKER_LABEL:+$SRG_DOCKER_LABEL,}$LBLS"; export SRG_DOCKER_LABEL; }
[ -n "$RULE" ] || die "missing --rule <file.rules>. Example: $0 --rule rules/1000001.ftp_bruteforce.rules --sid 1000001 --attack labs/1000001.ftp_bruteforce/out/attack.pcap --benign labs/1000001.ftp_bruteforce/out/benign.pcap"
[ -f "$RULE" ] || die "rule file not found: $RULE"
for a in ${SIDARGS[@]+"${SIDARGS[@]}"}; do
  for s in $(printf '%s' "$a" | tr ',' ' '); do
    case "$s" in ''|*[!0-9]*) die "--sid must be the numeric sid written in $RULE, got '${s}'";; esac
    case " ${SIDS[*]-} " in *" $s "*) die "--sid $s is listed twice";; esac
    SIDS+=("$s")
  done
done
[ ${#SIDS[@]} -gt 0 ] || die "--sid must be the numeric sid written in $RULE, got ''"
SID="${SIDS[0]}"
# --attack SIDS=PCAP scopes a trace to some sids (only when the whole value is not itself a file)
i=0
for a in ${ATTACKS[@]+"${ATTACKS[@]}"}; do
  AFOR[$i]=""
  if [ ! -f "$a" ] && [[ "$a" =~ ^([0-9]+(,[0-9]+)*)=(.+)$ ]]; then
    AFOR[$i]="${BASH_REMATCH[1]}"; ATTACKS[$i]="${BASH_REMATCH[3]}"
    for s in $(printf '%s' "${AFOR[$i]}" | tr ',' ' '); do
      case " ${SIDS[*]} " in *" $s "*) ;; *) die "--attack $a names sid $s, which is not given with --sid";; esac
    done
  fi
  i=$((i+1))
done
if [ ${#ATTACKS[@]} -gt 0 ]; then
  for s in "${SIDS[@]}"; do
    ok=0; i=0
    for a in "${ATTACKS[@]}"; do case ",${AFOR[$i]:-$s}," in *",$s,"*) ok=1;; esac; i=$((i+1)); done
    [ "$ok" = 1 ] || die "sid $s has no --attack trace that gates it: give an unscoped --attack or --attack $s=<pcap>"
  done
fi
case "$MIN" in ''|*[!0-9]*|0) die "--min-alerts must be a positive integer, got '$MIN'";; esac
NA=${#ATTACKS[@]}; NB=${#BENIGNS[@]}
if [ "$NA" -gt 0 ] && [ "$NB" -eq 0 ]; then die "--attack given without --benign: pass both (cyberlab attack.pcap and benign.pcap), or neither for no-lab mode."; fi
if [ "$NB" -gt 0 ] && [ "$NA" -eq 0 ]; then die "--benign given without --attack: pass both, or neither for no-lab mode."; fi
for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"} ${EXTRAS[@]+"${EXTRAS[@]}"}; do
  [ -f "$p" ] || die "pcap not found: $p"
done
if [ -n "$PROFILES" ]; then
  [ "$PROFILES" = rule-test ] || die "--profiles takes 'rule-test' (cyberlab's checksum-bad and pcapng profiles), got '$PROFILES'"
  [ "$NA" -gt 0 ] || die "--profiles needs --attack and --benign cyberlab traces; no-lab mode has nothing to profile."
  for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"}; do
    d="$(cd "$(dirname "$p")" && pwd)"
    [ "$(basename "$d")" = out ] || die "--profiles: $p is not in a cyberlab lab's out/ dir; profiled traces live in <lab>/out/profiles/<profile>/, so pass the traces from <lab>/out/."
    l="$(dirname "$d")"; case " ${LABS[*]-} " in *" $l "*) ;; *) LABS+=("$l");; esac
  done
  [ -z "$CLDIR" ] || [ -x "$CLDIR/cyberlab" ] || die "--cyberlab $CLDIR holds no executable cyberlab script; pass the cyberlab scripts dir (CL from cyberlab_deps.sh acquire)."
elif [ -n "$CLDIR" ]; then
  die "--cyberlab is used only with --profiles rule-test"
fi
command -v python3 >/dev/null 2>&1 || die "python3 not found on the host; it parses the cyberlab provenance JSON (stdlib only)."
if [ -n "$SNAPLEN" ]; then
  case "$SNAPLEN" in *[!0-9]*|0*) die "--snaplen must be a positive integer (the target capture's snap length in bytes), got '$SNAPLEN'";; esac
  [ -z "$PROFILES" ] || die "--snaplen cannot be combined with --profiles: cyberlab's profiled copies are not cut, so they would not compare like with like. Run the two separately."
  command -v editcap >/dev/null 2>&1 || die "editcap not found on the host; --snaplen cuts the traces with Wireshark's editcap -s N (Debian/Ubuntu: apt install wireshark-common; macOS: brew install wireshark)"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/snort-test-rule.XXXXXX")" || die "cannot create a temp dir"
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $WORK" || rm -rf "$WORK"' EXIT
SUM="$WORK/summary.txt"; : > "$SUM"
FAILED=0; PARTIAL=0
say() { printf '%s\n' "$*" | tee -a "$SUM"; }
fail() { say "$(printf 'FAIL %-9s %s' "$1" "$2")"; FAILED=1; }
pass() { say "$(printf 'PASS %-9s %s' "$1" "$2")"; }
note() { say "$(printf 'NOTE %-9s %s' "$1" "$2")"; }
# relay snort.sh output (exit 1 = environment error, stop; exit 2 = a check failed)
relay() { local out rc; out="$("$@")"; rc=$?; [ -n "$out" ] && say "$out"; [ "$rc" = 1 ] && die "snort.sh failed (see the error above); fix the environment and re-run."; return "$rc"; }
# finish: write the evidence files, print the RESULT line and exit
finish() {
  if [ -n "$EVID" ]; then
    mkdir -p "$EVID" || die "cannot create evidence dir $EVID"
    { echo "SHA256 $(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$RULE") $RULE"
      for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"} ${EXTRAS[@]+"${EXTRAS[@]}"} ${PROFILED[@]+"${PROFILED[@]}"}; do
        echo "SHA256 $(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$p") $p"
      done
      if [ -n "$SNAPLEN" ] && [ "${LINT_OK-0}" != 1 ]; then  # unset: the prelint failed
        echo "SNAPLEN $SNAPLEN (no trace cut: lint failed)"
      elif [ -n "$SNAPLEN" ]; then
        echo "SNAPLEN $SNAPLEN (editcap -s $SNAPLEN)"
        for c in ${CUTS[@]+"${CUTS[@]}"}; do echo "SHA256-CUT ${c%% *} ${c#* } cut to $SNAPLEN bytes"; done
      fi; } >> "$SUM"
    [ -f "$WORK/lint.log" ] && cp "$WORK/lint.log" "$EVID/lint.log"
    [ -f "$WORK/cyberlab-profile.log" ] && cp "$WORK/cyberlab-profile.log" "$EVID/cyberlab-profile.log"
    for d in "$WORK"/run/*/; do
      [ -d "$d" ] || continue
      l="$(basename "$d")"
      [ -f "$d/alert_json.txt" ] && cp "$d/alert_json.txt" "$EVID/$l.alerts.json"
      [ -f "$d/snort.log" ] && cp "$d/snort.log" "$EVID/$l.stdout.log"
    done
  fi
  if [ "$FAILED" != 0 ]; then say "RESULT FAIL"; R=2
  elif [ "$PARTIAL" = 1 ]; then say "RESULT PARTIAL"; R=3
  else say "RESULT PASS"; R=0; fi
  [ -n "$EVID" ] && cp "$SUM" "$EVID/summary.txt"
  exit "$R"
}

# 0a. --snaplen: app-layer keywords a cut frame may never reach (host only, before any container; NOTE, never FAIL)
if [ -n "$SNAPLEN" ]; then
  SNL="$(python3 -I "$S/snaplen.py" lint --engine snort "$RULE")" || die "python3 failed while checking $RULE for --snaplen"
  if [ -n "$SNL" ]; then
    while IFS= read -r finding; do note snaplen "$(basename "$RULE"):$finding"; done <<<"$SNL"
  fi
fi

# 0. prelint (host only): classic content modifiers written as separate options
prelint() { # $1 rule file -> one "<line>: ..." finding per such option, nothing when there is none
  python3 -I - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], "rb").read().decode("latin-1")
# Split the text into options at ";", outside what Snort 3 never reads as rule options: the lines
# from "#begin" to "#end", a quoted string (a backslash escapes the next character), a "#" comment
# to the end of the line and a /* */ comment.
SKIP = re.compile(r'(?P<block>(?mi:^[ \t]*#begin)(?s:.*?)(?:(?m:^#end)[^\n]*|\Z))'
                  r'|(?P<string>"(?s:(?:\\.|[^"\\])*)(?:"|\\?\Z))'
                  r'|(?P<hash>#[^\n]*)|(?P<c>/\*(?s:.*?)(?:\*/|\Z))')
MOD = re.compile(r'(nocase|depth|offset|distance|within|fast_pattern)(?:\s*:\s*|\s+|\s*$)(.*?)\s*', re.S)
options, live, first, line, i = [], [], 1, 1, 0
boundary = True  # a comment opens only where a token can start, not inside a value (example.com/a#b)
while i < len(text):
    m = SKIP.match(text, i)
    if m and (boundary or m.lastgroup in ("block", "string")):
        end, piece = m.end(), '"' if m.lastgroup == "string" else " "
    else:
        end, piece = i + 1, text[i]
    if piece == ";":  # the option separator
        options.append((first, "".join(live))); live = []
    elif live or not piece.isspace():
        if not live:
            first = line
        live.append(piece)
    boundary = piece.isspace() or piece in '"();:,!'
    line += text.count("\n", i, end)
    i = end
options.append((first, "".join(live)))
for first, option in options:
    option = option.split(")", 1)[0]  # the last option of a rule may end with ")" instead of ";"
    m = MOD.fullmatch(option)
    if not m:
        continue
    key, value = m.groups()
    shown = " ".join(option.split())
    if not re.fullmatch(r"[A-Za-z0-9_ :,-]{1,40}", shown):
        shown = key
    param = key
    if key not in ("nocase", "fast_pattern"):
        param += " " + (value if re.fullmatch(r"-?[A-Za-z0-9_]{1,32}", value) else "N")
    print(f"{first}: '{shown}' is a separate rule option (Snort 2 / Suricata form); Snort 3 rejects it as an unknown "
          f"rule keyword. Make it a parameter of the content it follows: content:\"...\",{param}; "
          f"(references/rule-syntax.md, Content parameters)")
PY
}
PRE="$(prelint "$RULE")" || die "python3 failed while pre-linting $RULE"
if [ -n "$PRE" ]; then
  while IFS= read -r finding; do fail prelint "$(basename "$RULE"):$finding"; done <<<"$PRE"
  finish
fi

relay "$S/snort.sh" info || exit 1
pass prelint "no classic content modifier as a separate option (nocase, depth, offset, distance, within, fast_pattern)"

# 1. rule shape
SHAPE="$(awk -v sids="$(IFS=,; echo "${SIDS[*]}")" '
  BEGIN { k = split(sids, want, ","); for (j = 1; j <= k; j++) listed[want[j]] = 1 }
  /^[[:space:]]*(#|$)/ { next }
  { n++; if ($0 ~ /\\[[:space:]]*$/) cont=1
    s = ""; if (match($0, /sid:[[:space:]]*[0-9]+[[:space:]]*;/)) { s=substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s) }
    if (s != "" && (s in listed)) { t[s]++; if ($0 !~ /rev:[[:space:]]*[0-9]+/) norev[s]=1; if ($0 ~ /flowbits:[[:space:]]*noalert/) tnoalert[s]=1; next }
    if ($0 !~ /flowbits:[[:space:]]*noalert/) other++
    if (match($0, /sid:[[:space:]]*[0-9]+/)) { s=substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); if (s+0 < 1000000) lowhelper=s }
    else nosid++ }
  END {
    if (n == 0) { print "FAIL no rule in the file"; exit }
    if (cont) { print "FAIL a line ends with \\ : write each rule on one line"; exit }
    for (j = 1; j <= k; j++) { sid = want[j]
      if (t[sid] != 1) { print "FAIL " t[sid]+0 " rule(s) with sid:" sid "; need exactly one"; exit }
      if (norev[sid]) { print "FAIL the sid:" sid " rule has no rev:"; exit }
      if (tnoalert[sid]) { print "FAIL the sid:" sid " rule has flowbits:noalert, so it can never alert"; exit } }
    if (other) { print "FAIL " other " other alerting rule(s); extra rules must be flowbits:noalert helpers" (k > 1 ? " or a sid given with --sid" : ""); exit }
    if (nosid) { print "FAIL " nosid " helper rule(s) without sid"; exit }
    if (lowhelper != "") { print "FAIL helper sid " lowhelper " is below 1000000; use local sids"; exit }
    if (k == 1) print "PASS 1 detection rule sid:" sids " + " n-1 " flowbits:noalert helper(s)"
    else print "PASS " k " detection rules sid:" sids " + " n-k " flowbits:noalert helper(s)" }' "$RULE")"
case "$SHAPE" in
  PASS*) pass rule "${SHAPE#PASS }";;
  *) fail rule "${SHAPE#FAIL }";;
esac
for SID in "${SIDS[@]}"; do
  [ "$SID" -lt 1000000 ] && note rule "sid $SID is below 1000000 (reserved for Snort/Talos rules); use a local sid from snort.sh next-sid"
done
SID="${SIDS[0]}"

# 2. lint
LINT_OK=1
relay "$S/snort.sh" lint --rules "$RULE" --log "$WORK/lint.log"; rc=$?
[ "$rc" = 0 ] || { LINT_OK=0; FAILED=1; }

# 3. provenance (cyberlab sidecar)
prov() { # $1 pcap -> one PASS/FAIL line (+ NOTE crafted)
  python3 -I - "$1" <<'PY'
import hashlib, json, os, sys
p = sys.argv[1]; name = os.path.basename(p)
side = (p[:-5] if p.endswith(".pcap") else p) + ".provenance.json"
def out(s): print(s); sys.exit(0)
if not os.path.isfile(side):
    out(f"FAIL provenance {name}: no {os.path.basename(side)} next to it; get the trace from cyberlab (references/lab-traffic.md)")
try:
    d = json.load(open(side))
except Exception as e:
    out(f"FAIL provenance {name}: {os.path.basename(side)} is not valid JSON ({e})")
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
origin = d.get("origin")
if d.get("trace") != name:
    out(f"FAIL provenance {name}: sidecar trace is {d.get('trace')!r}, not {name!r}")
if d.get("sha256") != h:
    out(f"FAIL provenance {name}: sha256 {h[:12]} differs from the sidecar's {str(d.get('sha256'))[:12]} (pcap changed after capture)")
if origin not in ("lab capture", "crafted (synthetic)"):
    out(f"FAIL provenance {name}: origin {origin!r} is not a cyberlab origin")
# cyberlab writes the sidecar BEFORE it verifies the trace, and keeps a trace that failed verify:
# the sidecar alone does not prove the trace met its expectations.
vj = os.path.join(os.path.dirname(p) or ".", "verify.json")
if os.path.isfile(vj):
    key = d.get("original_trace") or name
    try:
        e = json.load(open(vj)).get(key)
    except Exception as x:
        out(f"FAIL provenance {name}: cyberlab verify: verify.json is not valid JSON ({x})")
    if not isinstance(e, dict):
        out(f"FAIL provenance {name}: cyberlab verify: no {key!r} entry in verify.json; run `cyberlab verify <lab> {key}`")
    if e.get("sha256") != h:
        out(f"FAIL provenance {name}: cyberlab verify: verify.json sha256 {str(e.get('sha256'))[:12]} is not the pcap's {h[:12]} (stale entry); run `cyberlab verify <lab> {key}`")
    checks = e.get("checks")
    if not isinstance(checks, list) or not checks:
        out(f"FAIL provenance {name}: cyberlab verify: no checks recorded in verify.json")
    bad = [c for c in checks if not isinstance(c, dict) or c.get("ok") is not True]
    if bad:
        first = bad[0].get("check", "?") if isinstance(bad[0], dict) else bad[0]
        out(f"FAIL provenance {name}: cyberlab verify failed {len(bad)} of {len(checks)} check(s), first: {first}; fix the lab and re-run the mission")
    ver = f"cyberlab verify {len(checks)} check(s) ok"
elif d.get("cyberlab_verify") == "pass":
    ver = f"cyberlab verify pass ({d.get('cyberlab_verify_checks', '?')} check(s), recorded at registration)"
else:
    out(f"FAIL provenance {name}: cyberlab verify: no verify.json next to it and no cyberlab_verify in the sidecar; use the trace from the cyberlab out/ dir")
print(f"PASS provenance {name}: {origin}, sha256 {h[:12]} matches, {ver}, lab {d.get('lab', '?')}, {d.get('frames', '?')} frames")
if origin == "crafted (synthetic)":
    print(f"NOTE crafted    {name}: synthetic trace; timing/rate/order/framing UNTESTED")
PY
}
for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"}; do
  line="$(prov "$p")" || die "python3 failed while reading the provenance of $p"
  say "$line"; grep -q '^FAIL' <<<"$line" && FAILED=1
done
for p in ${EXTRAS[@]+"${EXTRAS[@]}"}; do note provenance "$(basename "$p"): none (--extra; never counts as cyberlab evidence)"; done

# 4-6. runtime, attack, benign
mkdir -p "$WORK/run" "$WORK/verdict"
# gated ROLE INDEX: the sids a trace gates (an --attack trace may be scoped with --attack SIDS=PCAP)
gated() { local f=""; [ "$1" = attack ] && f="${AFOR[$(( $2 - 1 ))]:-}"; if [ -n "$f" ]; then printf '%s' "$f" | tr ',' ' '; else echo "${SIDS[*]}"; fi; }
verdict_of() { case "$1" in attack) [ "$2" -ge "$MIN" ] && echo ok || echo miss;; *) [ "$2" -eq 0 ] && echo ok || echo miss;; esac; }
# tally ROLE INDEX ALERTS: CNT = "sid:n" for every listed sid, V = the verdict of each gated sid (one
# "ok"/"miss" word per gated sid, so one sid gives one word), D = how the counts are shown, N = the first sid's count
tally() {
  local s n g; CNT=""; V=""
  g=" $(gated "$1" "$2") "
  for s in "${SIDS[@]}"; do
    n="$("$S/snort.sh" count --alerts "$3" --sid "$s")" || die "counting alerts failed for $(basename "$(dirname "$3")")"
    CNT="$CNT $s:$n"
    case "$g" in *" $s "*) V="$V $(verdict_of "$1" "$n")";; esac
  done
  CNT="${CNT# }"; V="${V# }"; N="${CNT%% *}"; N="${N#*:}"
  if [ ${#SIDS[@]} -eq 1 ]; then D="$N alert(s) for sid $SID"; else D="alerts by sid $CNT"; fi
}
run_one() { # $1 role, $2 index, $3 pcap
  local role="$1" label name g pair s n missed=0
  label="$1$2_$(basename "$3" .pcap)"; name="$(basename "$3")"
  if [ "$LINT_OK" = 0 ]; then note "$role" "$name: not replayed (lint failed)"; return; fi
  relay "$S/snort.sh" replay --rules "$RULE" --pcap "$3" --out "$WORK/run/$label" || { FAILED=1; return; }
  tally "$role" "$2" "$WORK/run/$label/alert_json.txt"
  [ "$role" = extra ] || echo "$V" > "$WORK/verdict/$role$2.none"
  g=" $(gated "$role" "$2") "
  for pair in $CNT; do
    s="${pair%%:*}"; n="${pair#*:}"
    case "$role" in
      attack) case "$g" in
                *" $s "*) if [ "$n" -ge "$MIN" ]; then pass attack "$name: $n alert(s) for sid $s (need >= $MIN)"
                          else fail attack "$name: $n alert(s) for sid $s (need >= $MIN)"; missed=1; fi;;
                *) note attack "$name: $n alert(s) for sid $s (not gated: this trace is scoped to sid${g% })";;
              esac;;
      benign) if [ "$n" -eq 0 ]; then pass benign "$name: 0 alerts for sid $s"
              else fail benign "$name: $n false-positive alert(s) for sid $s"; head -n 2 "$WORK/run/$label/alert_json.txt" | cut -c1-300 | sed 's/^/     sample: /'; fi;;
      extra)  note extra "$name: $n alert(s) for sid $s (not cyberlab evidence)";;
    esac
  done
  [ "$missed" = 1 ] && "$S/snort.sh" count --alerts "$WORK/run/$label/alert_json.txt" | sed 's/^/     alerts by gid:sid: /'
  return 0
}
# --snaplen N: replay copies cut to N bytes per packet (same basename, under $WORK/snaplen/<role><n>/);
# provenance above was checked on the originals
RATTACKS=(${ATTACKS[@]+"${ATTACKS[@]}"}); RBENIGNS=(${BENIGNS[@]+"${BENIGNS[@]}"}); REXTRAS=(${EXTRAS[@]+"${EXTRAS[@]}"})
snapcut() { # $1 role, $2 index, $3 pcap -> CUT = the cut copy
  local d="$WORK/snaplen/$1$2" h
  mkdir -p "$d" || die "cannot create $d"
  CUT="$d/$(basename "$3")"
  h="$(python3 -I "$S/snaplen.py" cut "$SNAPLEN" "$3" "$CUT")" || die "cutting $3 to $SNAPLEN bytes failed (see the error above)"
  note snaplen "$(basename "$3"): cut to $SNAPLEN bytes per packet (editcap -s $SNAPLEN), sha256 ${h:0:12}, replayed instead of the original"
  CUTS+=("$h $3")
}
if [ -n "$SNAPLEN" ] && [ "$LINT_OK" = 1 ]; then
  i=0; for p in ${ATTACKS[@]+"${ATTACKS[@]}"}; do i=$((i+1)); snapcut attack "$i" "$p"; RATTACKS[$((i-1))]="$CUT"; done
  i=0; for p in ${BENIGNS[@]+"${BENIGNS[@]}"}; do i=$((i+1)); snapcut benign "$i" "$p"; RBENIGNS[$((i-1))]="$CUT"; done
  i=0; for p in ${EXTRAS[@]+"${EXTRAS[@]}"}; do i=$((i+1)); snapcut extra "$i" "$p"; REXTRAS[$((i-1))]="$CUT"; done
fi
i=0; for p in ${RATTACKS[@]+"${RATTACKS[@]}"}; do i=$((i+1)); run_one attack "$i" "$p"; done
i=0; for p in ${RBENIGNS[@]+"${RBENIGNS[@]}"}; do i=$((i+1)); run_one benign "$i" "$p"; done
i=0; for p in ${REXTRAS[@]+"${REXTRAS[@]}"}; do i=$((i+1)); run_one extra "$i" "$p"; done

# 7. capture profiles (--profiles rule-test): cyberlab's checksum-bad and pcapng copies of the traces
PROF_SET="checksum-bad pcapng"; DEF_CK=all
ckname() { case "$1" in none) echo "-k none";; *) echo "default(-k $1)";; esac; }
# want_of ROLE VERDICT: the verdict in words; with several sids, all "ok" reads as one "ok"
want_of() { local v="$2"; case " $v " in *" miss "*) [ "$v" = miss ] || v=miss-some;; *) v=ok;; esac
  case "$1:$v" in attack:miss-some) echo "< $MIN alert(s) for a gated sid"; return;; benign:miss-some) echo "false-positive alert(s) for a sid"; return;; esac
  case "$1:$v" in attack:ok) echo ">= $MIN alert(s)";; attack:*) echo "< $MIN alert(s)";; *:ok) echo "0 alerts";; *) echo "false-positive alert(s)";; esac; }
pstem() { local b; b="$(basename "$1")"; b="${b%.pcapng}"; echo "${b%.pcap}"; }
# preplay LABEL PCAP MODE ROLE INDEX: replay in checksum MODE; tally sets V, D and N; returns 2 when the replay failed
preplay() {
  relay "$S/snort.sh" replay --rules "$RULE" --pcap "$2" --out "$WORK/run/$1" --checksum "$3" || return 2
  tally "$4" "$5" "$WORK/run/$1/alert_json.txt"
}
profiles() {
  local prof role i p name ref v out status path mode pn hint l rc names CLLOG=""
  if [ "$LINT_OK" = 0 ]; then note profile "$PROFILES: not replayed (lint failed)"; return; fi
  # the originals in the engine's default checksum mode: the reference for the default-mode profile runs
  for role in attack benign; do
    if [ "$role" = attack ]; then set -- ${ATTACKS[@]+"${ATTACKS[@]}"}; else set -- ${BENIGNS[@]+"${BENIGNS[@]}"}; fi
    i=0
    for p in "$@"; do
      i=$((i+1)); name="$(basename "$p")"
      ref="$(cat "$WORK/verdict/$role$i.none" 2>/dev/null)"
      [ -n "$ref" ] || { note profile "$name: profiles not replayed (the original's replay failed)"; continue; }
      preplay "$role${i}_$(pstem "$p")_original_$DEF_CK" "$p" "$DEF_CK" "$role" "$i" || { FAILED=1; continue; }
      v="$V"; echo "$v" > "$WORK/verdict/$role$i.$DEF_CK"
      if [ "$v" = "$ref" ]; then pass profile "original $(ckname "$DEF_CK") $name: $D, same verdict as -k none ($(want_of "$role" "$v"))"
      else note profile "original $(ckname "$DEF_CK") $name: $D where -k none gave $(want_of "$role" "$ref"): the lab trace itself fails the checksum checks; the profile runs below compare like with like"; fi
    done
  done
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
        2) note profile "cyberlab profile $l --set rule-test ${names[*]}: exit 2, some traces not profiled (lines below)";;
        *) tail -n 5 "$CLLOG" >&2; die "cyberlab profile $l --set rule-test ${names[*]} failed (exit $rc); fix the cyberlab environment and re-run.";;
      esac
    done
  fi
  for prof in $PROF_SET; do
    for role in attack benign; do
      if [ "$role" = attack ]; then set -- ${ATTACKS[@]+"${ATTACKS[@]}"}; else set -- ${BENIGNS[@]+"${BENIGNS[@]}"}; fi
      i=0
      for p in "$@"; do
        i=$((i+1)); name="$(basename "$p")"
        out="$(python3 -I "$S/rule_profiles.py" check --profile "$prof" --pcap "$p" ${CLLOG:+--log "$CLLOG"})" || die "python3 failed while checking the $prof profile of $name"
        status="$(head -n 1 <<<"$out")"; path="$(sed -n 's/^PATH //p' <<<"$out")"
        say "$status"; case "$status" in FAIL*) FAILED=1;; esac
        [ -n "$path" ] || continue
        PROFILED+=("$path"); pn="$prof/$(basename "$path")"
        for mode in "$DEF_CK" none; do
          ref="$(cat "$WORK/verdict/$role$i.$mode" 2>/dev/null)"
          [ -n "$ref" ] || { note profile "$pn $(ckname "$mode"): not replayed (no verdict on the original in this mode)"; continue; }
          preplay "$role${i}_$(pstem "$p")_${prof}_$mode" "$path" "$mode" "$role" "$i" || { FAILED=1; continue; }
          v="$V"
          if [ "$v" = "$ref" ]; then
            pass profile "$pn $(ckname "$mode"): $D, same verdict as the original ($(want_of "$role" "$v"))"
          elif [ "$mode" = none ]; then
            hint="the verdict changes with checksum checks off"; [ "$prof" = pcapng ] && hint="$hint; a pcapng miss points at the reader, not the rule"
            fail profile "$pn $(ckname "$mode"): $D where the original gave $(want_of "$role" "$ref"): $hint"
          else
            case "$prof" in
              checksum-bad) hint="Snort's default checksum mode skips packets whose TCP/UDP checksum is wrong (NIC offload): the evaluation needs -k none (config checksum_mode: none)";;
              pcapng) hint="only the file format differs: check the engine's pcapng reader";;
              *) hint="the profile changes the verdict in the default checksum mode";;
            esac
            note profile "$pn $(ckname "$mode"): $D where the original gave $(want_of "$role" "$ref") in the same mode: $hint"
          fi
        done
      done
    done
  done
}
[ -n "$PROFILES" ] && profiles

if [ "$NA" -eq 0 ] && [ "$NB" -eq 0 ]; then
  note provenance "UNTESTED: no cyberlab trace given (no-lab mode)"
  note attack "UNTESTED: no --attack pcap"
  note benign "UNTESTED: no --benign pcap"
  PARTIAL=1
fi

finish
