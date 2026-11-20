#!/usr/bin/env bash
# Test one Snort 3 rule file: pre-lint, shape, lint, cyberlab provenance, runtime, attack and benign alert counts.
#
# Usage:
#   test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid> --attack A [--attack A2]... --benign B [--benign B2]...
#                [--min-alerts N] [--extra X]... [--evidence DIR] [--keep]
#   Repeat --attack / --benign / --extra once per trace (each takes exactly one pcap).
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
#   attack      every --attack pcap: alerts with gid 1 and exactly sid <sid> >= N (default 1)
#   benign      every --benign pcap: 0 such alerts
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
RULE=""; SID=""; MIN=1; EVID=""; KEEP=0
ATTACKS=(); BENIGNS=(); EXTRAS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rule|--sid|--attack|--benign|--extra|--min-alerts|--evidence)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in
        --rule) RULE="$2";; --sid) SID="$2";; --attack) ATTACKS+=("$2");; --benign) BENIGNS+=("$2");;
        --extra) EXTRAS+=("$2");; --min-alerts) MIN="$2";; --evidence) EVID="$2";;
      esac
      shift 2;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$RULE" ] || die "missing --rule <file.rules>. Example: $0 --rule rules/1000001.ftp_bruteforce.rules --sid 1000001 --attack labs/1000001.ftp_bruteforce/out/attack.pcap --benign labs/1000001.ftp_bruteforce/out/benign.pcap"
[ -f "$RULE" ] || die "rule file not found: $RULE"
case "$SID" in ''|*[!0-9]*) die "--sid must be the numeric sid written in $RULE, got '${SID}'";; esac
case "$MIN" in ''|*[!0-9]*|0) die "--min-alerts must be a positive integer, got '$MIN'";; esac
NA=${#ATTACKS[@]}; NB=${#BENIGNS[@]}
if [ "$NA" -gt 0 ] && [ "$NB" -eq 0 ]; then die "--attack given without --benign: pass both (cyberlab attack.pcap and benign.pcap), or neither for no-lab mode."; fi
if [ "$NB" -gt 0 ] && [ "$NA" -eq 0 ]; then die "--benign given without --attack: pass both, or neither for no-lab mode."; fi
for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"} ${EXTRAS[@]+"${EXTRAS[@]}"}; do
  [ -f "$p" ] || die "pcap not found: $p"
done
command -v python3 >/dev/null 2>&1 || die "python3 not found on the host; it parses the cyberlab provenance JSON (stdlib only)."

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
      for p in ${ATTACKS[@]+"${ATTACKS[@]}"} ${BENIGNS[@]+"${BENIGNS[@]}"} ${EXTRAS[@]+"${EXTRAS[@]}"}; do
        echo "SHA256 $(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$p") $p"
      done; } >> "$SUM"
    [ -f "$WORK/lint.log" ] && cp "$WORK/lint.log" "$EVID/lint.log"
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
SHAPE="$(awk -v sid="$SID" '
  /^[[:space:]]*(#|$)/ { next }
  { n++; if ($0 ~ /\\[[:space:]]*$/) cont=1
    if ($0 ~ ("sid:[[:space:]]*" sid "[[:space:]]*;")) { t++; if ($0 !~ /rev:[[:space:]]*[0-9]+/) norev=1; if ($0 ~ /flowbits:[[:space:]]*noalert/) tnoalert=1; next }
    if ($0 !~ /flowbits:[[:space:]]*noalert/) other++
    if (match($0, /sid:[[:space:]]*[0-9]+/)) { s=substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); if (s+0 < 1000000) lowhelper=s }
    else nosid++ }
  END {
    if (n == 0) { print "FAIL no rule in the file"; exit }
    if (cont) { print "FAIL a line ends with \\ : write each rule on one line"; exit }
    if (t != 1) { print "FAIL " t+0 " rule(s) with sid:" sid "; need exactly one"; exit }
    if (norev) { print "FAIL the sid:" sid " rule has no rev:"; exit }
    if (tnoalert) { print "FAIL the sid:" sid " rule has flowbits:noalert, so it can never alert"; exit }
    if (other) { print "FAIL " other " other alerting rule(s); extra rules must be flowbits:noalert helpers"; exit }
    if (nosid) { print "FAIL " nosid " helper rule(s) without sid"; exit }
    if (lowhelper != "") { print "FAIL helper sid " lowhelper " is below 1000000; use local sids"; exit }
    print "PASS 1 detection rule sid:" sid " + " n-1 " flowbits:noalert helper(s)" }' "$RULE")"
case "$SHAPE" in
  PASS*) pass rule "${SHAPE#PASS }";;
  *) fail rule "${SHAPE#FAIL }";;
esac
[ "$SID" -lt 1000000 ] && note rule "sid $SID is below 1000000 (reserved for Snort/Talos rules); use a local sid from snort.sh next-sid"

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
mkdir -p "$WORK/run"
run_one() { # $1 role, $2 index, $3 pcap
  local role="$1" label name
  label="$1$2_$(basename "$3" .pcap)"; name="$(basename "$3")"
  if [ "$LINT_OK" = 0 ]; then note "$role" "$name: not replayed (lint failed)"; return; fi
  relay "$S/snort.sh" replay --rules "$RULE" --pcap "$3" --out "$WORK/run/$label" || { FAILED=1; return; }
  local n; n="$("$S/snort.sh" count --alerts "$WORK/run/$label/alert_json.txt" --sid "$SID")" || die "counting alerts failed for $name"
  case "$role" in
    attack) if [ "$n" -ge "$MIN" ]; then pass attack "$name: $n alert(s) for sid $SID (need >= $MIN)"
            else fail attack "$name: $n alert(s) for sid $SID (need >= $MIN)"
                 "$S/snort.sh" count --alerts "$WORK/run/$label/alert_json.txt" | sed 's/^/     alerts by gid:sid: /'; fi;;
    benign) if [ "$n" -eq 0 ]; then pass benign "$name: 0 alerts for sid $SID"
            else fail benign "$name: $n false-positive alert(s) for sid $SID"; head -n 2 "$WORK/run/$label/alert_json.txt" | cut -c1-300 | sed 's/^/     sample: /'; fi;;
    extra)  note extra "$name: $n alert(s) for sid $SID (not cyberlab evidence)";;
  esac
}
i=0; for p in ${ATTACKS[@]+"${ATTACKS[@]}"}; do i=$((i+1)); run_one attack "$i" "$p"; done
i=0; for p in ${BENIGNS[@]+"${BENIGNS[@]}"}; do i=$((i+1)); run_one benign "$i" "$p"; done
i=0; for p in ${EXTRAS[@]+"${EXTRAS[@]}"}; do i=$((i+1)); run_one extra "$i" "$p"; done

if [ "$NA" -eq 0 ] && [ "$NB" -eq 0 ]; then
  note provenance "UNTESTED: no cyberlab trace given (no-lab mode)"
  note attack "UNTESTED: no --attack pcap"
  note benign "UNTESTED: no --benign pcap"
  PARTIAL=1
fi

finish
