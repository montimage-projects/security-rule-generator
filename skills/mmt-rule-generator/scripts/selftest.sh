#!/usr/bin/env bash
# Self-test of this skill's scripts: prove the environment guards and registration helpers behave
# the way the docs claim, in a scratch mmt-security tree with stub engine binaries — no container
# or MMT install needed. Run it after editing any script of this skill.
#
# Usage: selftest.sh [--keep]
#
# Fixture: a fake mmt-security repo ($T/repo*/ ) holding src/main_gen_plugin.c, rules/, check/,
# and stub compile_rule / mmt_sec_standalone / rule_info (plus a stub `make` earlier in PATH).
# The engine stub emits one alert line per rules/*.so in its cwd — benign-named pcaps get none —
# and STUB_MODE=crash makes it die "Interrupted by signal 11" on every call, like the
# ABI-mismatched prebuilt binary that motivated the sanity pass.
#
# Cases (each prints "PASS case <name>" when the command gives the expected exit code and line):
#   sanity-crash        engine dies on every pcap           -> exit 1, env message, never FAIL runtime
#   sanity-crash-l      same repo without check/pcap        -> exit 1 via the -l fallback
#   sanity-ok           healthy stub engine                 -> PASS sanity ... RESULT PASS
#   sanity-nopcap       repo without check/pcap             -> NOTE sanity UNTESTED, RESULT PASS
#   snaplen-*           test_rule.sh --snaplen (#101): an http.uri rule prints a NOTE snaplen line naming
#                       the attribute before the engine runs (snaplen-warn; editcap a failing stub), never for
#                       tcp.payload_len or a string; without --snaplen no snaplen line (snaplen-off); a header
#                       rule no NOTE (snaplen-header); --snaplen 0 / abc, with --profiles, no value -> exit 1;
#                       --snaplen 64 on 200-byte frames -> cut NOTE lines, RESULT PASS, and the engine ran only
#                       the cut copies (snaplen-pass, snaplen-engine, snaplen-cut: skipped without editcap);
#                       snaplen-copies: snaplen.py is byte-identical in the three generator skills
#   add-warn            1 of 5 rules compiled               -> WARN naming make sample_rules
#   add-nowarn          all rules compiled                  -> no WARN, PASS "as compiled"
#   add-unchanged       previous expect still true          -> PASS "unchanged (verified...)"
#   add-stale           stock rule added since the expect   -> exit 2 FAIL pre-existing, --regen hint
#   add-regen           same + --regen                      -> WARN rewritten ids, PASS regenerated
#   add-regen-noexpect  --regen with no expect file         -> exit 1
#   add-benign          --benign, scenario trace, 0 alerts  -> PASS "raised 0 alerts on the benign trace",
#                       copied to check/pcap/benign-noise.<scenario>.pcap (#151)
#   add-benign-shared   a second rule registers it again    -> PASS "unchanged (verified ...)"
#   add-benign-others   stock rules alert, the rule not     -> PASS, their lines are the expect
#   add-benign-alerts   the rule alerts on the benign trace -> exit 2 FAIL, no expect, no pcap copy left
#   add-benign-differs  shared trace re-run (other bytes)   -> exit 1, check/pcap copy untouched
#   add-benign-regen    same + --regen                      -> WARN replacing, PASS naming the replaced pcap
#   add-benign-regen-fail  --regen replaces a shared trace, then the rule alerts -> exit 2, and
#                       (add-benign-regen-restored) the original pcap bytes and the expect are back
#   add-zero            evidence mode, rule silent          -> exit 2 naming --benign, no pcap copy left
#   id-basic            rules ids {5,7,9}                   -> 10
#   id-checkdir         + check/pcap/20.foo.pcap            -> 21
#   id-series           --series 230 with 230,231 used      -> 232
#   id-series-high      --series 500                        -> 500
#   id-taken            --check on a rules/ id              -> TAKEN, exit 2
#   id-taken-check      --check on a check/-only id         -> TAKEN naming the file, exit 2
#   id-free             --check on a free id                -> FREE
#   id-cwd              run inside the checkout itself      -> the checkout's ids, not the skill repo's
#   id-env              MMT_SEC_REPO set                    -> honoured
#   id-legacy           no checkout anywhere                -> exit 1 "no rules/*.xml"
#   deps-*              cyberlab_deps.sh probe/acquire/release with stub asm 2.7.0
#                       (no `deps` subcommand — the issue-37 environment), stub asm
#                       with `deps`, and fixture local checkouts ($CYBERLAB_DIR and
#                       a sibling cyberlab/ of --repo) — lab-free
#   novalue-*           a value-taking flag given last      -> exit 1 (20 s watchdog)
#   exclusive           --check and --series together       -> exit 1
#   id-notnum           --check abc                         -> exit 1
#   usage               test_rule.sh without --rule         -> exit 1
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
#   fi-capec-*      fetch_intel.py --capec on an offline CAPEC STIX fixture (#71): mapped patterns
#                   with id/name/URL, a sub-technique inherits its parent's mappings labelled
#                   "(via parent …)", an unmapped parent names its mapped sub-techniques, a fetch
#                   failure exits 3, a non-technique id exits 1, --bundle reads a local copy
#   fi-cve-*        fetch_intel.py <CVE-id> --capec (#87): the CAPEC patterns linked to the CVE's CWE
#                   ids, citing the CVE record and the bundle; no CWE (NVD-CWE-noinfo) or no link ->
#                   "CAPEC: none"; every CVE source failing exits 3; --bundle reads a local copy;
#                   fi-help: --help exits 0
#   ltd-*           references/learn-then-detect.md (#95): every excerpt is a verbatim part of a tested rule
#                   in examples/2026-12-04-learn-then-detect/mmt-rules/ (check_doc_snippets.py, skipped with a
#                   NOTE in an installed copy that has no examples/), a one-byte drift fails, and no rule
#                   file (.xml) lives under references/
#   ht-*            references/host-tagging.md (#96): the same check on its excerpts of the rules in
#                   examples/2026-12-04-host-tagging/mmt-rules/ (skipped with the ltd-* cases), and a
#                   one-byte drift fails
#   fm-*            flow_metrics.py (#71): TP/FP/FN, precision/recall/F1, unmapped alerts counted
#                   separately (incl. unparseable lines); --rule filters; ambiguous day/month CSV
#                   cells warn, slashed cells that parse with hour <= 8 warn (CIC-IDS2017's 12-hour clock);
#                   usage, missing file and absent-rule errors exit 1
# Exit: 0 every case as expected (RESULT PASS), 2 a case failed, 1 usage/environment error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done

T="$(mktemp -d "${TMPDIR:-/tmp}/mmt-selftest.XXXXXX")" || die "cannot create a temp dir"
T="$(cd "$T" && pwd)"   # canonicalize ($TMPDIR may end in /; case regexes compare paths)
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $T" || rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/pcaps" "$T/newrule"

# --- stubs ------------------------------------------------------------------------------------
# engine: -l lists, -t/-f run; one alert line (col 5 = id) per ./rules/*.so unless the pcap is
# named *benign* or the id is in STUB_QUIET_IDS (space-separated); STUB_MODE=crash dies like the
# ABI-mismatched binary did.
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
mkdir -p "$out"
[ -n "${STUB_PCAP_LOG:-}" ] && echo "$pcap" >> "$STUB_PCAP_LOG"
case "$(basename "$pcap")" in *benign*) : ;; *)
  for so in ./rules/*.so; do
    [ -e "$so" ] || continue
    id="$(basename "$so" | cut -d. -f1)"
    case " ${STUB_QUIET_IDS:-} " in *" $id "*) continue;; esac
    echo "1,2,3,4,$id,stub alert for rule $id"
  done > "$out/mmt-security-stub.csv";;
esac
exit 0
EOF
# compiler: create the output file (a .so, or the gen.c the lint greps); print nothing suspect.
cat > "$T/bin/compiler-stub" <<'EOF'
#!/bin/sh
case "$1" in *.c) printf '/* generated */\n' > "$1";; *) printf 'stub' > "$1";; esac
exit 0
EOF
# rule_info: enough for the "Rule id: <n>" grep and the variables line.
cat > "$T/bin/info-stub" <<'EOF'
#!/bin/sh
echo "Rule id: $(basename "$1" .so)"
echo "variables  : - tcp.flags"
exit 0
EOF
# make: the _check.<name> recipe, faked.
cat > "$T/bin/make" <<'EOF'
#!/bin/sh
[ "${STUB_MAKE_FAIL:-}" = "1" ] && { echo "diff output"; echo "execution log:"; exit 2; }
echo "  => OK"
exit 0
EOF
chmod +x "$T/bin/"*

# --- scratch repos ----------------------------------------------------------------------------
# repoA: full stock tree for test_rule.sh cases.
R="$T/repoA"
mkdir -p "$R/src" "$R/rules" "$R/check/pcap" "$R/check/expect"
: > "$R/src/main_gen_plugin.c"
ln -s "$T/bin/engine-stub" "$R/mmt_sec_standalone"; ln -s "$T/bin/compiler-stub" "$R/compile_rule"; ln -s "$T/bin/info-stub" "$R/rule_info"
: > "$R/check/pcap/10.http.port.pcap"
# repoA2: same without check/ — exercises the -l fallback.
R2="$T/repoA2"
mkdir -p "$R2/rules"
ln -s "$T/bin/engine-stub" "$R2/mmt_sec_standalone"; ln -s "$T/bin/compiler-stub" "$R2/compile_rule"; ln -s "$T/bin/info-stub" "$R2/rule_info"
# repoB: add_check.sh cases — 4 stock rules without .so plus the new rule's xml.
B="$T/repoB"
mkdir -p "$B/src" "$B/rules" "$B/check/pcap" "$B/check/expect"
: > "$B/src/main_gen_plugin.c"
ln -s "$T/bin/engine-stub" "$B/mmt_sec_standalone"; ln -s "$T/bin/compiler-stub" "$B/compile_rule"; ln -s "$T/bin/info-stub" "$B/rule_info"
for i in 1 2 3 4; do printf '<property property_id="%s"/>\n' "$i" > "$B/rules/$i.stock.xml"; done
# repoid: next_rule_id.sh cases — ids 5,7,9 in rules/.
I="$T/repoid"
mkdir -p "$I/src" "$I/rules"
: > "$I/src/main_gen_plugin.c"
for i in 5 7 9; do printf '<property property_id="%s"/>\n' "$i" > "$I/rules/$i.x.xml"; done

# the rule under test and its pcaps
cat > "$T/newrule/230.new_rule.xml" <<'EOF'
<beginning>
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="230" type_property="ATTACK" description="selftest rule">
    <event value="COMPUTE" event_id="1" description="t" boolean_expression="(ip.src != ip.dst)"/>
</property>
</beginning>
EOF
printf '<property property_id="230"/>\n' > "$B/rules/230.new_rule.xml"
: > "$T/pcaps/attack.pcap"; : > "$T/pcaps/benign.pcap"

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
    printf 'PASS case %-20s exit %s; %s\n' "$name" "$rc" "$(grep -E -- "${res[0]}" "$T/$name.out" | head -1)"
  else
    printf 'FAIL case %-20s exit %s (want %s); missing line(s):%s\n' "$name" "$rc" "$want" "${miss:- none}"
    sed 's/^/     | /' "$T/$name.out" | tail -15
    FAILS=$((FAILS + 1))
  fi
}
# absent NAME REGEX: PASS when $T/NAME.out holds no match (companion of run_case).
absent() {
  if grep -qE -- "$2" "$T/$1.out"; then
    printf 'FAIL case %-20s unwanted line: %s\n' "$1" "$(grep -E -- "$2" "$T/$1.out" | head -1)"; FAILS=$((FAILS + 1))
  else
    printf 'PASS case %-20s no line matching %s\n' "$1" "$2"
  fi
}
# test_rule.sh helpers: TST is the common prefix (env vars), TR the common tail (rule + pcaps).
TST=(env "MMT_SEC_REPO=$R")
TR=(--rule "$T/newrule/230.new_rule.xml" --id 230 --attack "$T/pcaps/attack.pcap" --benign "$T/pcaps/benign.pcap")
# add_check.sh helper: fake repo + stub make on PATH.
ADD=(env "MMT_SEC_REPO=$B" "PATH=$T/bin:$PATH")

# --- test_rule.sh: the engine sanity pass ------------------------------------------------------
run_case sanity-crash 1 'crashes on baseline traffic' 'environment, not the rule' 'mmt-rulegen-dev:local' -- env STUB_MODE=crash "MMT_SEC_REPO=$R" "$S/test_rule.sh" "${TR[@]}"
absent sanity-crash 'FAIL runtime'
run_case sanity-crash-l 1 'crashes on baseline traffic' 'environment, not the rule' -- env STUB_MODE=crash "MMT_SEC_REPO=$R2" "$S/test_rule.sh" "${TR[@]}"
run_case sanity-ok 0 '^PASS sanity +10\.http\.port\.pcap' '^PASS compile ' '^PASS info ' '^PASS runtime ' '^PASS attack ' '^PASS benign ' '^RESULT PASS$' -- "${TST[@]}" "$S/test_rule.sh" "${TR[@]}"
run_case sanity-nopcap 0 'NOTE sanity .*packet-path engine sanity UNTESTED' '^RESULT PASS$' -- env "MMT_SEC_REPO=$R2" "$S/test_rule.sh" "${TR[@]}"

# --- test_rule.sh --snaplen (#101): attribute NOTE, the cut copies the engine runs, value checks ------
SN="$T/snaplen"
{ mkdir -p "$SN/stub" "$SN/real" "$SN/lab/out" && printf '#!/bin/sh\necho "editcap $*" >> "%s/editcap.calls"\nexit 1\n' "$SN" > "$SN/stub/editcap" \
  && chmod +x "$SN/stub/editcap"; } || die "cannot create the --snaplen fixtures in $SN"
# frames.pcap: 3 Ethernet/IPv4/TCP frames of 200 bytes each (classic pcap, snaplen 65535)
python3 -I - "$SN/frames.pcap" <<'PY' || die "cannot write $SN/frames.pcap"
import struct, sys
payload = b"GET /cgi-bin/selftest HTTP/1.1\r\nHost: x\r\n" + b"A" * 200
frames = []
for seq in range(3):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 186, seq, 0, 64, 6, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    tcp = struct.pack("!HHIIBBHHH", 40000, 80, 1000 + seq, 0, 0x50, 0x18, 65535, 0, 0)
    frames.append((b"\x00\x11\x22\x33\x44\x55" * 2 + b"\x08\x00" + ip + tcp + payload)[:200])
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        f.write(struct.pack("<IIII", 1700000000 + i, 0, len(fr), len(fr)) + fr)
PY
# cutcheck.py PCAP N ORIG: every record has incl_len <= N and orig_len = ORIG (the cut keeps the wire length)
cat > "$SN/cutcheck.py" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read(); n, orig = int(sys.argv[2]), int(sys.argv[3])
e = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
off, count, bad = 24, 0, []
while off + 16 <= len(data):
    _, _, incl, wire = struct.unpack(e + "IIII", data[off:off + 16])
    if incl > n or wire != orig:
        bad.append((count, incl, wire))
    off += 16 + incl; count += 1
print(f"cut ok: {count} frames, incl_len <= {n}, orig_len {orig}" if count and not bad and off == len(data) else f"cut bad: {count} frames, {bad[:3]}, end {off}/{len(data)}")
PY
cp "$SN/frames.pcap" "$SN/real/attack.pcap"; cp "$SN/frames.pcap" "$SN/real/benign.pcap"
cp "$SN/frames.pcap" "$SN/lab/out/attack.pcap"; cp "$SN/frames.pcap" "$SN/lab/out/benign.pcap"
cat > "$SN/231.http_rule.xml" <<'EOF'
<beginning>
<!-- http.method in a comment is not read -->
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="231" type_property="ATTACK" description="selftest http rule">
    <event value="COMPUTE" event_id="1" description="t" boolean_expression="((tcp.payload_len &gt; 0)&amp;&amp;(http.uri == 'ssl.x'))"/>
</property>
</beginning>
EOF
SNTR=(--attack "$SN/real/attack.pcap" --benign "$SN/real/benign.pcap")
SNSTUB=(env "MMT_SEC_REPO=$R" "PATH=$SN/stub:$PATH" "$S/test_rule.sh")
run_case snaplen-warn 1 "^NOTE snaplen +231\.http_rule\.xml:4: 'http\.uri' needs MMT-DPI's http parser.*prefer per-packet header attributes" 'cutting .*attack\.pcap to 200 bytes failed' -- "${SNSTUB[@]}" --rule "$SN/231.http_rule.xml" --id 231 "${SNTR[@]}" --snaplen 200
absent snaplen-warn "'(tcp\.payload_len|ssl\.x|http\.method)'"
run_case snaplen-off 0 '^PASS attack ' '^RESULT PASS$' -- "${TST[@]}" "$S/test_rule.sh" --rule "$SN/231.http_rule.xml" --id 231 "${SNTR[@]}"
absent snaplen-off 'snaplen'
run_case snaplen-header 1 'cutting .*attack\.pcap to 200 bytes failed' -- "${SNSTUB[@]}" "${TR[@]}" --snaplen 200
absent snaplen-header '^NOTE snaplen'
run_case snaplen-zero 1 "--snaplen must be a positive integer .*got '0'" -- "${TST[@]}" "$S/test_rule.sh" "${TR[@]}" --snaplen 0
run_case snaplen-abc 1 "--snaplen must be a positive integer .*got 'abc'" -- "${TST[@]}" "$S/test_rule.sh" "${TR[@]}" --snaplen abc
run_case snaplen-profiles 1 '--snaplen cannot be combined with --profiles' -- "${TST[@]}" "$S/test_rule.sh" --rule "$T/newrule/230.new_rule.xml" --id 230 --attack "$SN/lab/out/attack.pcap" --benign "$SN/lab/out/benign.pcap" --profiles rule-test --snaplen 200
LIMIT=20
run_case snaplen-novalue 1 '--snaplen needs a value' -- "${TST[@]}" "$S/test_rule.sh" "${TR[@]}" --snaplen
LIMIT=0
if command -v editcap >/dev/null 2>&1; then
  run_case snaplen-pass 0 '^NOTE snaplen +attack\.pcap: cut to 64 bytes per packet \(editcap -s 64\), sha256 [0-9a-f]{12}' '^NOTE snaplen +benign\.pcap: cut to 64 bytes' '^PASS attack +attack\.pcap: [1-9]' '^PASS benign +benign\.pcap: 0 alerts' '^RESULT PASS$' -- env "STUB_PCAP_LOG=$SN/engine.pcaps" "MMT_SEC_REPO=$R" "$S/test_rule.sh" --rule "$T/newrule/230.new_rule.xml" --id 230 "${SNTR[@]}" --snaplen 64
  # the engine ran the cut copies (work dir snaplen/<role><n>/), never the originals
  run_case snaplen-engine 0 '^ran cut copies$' -- bash -c 'grep -vF "/check/pcap/" "$1" > "$1.runs"; [ "$(grep -c . "$1.runs")" = 2 ] && ! grep -qvE "/snaplen/(attack1/attack|benign1/benign)\.pcap$" "$1.runs" && echo "ran cut copies" || cat "$1.runs"' _ "$SN/engine.pcaps"
  run_case snaplen-cut 0 '^cut ok: 3 frames, incl_len <= 64, orig_len 200$' -- bash -c 'python3 -I "$1" cut 64 "$2" "$3" > /dev/null && python3 -I "$4" "$3" 64 200' _ "$S/snaplen.py" "$SN/frames.pcap" "$SN/cut.pcap" "$SN/cutcheck.py"
else
  echo "NOTE case snaplen-pass         editcap not found on the host: the cut checks (snaplen-pass, snaplen-engine, snaplen-cut) skipped"
fi
run_case snaplen-copies 0 '^identical$' -- bash -c 'n=0; for s in "$(dirname "$1")"/../../*/scripts/snaplen.py; do [ "$s" -ef "$1" ] && continue; [ -e "$s" ] || continue; cmp -s "$1" "$s" || { echo "drift: $s"; exit 1; }; n=$((n+1)); done; [ "$n" -eq 2 ] || { echo "$n sibling copies, want 2"; exit 1; }; echo identical' _ "$S/snaplen.py"

# --- add_check.sh: uncompiled-rules warning, truthful PASS, --regen -----------------------------
run_case add-warn 0 'WARN only 1 of 5 rules are compiled' 'make sample_rules' 'uncompiled: 1\.stock 2\.stock 3\.stock 4\.stock' 'no previous expect' '^PASS check/expect/230\.warn\.csv' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name 230.warn
absent add-warn 'other rules unchanged'
for i in 1 2 3 4; do : > "$B/rules/$i.stock.so"; done
run_case add-nowarn 0 'other rules as compiled \(5 of 5 rules/\*\.xml built; no previous expect\)' '^PASS check/expect/230\.full\.csv' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name 230.full
absent add-nowarn '^WARN only '
{ for i in 1 2 3 4 230; do echo "1,2,3,4,$i,stub alert for rule $i"; done; } > "$B/check/expect/230.same.csv"
run_case add-unchanged 0 'other rules unchanged \(verified against previous expect\)' '^PASS check/expect/230\.same\.csv' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name 230.same
# a stock rule built since the expect was written: engine output gains a rule-56 line.
: > "$B/rules/56.newstock.so"
{ for i in 1 2 3 4 230; do echo "1,2,3,4,$i,stub alert for rule $i"; done; } > "$B/check/expect/230.stale.csv"
run_case add-stale 2 'FAIL pre-existing: alerts of other rules' 're-run with --regen' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name 230.stale
run_case add-regen 0 'WARN --regen rewriting .*accepting changed alert lines for rule id\(s\): 56' 'other rules regenerated' '^PASS check/expect/230\.stale\.csv' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name 230.stale --regen
run_case add-regen-noexpect 1 '--regen only rewrites an existing expect' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name 230.nope --regen

# --- add_check.sh --benign (#151): default-benign-set scenarios in the regression suite ----------
mkdir -p "$T/pcaps/benign-noise" "$T/pcaps/rerun"
printf 'dns trace' > "$T/pcaps/benign-noise/dns.pcap"; printf 'dns trace, re-run' > "$T/pcaps/rerun/dns.pcap"
run_case add-benign 0 '^PASS check/expect/benign-noise\.dns\.csv: rule 230 raised 0 alerts on the benign trace, other rules as compiled' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/benign-noise/dns.pcap" --name benign-noise.dns --benign
run_case add-benign-copy 0 '^copied$' -- bash -c 'cmp -s "$1" "$2" && [ -f "$3" ] && echo copied' _ "$T/pcaps/benign-noise/dns.pcap" "$B/check/pcap/benign-noise.dns.pcap" "$B/check/expect/benign-noise.dns.csv"
run_case add-benign-shared 0 'rule 230 raised 0 alerts on the benign trace, other rules unchanged \(verified against previous expect\)' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/benign-noise/dns.pcap" --name benign-noise.dns --benign
run_case add-benign-others 0 '^PASS check/expect/noise\.quiet\.csv: rule 230 raised 0 alerts' -- env STUB_QUIET_IDS=230 "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name noise.quiet --benign
run_case add-benign-others-expect 0 '^ids 1 2 3 4 56$' -- bash -c 'echo "ids $(cut -d, -f5 "$1" | tr "\n" " " | sed "s/ $//")"' _ "$B/check/expect/noise.quiet.csv"
run_case add-benign-alerts 2 '^FAIL rule 230 raised 1 alert\(s\) on the benign trace check/pcap/noise\.loud\.pcap: a false positive to fix in the rule' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/attack.pcap" --name noise.loud --benign
run_case add-benign-alerts-clean 0 '^nothing written$' -- bash -c '[ ! -e "$1/check/expect/noise.loud.csv" ] && [ ! -e "$1/check/pcap/noise.loud.pcap" ] && echo "nothing written"' _ "$B"
run_case add-benign-differs 1 'check/pcap/benign-noise\.dns\.pcap already holds a different trace' 're-run with --regen' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/rerun/dns.pcap" --name benign-noise.dns --benign
run_case add-benign-differs-kept 0 '^kept$' -- bash -c 'cmp -s "$1" "$2" && [ -f "$3" ] && echo kept' _ "$T/pcaps/benign-noise/dns.pcap" "$B/check/pcap/benign-noise.dns.pcap" "$B/check/expect/benign-noise.dns.csv"
run_case add-benign-regen 0 'WARN --regen replacing check/pcap/benign-noise\.dns\.pcap' '^PASS check/expect/benign-noise\.dns\.csv: rule 230 raised 0 alerts.*; check/pcap/benign-noise\.dns\.pcap replaced \(--regen\); make' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/rerun/dns.pcap" --name benign-noise.dns --benign --regen
# a --regen replacement that then fails must put the old trace back next to the old expect
printf 'shared trace' > "$T/pcaps/shared.pcap"; printf 'shared trace, re-run' > "$T/pcaps/rerun/shared.pcap"
env STUB_QUIET_IDS=230 "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/shared.pcap" --name noise.shared --benign > "$T/noise-shared-setup.out" 2>&1 \
  && cp "$B/check/expect/noise.shared.csv" "$T/noise.shared.expect.orig" || { echo "FAIL setup noise.shared"; FAILS=$((FAILS+1)); }
run_case add-benign-regen-fail 2 'WARN --regen replacing check/pcap/noise\.shared\.pcap' '^FAIL rule 230 raised 1 alert\(s\) on the benign trace check/pcap/noise\.shared\.pcap' 'restored the previous check/pcap/noise\.shared\.pcap' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/rerun/shared.pcap" --name noise.shared --benign --regen
run_case add-benign-regen-restored 0 '^restored$' -- bash -c 'cmp -s "$1" "$2" && cmp -s "$3" "$4" && echo restored' _ "$T/pcaps/shared.pcap" "$B/check/pcap/noise.shared.pcap" "$T/noise.shared.expect.orig" "$B/check/expect/noise.shared.csv"
run_case add-zero 2 'raised 0 alerts on check/pcap/230\.silent_benign\.pcap; nothing to register \(a benign trace takes --benign\)' -- "${ADD[@]}" "$S/add_check.sh" --id 230 --pcap "$T/pcaps/benign.pcap" --name 230.silent_benign
run_case add-zero-clean 0 '^no copy left$' -- bash -c '[ ! -e "$1/check/pcap/230.silent_benign.pcap" ] && echo "no copy left"' _ "$B"

# --- next_rule_id.sh: target checkout, check/ scan, --series ------------------------------------
run_case id-basic 0 '^10$' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh"
mkdir -p "$I/check/pcap" "$I/check/expect" && : > "$I/check/pcap/20.foo.pcap" && : > "$I/check/expect/20.foo.csv"
run_case id-checkdir 0 '^21$' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh"
printf '<property property_id="230"/>\n<property property_id="231"/>\n' > "$I/rules/230.x.xml"
run_case id-series 0 '^232$' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --series 230
run_case id-series-high 0 '^500$' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --series 500
run_case id-taken 2 '^TAKEN 7 ' '7\.x\.xml' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --check 7
run_case id-taken-check 2 '^TAKEN 20 ' '20\.foo\.pcap' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --check 20
run_case id-free 0 '^FREE 77$' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --check 77
run_case id-cwd 0 '^232$' -- env -u MMT_SEC_REPO bash -c 'cd "$1" && git init -q . && exec "$2"' _ "$I" "$S/next_rule_id.sh"
run_case id-env 0 '^232$' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh"
run_case id-legacy 1 'no rules/\*\.xml under' -- env -u MMT_SEC_REPO bash -c 'cd "$1" && exec "$2"' _ "$T" "$S/next_rule_id.sh"

# --- cyberlab_deps.sh: capability probe + local-checkout fallback ------------------------------
# Stubs: asm 2.7.0 (no `deps` subcommand — the issue-37 environment) and asm with
# `deps`; a CYBERLAB_DIR checkout and a sibling cyberlab/ next to --repo.
D="$S/cyberlab_deps.sh"
{ mkdir -p "$T/asmold" "$T/asmnew" "$T/clroot/skills/cyberlab/scripts" \
    "$T/leased/skills/cyberlab/scripts" "$T/nosib/repo" "$T/base/repo" \
    "$T/base/cyberlab/skills/cyberlab/scripts" \
  && : > "$T/clroot/skills/cyberlab/scripts/cyberlab" \
  && : > "$T/leased/skills/cyberlab/scripts/cyberlab" \
  && : > "$T/leased/skills/cyberlab/SKILL.md" \
  && : > "$T/base/cyberlab/skills/cyberlab/scripts/cyberlab" \
  && chmod +x "$T/clroot/skills/cyberlab/scripts/cyberlab" \
    "$T/leased/skills/cyberlab/scripts/cyberlab" \
    "$T/base/cyberlab/skills/cyberlab/scripts/cyberlab"; } || die "cannot create the cyberlab fixtures in $T"
cat > "$T/asmold/asm" <<'EOF'
#!/bin/sh
if [ "$1" = deps ]; then echo 'Error: Unknown command: "deps"' >&2; exit 2; fi
if [ "$1" = --version ]; then echo "asm v2.7.0 (stub)"; exit 0; fi
echo "usage: asm <command>" >&2; exit 1
EOF
cat > "$T/asmnew/asm" <<EOF
#!/bin/sh
if [ "\$1" = deps ] && [ "\$2" = --help ]; then echo "Usage: asm deps <subcommand>"; exit 0; fi
if [ "\$1" = deps ] && [ "\$2" = acquire ]; then printf '{"skillMdPath":"%s/leased/skills/cyberlab/SKILL.md"}\n' "$T"; exit 0; fi
if [ "\$1" = deps ] && [ "\$2" = release ]; then echo "release called"; echo '{}'; exit 0; fi
if [ "\$1" = --version ]; then echo "asm v2.25.0 (stub)"; exit 0; fi
echo "usage: asm <command>" >&2; exit 1
EOF
chmod +x "$T/asmold/asm" "$T/asmnew/asm"
OLDENV=(env -u CYBERLAB_DIR "PATH=$T/asmold:$PATH")
NEWENV=(env -u CYBERLAB_DIR "PATH=$T/asmnew:$PATH")
NOASM=(env -u CYBERLAB_DIR "PATH=/usr/bin:/bin")
run_case deps-probe-asm 0 '^asm deps$' -- "${NEWENV[@]}" "$D" probe --repo "$T/base/repo"
run_case deps-probe-env 0 "local checkout: $T/clroot/skills/cyberlab/scripts\$" -- env "CYBERLAB_DIR=$T/clroot" "PATH=$T/asmold:$PATH" "$D" probe --repo "$T/base/repo"
run_case deps-probe-sibling 0 "local checkout: $T/base/cyberlab/skills/cyberlab/scripts\$" -- "${OLDENV[@]}" "$D" probe --repo "$T/base/repo"
run_case deps-probe-noasm 0 "local checkout: $T/base/cyberlab/skills/cyberlab/scripts\$" -- "${NOASM[@]}" "$D" probe --repo "$T/base/repo"
run_case deps-probe-none 2 'unavailable: asm 2\.7\.0 has no deps subcommand' -- "${OLDENV[@]}" "$D" probe --repo "$T/nosib/repo"
run_case deps-acq-asm 0 "^CL='$T/leased/skills/cyberlab/scripts'\$" "^SOURCE='asm lease selftest'\$" -- "${NEWENV[@]}" "$D" acquire --session selftest --session-file "$T/sf1" --repo "$T/base/repo"
run_case deps-acq-env 0 "^CL='$T/clroot/skills/cyberlab/scripts'\$" "SOURCE='local checkout $T/clroot/skills/cyberlab/scripts'\$" -- env "CYBERLAB_DIR=$T/clroot" "PATH=$T/asmold:$PATH" "$D" acquire --session selftest --session-file "$T/sf2" --repo "$T/base/repo"
run_case deps-acq-sibling 0 "^CL='$T/base/cyberlab/skills/cyberlab/scripts'\$" -- "${OLDENV[@]}" "$D" acquire --session selftest --session-file "$T/sf3" --repo "$T/base/repo"
run_case deps-acq-badenv 0 "^CL='$T/base/cyberlab/skills/cyberlab/scripts'\$" -- env "CYBERLAB_DIR=$T/no-such-dir" "PATH=$T/asmold:$PATH" "$D" acquire --session selftest --session-file "$T/sf4" --repo "$T/base/repo"
run_case deps-acq-none 2 "REASON='asm 2\.7\.0 has no deps subcommand" -- "${OLDENV[@]}" "$D" acquire --session selftest --session-file "$T/sf5" --repo "$T/nosib/repo"
run_case deps-release 0 'release called' -- "${NEWENV[@]}" "$D" release --session-file "$T/sf1"
run_case deps-release-noop 0 '^silent$' -- env "PATH=$T/asmnew:$PATH" bash -c 'o="$("$1" release --session-file "$2" 2>&1)"; [ -z "$o" ] && echo silent' _ "$D" "$T/no-such-file"
run_case deps-release-old 0 'not released — asm 2\.7\.0 has no deps subcommand' -- "${OLDENV[@]}" "$D" release --session-file "$T/sf1"
run_case deps-nomode 1 'a mode is required' -- "$D"
run_case deps-nosession 1 'needs --session' -- "$D" acquire
run_case deps-copies 0 '^identical$' -- bash -c 'n=0; for s in "$(dirname "$1")"/../../*/scripts/cyberlab_deps.sh; do [ "$s" -ef "$1" ] && continue; [ -e "$s" ] || continue; cmp -s "$1" "$s" || { echo "drift: $s"; exit 1; }; n=$((n+1)); done; [ "$n" -gt 0 ] || { echo "no sibling copies"; exit 1; }; echo identical' _ "$D"

# --- usage / parsing guards (20 s watchdog) -----------------------------------------------------
LIMIT=20
run_case novalue-check 1 '--check needs an id' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --check
run_case novalue-series 1 '--series needs a number' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --series
run_case exclusive 1 'exclusive' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --check 5 --series 230
run_case id-notnum 1 'not a number' -- env "MMT_SEC_REPO=$I" "$S/next_rule_id.sh" --check abc
run_case usage 1 'missing --rule' -- "${TST[@]}" "$S/test_rule.sh" --id 230
LIMIT=0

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

# --- fetch_intel.py --capec (#71): offline CAPEC STIX bundle fixture ----------------------------
cat > "$T/capec.json" <<'FIEOF'
{"type":"bundle","objects":[
 {"type":"attack-pattern","name":"Port Scanning","external_references":[
   {"source_name":"capec","external_id":"CAPEC-300","url":"https://capec.mitre.org/data/definitions/300.html"},
   {"source_name":"ATTACK","external_id":"T1046"}]},
 {"type":"attack-pattern","name":"Password Brute Forcing","external_references":[
   {"source_name":"capec","external_id":"CAPEC-49","url":"https://capec.mitre.org/data/definitions/49.html"},
   {"source_name":"ATTACK","external_id":"T1110.001"},
   {"source_name":"cwe","external_id":"CWE-307"}]},
 {"type":"attack-pattern","name":"Brute Force","external_references":[
   {"source_name":"capec","external_id":"CAPEC-112","url":"https://capec.mitre.org/data/definitions/112.html"},
   {"source_name":"ATTACK","external_id":"T1110"}]},
 {"type":"attack-pattern","name":"Direct Floyd","external_references":[
   {"source_name":"capec","external_id":"CAPEC-125","url":"https://capec.mitre.org/data/definitions/125.html"},
   {"source_name":"ATTACK","external_id":"T1498.001"}]}]}
FIEOF
run_case fi-capec 0 '^## CAPEC attack patterns mapped to T1046' 'CAPEC-300 Port Scanning — https://capec.mitre.org/data/definitions/300.html' "Source: file://$T/capec.json" -- env "FETCH_INTEL_CAPEC_URL=file://$T/capec.json" python3 "$S/fetch_intel.py" T1046 --capec
run_case fi-capec-parent 0 'CAPEC-49 Password Brute Forcing — https://capec.mitre.org/data/definitions/49.html$' 'CAPEC-112 Brute Force — https://capec.mitre.org/data/definitions/112.html \(via parent T1110\)' -- env "FETCH_INTEL_CAPEC_URL=file://$T/capec.json" python3 "$S/fetch_intel.py" T1110.001 --capec
run_case fi-capec-none 0 'no CAPEC attack pattern maps to T1498' 'sub-techniques T1498.001 have mappings' -- env "FETCH_INTEL_CAPEC_URL=file://$T/capec.json" python3 "$S/fetch_intel.py" T1498 --capec
run_case fi-capec-bundle 0 'CAPEC-300 Port Scanning' "Source: $T/capec.json" -- python3 "$S/fetch_intel.py" T1046 --capec --bundle "$T/capec.json"
run_case fi-capec-fail 3 'could not fetch T1046' -- env "FETCH_INTEL_CAPEC_URL=file://$T/no-such.json" python3 "$S/fetch_intel.py" T1046 --capec
run_case fi-capec-nontech 1 '--capec applies to an ATT&CK technique id' -- python3 "$S/fetch_intel.py" CAPEC-300 --capec
mkdir -p "$T/fi/cve" "$T/fi/nvd"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[{"descriptions":[{"lang":"en","type":"CWE","cweId":"CWE-307","description":"CWE-307 Improper Restriction of Excessive Authentication Attempts"}]}],"references":[]}}}' > "$T/fi/cve/CVE-2099-0001.json"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[],"references":[]}}}' > "$T/fi/cve/CVE-2099-0002.json"
printf '%s\n' '{"vulnerabilities":[{"cve":{"descriptions":[{"lang":"en","value":"demo"}],"weaknesses":[{"description":[{"lang":"en","value":"NVD-CWE-noinfo"}]}],"metrics":{},"references":[]}}]}' > "$T/fi/nvd/CVE-2099-0002.json"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[{"descriptions":[{"lang":"en","type":"CWE","cweId":"CWE-79","description":"CWE-79 Improper Neutralization of Input"}]}],"references":[]}}}' > "$T/fi/cve/CVE-2099-0003.json"
FI=(env "FETCH_INTEL_CAPEC_URL=file://$T/capec.json" "FETCH_INTEL_CVE_URL=file://$T/fi/cve/{id}.json" "FETCH_INTEL_NVD_URL=file://$T/fi/nvd/{id}.json" python3 "$S/fetch_intel.py")
run_case fi-cve-capec 0 'CAPEC-49 Password Brute Forcing — https://capec.mitre.org/data/definitions/49.html \(via CWE-307\)' "Source: file://$T/fi/cve/CVE-2099-0001.json" "Source: file://$T/capec.json" -- "${FI[@]}" CVE-2099-0001 --capec
run_case fi-cve-nocwe 0 'CAPEC: none — the CVE-2099-0002 record names no CWE id' "Source: file://$T/fi/nvd/CVE-2099-0002.json" -- "${FI[@]}" CVE-2099-0002 --capec
run_case fi-cve-nolink 0 'CAPEC: none — no CAPEC attack pattern links to CWE-79 in this bundle' -- "${FI[@]}" CVE-2099-0003 --capec
run_case fi-cve-bundle 0 'CAPEC-49 Password Brute Forcing' "Source: $T/capec.json" -- "${FI[@]}" CVE-2099-0001 --capec --bundle "$T/capec.json"
run_case fi-cve-fail 3 'could not fetch CVE-2099-0009' -- "${FI[@]}" CVE-2099-0009 --capec
run_case fi-help 0 '^Usage:' 'CVE-2021-44228 --capec' -- python3 "$S/fetch_intel.py" --help

# --- flow_metrics.py (#71): flow-level TP/FP/FN against a labelled CSV ---------------------------
cat > "$T/flows.csv" <<'FMEOF'
Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label
10.0.0.1,40000,10.0.0.2,22,6,1700000000,PortScan
10.0.0.1,40001,10.0.0.2,23,6,1700000001,PortScan
10.0.0.5,80,10.0.0.9,51000,6,1700000002,BENIGN
FMEOF
cat > "$T/flows-ambiguous.csv" <<'FMEOF'
Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label
10.0.0.1,40000,10.0.0.2,22,6,05/07/2017 15:56:00,PortScan
FMEOF
cat > "$T/flows-clock12.csv" <<'FMEOF'
Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Label
10.0.0.1,40000,10.0.0.2,22,6,18/11/2025 3:30,PortScan
FMEOF
cat > "$T/alerts.csv" <<'FMEOF'
10,0,"",1700000010,56,"detected","attack","demo",{"event_1":{"timestamp":1700000000.0,"counter":1,"attributes":[["ip.src","10.0.0.1"],["ip.dst","10.0.0.2"],["tcp.src_port",40000],["tcp.dest_port",22]]}}
10,0,"",1700000011,77,"detected","attack","odd { brace",{"event_1":{"timestamp":1700000003.0,"counter":1,"attributes":[["ip.src","192.168.9.9"],["ip.dst","192.168.9.10"],["tcp.dest_port",1]]}}
10,0,"",1700000012,56,"detected","attack","demo",{"event_1":{"timestamp":1700000
FMEOF
run_case fm-basic 0 'flows: 3 \(attack 2, benign 1\)' 'alerts: 3 — mapped to a flow: 1, unmapped: 2' 'TP: 1  FP: 0  FN: 1  TN: 1' 'precision: 1.000  recall: 0.500  F1: 0.667' 'missed attack flows' 'no matching flow' 'rule 56 ts 1700000012.0: unparseable line' -- python3 "$S/flow_metrics.py" "$T/alerts.csv" "$T/flows.csv"
run_case fm-rule 0 'alerts: 2' -- python3 "$S/flow_metrics.py" "$T/alerts.csv" "$T/flows.csv" --rule 56
run_case fm-norule 1 'no alert of rule 99' -- python3 "$S/flow_metrics.py" "$T/alerts.csv" "$T/flows.csv" --rule 99
run_case fm-usage 1 'flow_metrics.py <alerts.csv> <flows.csv>' -- python3 "$S/flow_metrics.py"
run_case fm-nofile 1 'cannot read' -- python3 "$S/flow_metrics.py" "$T/no-such.csv" "$T/flows.csv"
run_case fm-ambiguity 0 'warning: Timestamp cells like .05/07/2017 15:56:00. are ambiguous' -- python3 "$S/flow_metrics.py" "$T/alerts.csv" "$T/flows-ambiguous.csv"
run_case fm-clock12 0 'warning: Timestamp cells like .18/11/2025 3:30. have hour <= 8' -- python3 "$S/flow_metrics.py" "$T/alerts.csv" "$T/flows-clock12.csv"
run_case fm-tsoffset-bad 1 '--ts-offset needs a number of hours' -- python3 "$S/flow_metrics.py" "$T/alerts.csv" "$T/flows.csv" --ts-offset abc

# --- learn-then-detect reference (#95): excerpts copied from the tested rules ------------------------
# The check ships with the bundle that tested the rules; an installed skill copy has no examples/ and skips it.
LTD="$S/../../../examples/2026-12-04-learn-then-detect/scripts/check_doc_snippets.py"
if [ -f "$LTD" ]; then
  run_case ltd-snippets 0 '^RESULT PASS$' -- python3 "$LTD"
  sed '1,/LTD_SLOTS 4096/s/LTD_SLOTS 4096/LTD_SLOTS 4097/' "$S/../references/learn-then-detect.md" > "$T/ltd-drift.md"
  run_case ltd-drift 2 'FAIL line [0-9]+: block is not a verbatim excerpt' '^RESULT FAIL' -- python3 "$LTD" --doc "$T/ltd-drift.md"
  # host-tagging reference (#96): the same checker on the second doc whose excerpts come from a tested bundle
  HT_DOC="$S/../references/host-tagging.md"
  run_case ht-snippets 0 '^RESULT PASS$' -- python3 "$LTD" --doc "$HT_DOC"
  sed '1,/TAG_SLOTS 1024/s/TAG_SLOTS 1024/TAG_SLOTS 1025/' "$HT_DOC" > "$T/ht-drift.md"
  run_case ht-drift 2 'FAIL line [0-9]+: block is not a verbatim excerpt of examples/2026-12-04-host-tagging/' '^RESULT FAIL' -- python3 "$LTD" --doc "$T/ht-drift.md"
else
  echo "NOTE case ltd-snippets         examples/2026-12-04-learn-then-detect not found (installed copy): excerpt checks (ltd-*, ht-*) skipped"
fi
LTD_XML="$(find "$S/../references" -name '*.xml' | head -1)"
if [ -z "$LTD_XML" ]; then
  printf 'PASS case %-20s no .xml under references/\n' ltd-no-xml
else
  printf 'FAIL case %-20s rule file under references/: %s (keep rules in a tested bundle)\n' ltd-no-xml "$LTD_XML"; FAILS=$((FAILS + 1))
fi

if [ "$FAILS" = 0 ]; then echo "RESULT PASS"; exit 0; fi
echo "RESULT FAIL ($FAILS case(s))"; exit 2
