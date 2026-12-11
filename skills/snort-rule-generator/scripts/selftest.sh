#!/usr/bin/env bash
# Self-test of the test harness: prove that test_rule.sh fails each kind of bad rule or trace for
# the stated reason and passes a good rule, that register_test.sh / regression.sh catch regressions
# in a scratch rules repo, and that every script stops on a missing option value. Run it after
# editing any script of this skill.
#
# Usage: selftest.sh [--lab DIR] [--keep]
#   Without --lab, only the lab-free cases run (deps-* below). With --lab, all cases run;
#   DIR is a cyberlab FTP brute-force mission (template ftp-bruteforce) holding out/attack.pcap,
#   out/benign.pcap, their out/<trace>.provenance.json and out/verify.json (both traces passed cyberlab's
#   verify): attack.pcap has >= 5 server "530 " replies, benign.pcap one login with a couple of refused
#   "530 " replies before the success; a rule that alerts on any "530 " needs a rate gate (detection_filter)
#   to stay quiet on it. Files are
#   copied to a temp dir; the lab is never modified.
#
# Cases (each prints "PASS case <name>" when test_rule.sh gives the expected exit code and line):
#   good            530 rule with detection_filter            -> RESULT PASS, PASS attack
#   snaplen-good    good rule with --snaplen 1500                -> NOTE snaplen cut lines, RESULT PASS (needs editcap)
#   flowbits-pair   noalert setter + checker                  -> PASS prelint, RESULT PASS
#   prelint-classic classic separate content modifiers,       -> exit 2, a FAIL prelint per option naming its
#                   docker replaced by a failing stub            content parameter; docker never called
#   prelint-evidence  --evidence dir of prelint-classic       -> summary.txt: FAIL prelint, SHA256, RESULT FAIL
#   prelint-params  the modifiers as content parameters,      -> PASS prelint, PASS lint, RESULT PASS
#                   classic text only in strings and comments
#   evidence        --evidence dir of prelint-params          -> summary.txt: every line, SHA256 of rule and pcaps
#   evidence-files  the same dir                              -> lint.log, <label>.alerts.json, <label>.stdout.log
#   broken          unknown rule keyword                      -> FAIL lint
#   orphan-checker  flowbits:isset on a key nobody sets       -> FAIL lint
#   empty           no rule in the file                       -> FAIL rule
#   benign-firing   matches the USER command in both traces   -> FAIL benign
#   never-matching  content absent from the trace             -> FAIL attack
#   other-sid       sid 10000011 fires, sid 1000001 does not  -> FAIL attack (0 alerts for 1000001)
#   no-provenance   pcap without a cyberlab sidecar           -> FAIL provenance
#   sha-mismatch    sidecar sha256 of another file            -> FAIL provenance
#   verify-fail     valid sidecar, verify.json check ok:false -> FAIL provenance (cyberlab verify failed)
#   verify-stale    valid sidecar, verify.json of other bytes -> FAIL provenance (cyberlab verify stale)
#   no-verify       valid sidecar, no verify.json, no marker  -> FAIL provenance (cyberlab verify)
#   bad-magic       not a pcap (sidecar valid)                -> FAIL runtime
#   truncated       pcap cut mid-record (sidecar valid)       -> FAIL runtime (DAQ read error)
#   no-packets      pcap header only (sidecar valid)          -> FAIL runtime (no packets analyzed)
#   crafted         origin "crafted (synthetic)"              -> RESULT PASS + NOTE crafted
#   no-lab          only --extra                              -> RESULT PARTIAL, exit 3
#   usage           --attack without --benign                 -> exit 1
# Scratch rules repo under the temp dir (marker, rules/, labs/<name>/out/ copies of the lab traces):
#   register-verify-fail    benign.pcap failed cyberlab verify     -> exit 2, FAIL cyberlab verify, tests/ untouched
#   register                register_test.sh on the good rule      -> PASS tests/<name>/expect.json
#   register-variant        --variant v2 from labs/<name>-v2       -> PASS ... on v2-attack.pcap, 4 pcap(s)
#   variant-sidecar         v2-attack.provenance.json              -> trace renamed, original_trace kept,
#                                                                     cyberlab_verify "pass" recorded
#   variant-provenance      test_rule.sh on the tests/ v2 copies   -> PASS provenance, RESULT PASS
#   regression-ok           regression.sh                          -> OK, 0 failing
#   regression-new-sid      a 2nd rule fires on attack.pcap        -> FAIL (differs: 1:1000002)
#   reregister-preexisting  register_test.sh again with that rule  -> FAIL pre-existing
#   regression-unreadable   expect.json with merge markers         -> FAIL (differs: unreadable:expect.json)
#   regression-empty        empty expect.json                      -> FAIL (differs: unreadable:expect.json)
# Second scratch repo (#109, register_test.sh --attack/--benign): labs/<name>-multi/out holds the lab traces plus
# attack2.pcap / benign2.pcap, copies renamed in their sidecar and verify.json (same bytes and sha256):
#   register-notcopied      --attack nope.pcap, not in the lab     -> exit 1, "holds no nope.pcap", tests/ untouched
#   register-multi-gate     --attack benign2.pcap (silent) and     -> exit 2, one FAIL per trace: 0 alerts on
#                           --benign attack2.pcap (fires)             benign2.pcap, N alert(s) on attack2.pcap
#   register-multi          two --attack and one --benign          -> PASS ... on attack.pcap, ... on attack2.pcap,
#                                                                     0 on benign.pcap; 4 pcap(s) (benign2 unchecked)
#   register-variant-benign --variant nb, only --benign, from a    -> PASS ... sid 1000001 0 on nb-benign.pcap; 5 pcap(s)
#                           benign-only lab
#   regression-multi        regression.sh on that repo             -> OK, 0 failing of 1
# Lab-free cases (run with or without --lab):
#   register-*      register_test.sh role flags (#109), no lab read: --attack ../attack.pcap (badname),
#                   --benign benign.txt (notpcap), one trace in both roles (bothroles), --attack without --benign
#                   (onerole) -> exit 1 with the reason; --variant with only --benign passes the role checks
#                   and stops on the missing lab (variant-onerole)
#   snaplen-*       --snaplen (#101), docker and editcap replaced by failing stubs: an app-layer rule with
#                   --snaplen 200 prints a NOTE snaplen line per app-layer keyword before any container
#                   (snaplen-warn; editcap never called); the same rule without --snaplen prints no snaplen
#                   line (snaplen-off) and a header-only rule no NOTE (snaplen-header); --snaplen 0 / abc,
#                   --snaplen with --profiles and a missing value exit 1; snaplen.py cut 64 on 200-byte frames
#                   keeps 3 frames with incl_len <= 64 and orig_len 200 (snaplen-cut, skipped without
#                   editcap); snaplen-copies: snaplen.py is byte-identical in the three generator skills
#   deps-*          cyberlab_deps.sh probe/acquire/release with stub asm 2.7.0
#                   (no `deps` subcommand — the issue-37 environment), stub asm
#                   with `deps`, and fixture local checkouts ($CYBERLAB_DIR and
#                   a sibling cyberlab/ of --repo)
# Missing option value (each run under a 20 s watchdog, so a parser loop cannot hang the selftest):
#   novalue-<script>        a value-taking flag given last         -> exit 1, "needs a value"
#   novalue-register-attack / novalue-register-benign: --attack / --benign given last (#109)
#   hardening       only snort.sh starts containers (through srg_docker.sh, #135), with every hardening flag and :ro inputs; runs without --lab too
#   el-*            #134: the feasibility excerpts are verbatim copies of examples/2026-12-06-engine-limits-us26/ rules; a drifted copy fails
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
LAB=""; KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --lab) [ $# -ge 2 ] || die "$1 needs a value (a cyberlab FTP brute-force mission dir)"; LAB="$2"; shift 2;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
command -v python3 >/dev/null 2>&1 || die "python3 not found on the host (needed for provenance JSON)."

T="$(mktemp -d "${TMPDIR:-/tmp}/snort-selftest.XXXXXX")" || die "cannot create a temp dir"
T="$(cd "$T" && pwd)"   # canonicalize ($TMPDIR may end in /; case regexes compare paths)
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $T" || rm -rf "$T"' EXIT
mkdir -p "$T/x" "$T/r"

FAILS=0; LIMIT=0
# guard SECS CMD...: run CMD; with SECS > 0, kill it after SECS seconds (exit 143). bash 3.2-safe,
# no coreutils timeout needed.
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
    printf 'PASS case %-15s exit %s; %s\n' "$name" "$rc" "$(grep -E -- "${res[0]}" "$T/$name.out" | head -1)"
  else
    printf 'FAIL case %-15s exit %s (want %s); missing line(s):%s\n' "$name" "$rc" "$want" "${miss:- none}"
    sed 's/^/     | /' "$T/$name.out" | tail -15
    FAILS=$((FAILS + 1))
  fi
}
# case_run NAME EXPECTED_EXIT REGEX... -- test_rule.sh ARGS...
case_run() {
  local pre=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do pre+=("$1"); shift; done
  shift
  run_case "${pre[@]}" -- "$S/test_rule.sh" "$@"
}
# absent NAME REGEX: PASS when $T/NAME.out holds no match (companion of run_case).
absent() {
  if grep -qE -- "$2" "$T/$1.out"; then
    printf 'FAIL case %-15s unwanted line: %s\n' "$1" "$(grep -E -- "$2" "$T/$1.out" | head -1)"; FAILS=$((FAILS + 1))
  else
    printf 'PASS case %-15s no line matching %s\n' "$1" "$2"
  fi
}
report_result() {
  if [ "$FAILS" = 0 ]; then echo "RESULT PASS"; return 0; fi
  echo "RESULT FAIL ($FAILS case(s))"; return 2
}

# --- cyberlab_deps.sh: capability probe + local-checkout fallback (lab-free) --------------------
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
# --- --snaplen (#101): app-layer NOTE before any container, value checks, the cut itself (lab-free) ------
# docker and editcap are failing stubs that record their calls: the NOTE lines must come before both.
SN="$T/snaplen"
{ mkdir -p "$SN/stub" "$SN/lab/out" && printf '#!/bin/sh\necho "docker $*" >> "%s/docker.calls"\nexit 1\n' "$SN" > "$SN/stub/docker" \
  && printf '#!/bin/sh\necho "editcap $*" >> "%s/editcap.calls"\nexit 1\n' "$SN" > "$SN/stub/editcap" \
  && chmod +x "$SN/stub/docker" "$SN/stub/editcap"; } || die "cannot create the --snaplen stubs in $SN"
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
cp "$SN/frames.pcap" "$SN/lab/out/attack.pcap"; cp "$SN/frames.pcap" "$SN/lab/out/benign.pcap"
echo 'alert tcp any any -> any 80 (msg:"selftest app-layer"; flow:to_server,established; http_method; content:"GET"; http_uri; content:"/cgi-bin/"; sid:1000001; rev:1;)' > "$SN/app.rules"
echo 'alert tcp any any -> any 80 (msg:"selftest header only"; flow:to_server; flags:S; dsize:0; sid:1000001; rev:1;)' > "$SN/hdr.rules"
SNRUN=(env "PATH=$SN/stub:$PATH" "$S/test_rule.sh" --sid 1000001 --extra "$SN/frames.pcap")
run_case snaplen-warn 1 "^NOTE snaplen +app\.rules:1: 'http_method' needs the app-layer parser" "^NOTE snaplen +app\.rules:1: 'http_uri' .*prefer per-packet header and byte tests" '^Error: the Docker daemon is not reachable' -- "${SNRUN[@]}" --rule "$SN/app.rules" --snaplen 200
if [ -e "$SN/editcap.calls" ]; then echo "FAIL case snaplen-warn    editcap was called before the container start: $(tr '\n' ' ' < "$SN/editcap.calls")"; FAILS=$((FAILS + 1)); fi
run_case snaplen-off 1 '^Error: the Docker daemon is not reachable' -- "${SNRUN[@]}" --rule "$SN/app.rules"
absent snaplen-off 'snaplen'
run_case snaplen-header 1 '^Error: the Docker daemon is not reachable' -- "${SNRUN[@]}" --rule "$SN/hdr.rules" --snaplen 200
absent snaplen-header '^NOTE snaplen'
run_case snaplen-zero 1 "--snaplen must be a positive integer .*got '0'" -- "${SNRUN[@]}" --rule "$SN/app.rules" --snaplen 0
run_case snaplen-abc 1 "--snaplen must be a positive integer .*got 'abc'" -- "${SNRUN[@]}" --rule "$SN/app.rules" --snaplen abc
run_case snaplen-profiles 1 '--snaplen cannot be combined with --profiles' -- "${SNRUN[@]}" --rule "$SN/app.rules" --snaplen 200 --profiles rule-test --attack "$SN/lab/out/attack.pcap" --benign "$SN/lab/out/benign.pcap"
LIMIT=20
run_case snaplen-novalue 1 '--snaplen needs a value' -- "$S/test_rule.sh" --rule "$SN/app.rules" --sid 1000001 --snaplen
LIMIT=0
if command -v editcap >/dev/null 2>&1; then
  run_case snaplen-cut 0 '^cut ok: 3 frames, incl_len <= 64, orig_len 200$' -- bash -c 'python3 -I "$1" cut 64 "$2" "$3" > /dev/null && python3 -I "$4" "$3" 64 200' _ "$S/snaplen.py" "$SN/frames.pcap" "$SN/cut.pcap" "$SN/cutcheck.py"
  run_case snaplen-uncut 0 '^cut ok: 3 frames, incl_len <= 200, orig_len 200$' -- python3 -I "$SN/cutcheck.py" "$SN/frames.pcap" 200 200
else
  echo "NOTE case snaplen-cut     editcap not found on the host: the cut checks (snaplen-cut) skipped"
fi
run_case snaplen-copies 0 '^identical$' -- bash -c 'n=0; for s in "$(dirname "$1")"/../../*/scripts/snaplen.py; do [ "$s" -ef "$1" ] && continue; [ -e "$s" ] || continue; cmp -s "$1" "$s" || { echo "drift: $s"; exit 1; }; n=$((n+1)); done; [ "$n" -eq 2 ] || { echo "$n sibling copies, want 2"; exit 1; }; echo identical' _ "$S/snaplen.py"
# the cases below need a lab; without --lab the lab-free cases above stand alone
# hardening: containers start only in snort.sh, on one line carrying every flag; inputs mounted :ro
DR="docker"; DR="$DR run"
H=""
# #135: the one container start is the helper in srg_docker.sh (labels, container cap); snort.sh's drun is its
# only caller and carries every hardening flag.
SDR="srg_docker"; SDR="${SDR}_run "
others="$(grep -n -- "$DR" "$S"/*.sh "$S"/*.py 2>/dev/null | grep -v "^$S/srg_docker.sh:" || true)"
[ -z "$others" ] || H="$H container started outside srg_docker.sh: $others;"
[ "$(grep -c -- "$DR" "$S/srg_docker.sh")" = 1 ] || H="$H expected exactly one '$DR' line in srg_docker.sh;"
callers="$(grep -n -- "$SDR" "$S"/*.sh 2>/dev/null | grep -v "^$S/srg_docker.sh:" || true)"
[ "$(printf '%s\n' "$callers" | grep -c "^$S/snort.sh:")" = 1 ] && [ "$(printf '%s\n' "$callers" | grep -c .)" = 1 ] || H="$H the srg_docker.sh helper must be called once, from snort.sh's drun: $callers;"
lines="$(grep -- "$SDR" "$S/snort.sh" || true)"
for flag in "--rm" "--network none" "--cap-drop ALL" "--security-opt no-new-privileges" "--read-only" "--tmpfs /tmp" "--user \"\$(id -u):\$(id -g)\""; do
  grep -qF -- "$flag" <<<"$lines" || H="$H missing $flag;"
done
rw="$(grep -oE -- '-v "[^"]*"' "$S/snort.sh" | grep -vE ':ro"$' | grep -vE ':/out"$' || true)"
[ -z "$rw" ] || H="$H writable mount other than the out dir: $rw;"
if [ -z "$H" ]; then echo "PASS case hardening       one container entry point in snort.sh with every flag; inputs :ro"
else echo "FAIL case hardening      $H"; FAILS=$((FAILS + 1)); fi

# --- engine limits (#134): the feasibility excerpts are copied from rules tested on the US26 lab traces ---------
# The check ships with the learn-then-detect bundle; an installed skill copy has no examples/ and skips it.
LTD="$S/../../../examples/2026-12-04-learn-then-detect/scripts/check_doc_snippets.py"
if [ -f "$LTD" ]; then
  run_case el-snippets 0 '^RESULT PASS$' -- python3 "$LTD" --doc "$S/../references/feasibility.md"
  sed 's/content:"|16 00|",distance 14/content:"|17 00|",distance 14/' "$S/../references/feasibility.md" > "$T/el-drift.md"
  run_case el-drift 2 'FAIL line [0-9]+: block is not a verbatim excerpt of examples/2026-12-06-engine-limits-us26/' '^RESULT FAIL' -- python3 "$LTD" --doc "$T/el-drift.md"
else
  echo "NOTE case el-snippets          examples/2026-12-04-learn-then-detect not found (installed copy): excerpt checks (el-*) skipped"
fi

# register_test.sh role flags (#109): usage errors stop before the lab is read
RU=("$S/register_test.sh" --sid 1000001 --name 1000001.ftp_bruteforce --lab "$T/no-lab")
run_case register-badname 1 "--attack takes the bare file name of a trace in <lab>/out .*got '\.\./attack\.pcap'" -- "${RU[@]}" --attack ../attack.pcap --benign benign.pcap
run_case register-notpcap 1 "--benign takes the file name of a \.pcap trace .*got 'benign\.txt'" -- "${RU[@]}" --attack attack.pcap --benign benign.txt
run_case register-bothroles 1 "'attack\.pcap' is given as both --attack and --benign" -- "${RU[@]}" --attack attack.pcap --benign attack.pcap
run_case register-onerole 1 'got 1 --attack and 0 --benign trace\(s\): name at least one of each' -- "${RU[@]}" --attack attack.pcap
run_case register-variant-onerole 1 "$T/no-lab/out not found" -- "${RU[@]}" --variant nb --benign benign.pcap

if [ -z "$LAB" ]; then
  report_result; exit $?
fi
for f in out/attack.pcap out/benign.pcap out/attack.provenance.json out/benign.provenance.json out/verify.json; do
  [ -f "$LAB/$f" ] || die "$LAB/$f not found. Run the cyberlab mission first (references/lab-traffic.md), e.g. --lab <rules repo>/labs/1000001.ftp_bruteforce"
done
mkdir -p "$T/lab"
cp "$LAB/out/attack.pcap" "$LAB/out/benign.pcap" "$LAB/out/attack.provenance.json" "$LAB/out/benign.provenance.json" "$LAB/out/verify.json" "$T/lab/"
A="$T/lab/attack.pcap"; B="$T/lab/benign.pcap"

# sidecar PCAP ORIGIN [SHA_OF_FILE]: write a cyberlab-shaped provenance file for PCAP, and merge a
# passing entry for it into verify.json next to it (a fixture: real verify.py would fail bad-magic etc.;
# these cases test the stages after provenance)
sidecar() {
  python3 -I - "$1" "$2" "${3:-$1}" <<'PY'
import hashlib, json, os, sys
p, origin, src = sys.argv[1:4]
h = hashlib.sha256(open(src, "rb").read()).hexdigest()
json.dump({"trace": os.path.basename(p), "origin": origin, "lab": "selftest", "frames": 0, "sha256": h},
          open(p[:-5] + ".provenance.json", "w"))
vj = os.path.join(os.path.dirname(p), "verify.json")
v = json.load(open(vj)) if os.path.isfile(vj) else {}
v[os.path.basename(p)] = {"checks": [{"ok": True, "check": "selftest fixture"}], "sha256": h}
json.dump(v, open(vj, "w"), indent=1)
PY
}
# badverify DIR TRACE MODE: copy the lab's TRACE (pcap + sidecar + verify.json) to DIR and spoil its
# verify.json entry: MODE fail = set its "230" check (else its last) to ok:false, as when the benign
# login never happened; stale = keep every check ok but record another sha256
badverify() {
  mkdir -p "$1" && cp "$T/lab/$2.pcap" "$T/lab/$2.provenance.json" "$T/lab/verify.json" "$1/" || die "cannot copy fixtures to $1"
  python3 -I - "$1/verify.json" "$2.pcap" "$3" <<'PY'
import json, sys
vj, name, mode = sys.argv[1:4]
v = json.load(open(vj)); e = v[name]
if mode == "fail":
    i = next((i for i, c in enumerate(e["checks"]) if "230" in c.get("check", "")), -1)
    e["checks"][i]["ok"] = False
else:
    e["sha256"] = "0" * 64
json.dump(v, open(vj, "w"), indent=1)
PY
}
cp "$A" "$T/x/noprov.pcap"
cp "$A" "$T/x/shamismatch.pcap"; sidecar "$T/x/shamismatch.pcap" "lab capture" "$B"
printf 'garbage' > "$T/x/badmagic.pcap"; sidecar "$T/x/badmagic.pcap" "lab capture"
head -c 3000 "$A" > "$T/x/truncated.pcap"; sidecar "$T/x/truncated.pcap" "lab capture"
head -c 24 "$A" > "$T/x/nopackets.pcap"; sidecar "$T/x/nopackets.pcap" "lab capture"
cp "$A" "$T/x/crafted.pcap"; sidecar "$T/x/crafted.pcap" "crafted (synthetic)"
badverify "$T/vfail" benign fail; badverify "$T/vstale" attack stale
mkdir -p "$T/nover" && cp "$A" "$T/lab/attack.provenance.json" "$T/nover/" || die "cannot copy fixtures to $T/nover"

GOOD='alert tcp any 21 -> any any (msg:"selftest FTP brute force"; flow:to_client,established; content:"530 ",depth 4; detection_filter:track by_dst, count 5, seconds 60; sid:1000001; rev:1;)'
printf '%s\n' "$GOOD" > "$T/r/good.rules"
cat > "$T/r/pair.rules" <<'EOF'
alert tcp any any -> any 21 (msg:"selftest helper USER"; flow:to_server,established; content:"USER ",depth 5; flowbits:set,st_user; flowbits:noalert; sid:1000002; rev:1;)
alert tcp any 21 -> any any (msg:"selftest 530 after USER"; flow:to_client,established; flowbits:isset,st_user; content:"530 ",depth 4; detection_filter:track by_dst, count 5, seconds 60; sid:1000001; rev:1;)
EOF
# classic (Snort 2 / Suricata) content modifiers as separate options: Snort 3 knows none of them
cat > "$T/r/classic.rules" <<'EOF'
alert tcp any 21 -> any any (msg:"selftest classic"; flow:to_client,established; content:"530 "; nocase; offset:0; depth:4; content:"Login"; distance:0; within:20; fast_pattern; sid:1000001; rev:1;)
alert tcp any any -> any 21 (msg:"selftest classic helper"; flow:to_server,established; content:"USER "; depth 5; fast_pattern:only; flowbits:set,st_user; flowbits:noalert; sid:1000002; rev:1;)
EOF
# the same modifiers as Snort 3 content parameters; the classic form appears only where Snort never
# reads rule options: a comment line, a quoted string, a /* */ comment and a trailing # comment
cat > "$T/r/params.rules" <<'EOF'
# ported from: content:"530 "; nocase; offset:0; depth:4; content:"Login"; distance:0; within:20; fast_pattern;
alert tcp any 21 -> any any (msg:"selftest params; depth:4; \"fast_pattern;\""; flow:to_client,established; /* content:"530 "; depth:4; */ content:"530 ",nocase,offset 0,depth 4; content:"Login",distance 0,within 20,fast_pattern; pcre:"/^530 [^\;]+/"; detection_filter:track by_dst, count 5, seconds 60; sid:1000001; rev:1;) # was: content:"530 "; depth:4; nocase;
EOF
echo 'alert tcp any any -> any any (msg:"selftest broken"; content:"530 "; nosuchkeyword:1; sid:1000001; rev:1;)' > "$T/r/broken.rules"
echo 'alert tcp any 21 -> any any (msg:"selftest orphan"; flow:to_client,established; flowbits:isset,st_never_set; content:"530 ",depth 4; sid:1000001; rev:1;)' > "$T/r/orphan.rules"
echo '# no rule here' > "$T/r/empty.rules"
echo 'alert tcp any any -> any 21 (msg:"selftest USER"; flow:to_server,established; content:"USER ",depth 5; sid:1000001; rev:1;)' > "$T/r/benignfire.rules"
echo 'alert tcp any 21 -> any any (msg:"selftest never"; flow:to_client,established; content:"NEVER-IN-THIS-TRACE-7f3a"; sid:1000001; rev:1;)' > "$T/r/never.rules"
cat > "$T/r/othersid.rules" <<'EOF'
alert tcp any 21 -> any any (msg:"selftest target never"; flow:to_client,established; content:"NEVER-IN-THIS-TRACE-7f3a"; sid:1000001; rev:1;)
alert tcp any 21 -> any any (msg:"selftest other sid fires"; flow:to_client,established; content:"530 ",depth 4; sid:10000011; rev:1;)
EOF

LABARGS=(--attack "$A" --benign "$B")
case_run good 0 '^PASS attack +attack\.pcap: [1-9][0-9]* alert' '^RESULT PASS$' -- --rule "$T/r/good.rules" --sid 1000001 "${LABARGS[@]}"
if command -v editcap >/dev/null 2>&1; then
  case_run snaplen-good 0 '^NOTE snaplen +attack\.pcap: cut to 1500 bytes per packet' '^NOTE snaplen +benign\.pcap: cut to 1500 bytes' '^PASS attack +attack\.pcap: [1-9][0-9]* alert' '^RESULT PASS$' -- --rule "$T/r/good.rules" --sid 1000001 "${LABARGS[@]}" --snaplen 1500
else
  echo "NOTE case snaplen-good    editcap not found on the host: skipped"
fi
case_run flowbits-pair 0 '^PASS attack +attack\.pcap: [1-9]' '^PASS prelint ' '^PASS lint .*baseline [0-9]+ \+ 2' '^RESULT PASS$' -- --rule "$T/r/pair.rules" --sid 1000001 "${LABARGS[@]}"
# prelint: a classic separate content modifier stops the run before any container starts. docker is
# replaced by a stub that records the call and fails, so reaching Docker would give exit 1, not 2.
{ mkdir -p "$T/nodocker" && cat > "$T/nodocker/docker" <<EOF && chmod +x "$T/nodocker/docker"; } || die "cannot create the docker stub in $T"
#!/bin/sh
echo "docker \$*" >> "$T/docker.calls"
exit 1
EOF
# pl LINE OPTION PARAM: the FAIL prelint line for the separate OPTION that belongs in content:"...",PARAM;
pl() { printf '%s' "^FAIL prelint +classic\.rules:$1: '$2' .*content:\"\.\.\.\",$3;"; }
run_case prelint-classic 2 "$(pl 1 nocase nocase)" "$(pl 1 offset:0 'offset 0')" "$(pl 1 depth:4 'depth 4')" "$(pl 1 distance:0 'distance 0')" "$(pl 1 within:20 'within 20')" "$(pl 1 fast_pattern fast_pattern)" "$(pl 2 'depth 5' 'depth 5')" "$(pl 2 fast_pattern:only fast_pattern)" '^RESULT FAIL$' -- env PATH="$T/nodocker:$PATH" "$S/test_rule.sh" --rule "$T/r/classic.rules" --sid 1000001 "${LABARGS[@]}" --evidence "$T/ev-classic"
if [ -e "$T/docker.calls" ]; then echo "FAIL case prelint-classic docker was called: $(tr '\n' ' ' < "$T/docker.calls")"; FAILS=$((FAILS + 1)); fi
run_case prelint-evidence 0 '^FAIL prelint +classic\.rules:1: ' '^SHA256 [0-9a-f]{64} .*/classic\.rules$' '^SHA256 [0-9a-f]{64} .*/attack\.pcap$' '^RESULT FAIL$' -- cat "$T/ev-classic/summary.txt"
case_run prelint-params 0 '^PASS prelint ' '^PASS lint .*baseline [0-9]+ \+ 1' '^PASS attack +attack\.pcap: [1-9]' '^PASS benign ' '^RESULT PASS$' -- --rule "$T/r/params.rules" --sid 1000001 "${LABARGS[@]}" --evidence "$T/ev-params"
run_case evidence 0 '^INFO image ' '^PASS prelint ' '^SHA256 [0-9a-f]{64} .*/params\.rules$' '^SHA256 [0-9a-f]{64} .*/attack\.pcap$' '^SHA256 [0-9a-f]{64} .*/benign\.pcap$' '^RESULT PASS$' -- cat "$T/ev-params/summary.txt"
run_case evidence-files 0 '^lint\.log$' '^attack1_attack\.alerts\.json$' '^attack1_attack\.stdout\.log$' '^benign1_benign\.alerts\.json$' '^benign1_benign\.stdout\.log$' '^summary\.txt$' -- ls "$T/ev-params"
case_run broken 2 '^FAIL lint .*exit 1' 'unknown rule keyword' '^RESULT FAIL$' -- --rule "$T/r/broken.rules" --sid 1000001 "${LABARGS[@]}"
case_run orphan-checker 2 '^FAIL lint .*flowbits' "flowbits key 'st_never_set'" '^RESULT FAIL$' -- --rule "$T/r/orphan.rules" --sid 1000001 "${LABARGS[@]}"
case_run empty 2 '^FAIL rule +no rule in the file' '^RESULT FAIL$' -- --rule "$T/r/empty.rules" --sid 1000001 "${LABARGS[@]}"
case_run benign-firing 2 '^FAIL benign +benign\.pcap: [1-9][0-9]* false-positive' '^PASS attack' '^RESULT FAIL$' -- --rule "$T/r/benignfire.rules" --sid 1000001 "${LABARGS[@]}"
case_run never-matching 2 '^FAIL attack +attack\.pcap: 0 alert' '^RESULT FAIL$' -- --rule "$T/r/never.rules" --sid 1000001 "${LABARGS[@]}"
case_run other-sid 2 '^FAIL attack +attack\.pcap: 0 alert\(s\) for sid 1000001' 'alerts by gid:sid: 1:10000011 [1-9]' '^RESULT FAIL$' -- --rule "$T/r/othersid.rules" --sid 1000001 "${LABARGS[@]}"
case_run no-provenance 2 '^FAIL provenance noprov\.pcap: no noprov\.provenance\.json' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/noprov.pcap" --benign "$B"
case_run sha-mismatch 2 '^FAIL provenance shamismatch\.pcap: sha256' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/shamismatch.pcap" --benign "$B"
case_run verify-fail 2 '^FAIL provenance benign\.pcap: cyberlab verify failed 1 of [0-9]+ check\(s\), first: .*230' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$A" --benign "$T/vfail/benign.pcap"
case_run verify-stale 2 '^FAIL provenance attack\.pcap: cyberlab verify: verify\.json sha256 0{12} ' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/vstale/attack.pcap" --benign "$B"
case_run no-verify 2 '^FAIL provenance attack\.pcap: cyberlab verify: no verify\.json' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/nover/attack.pcap" --benign "$B"
case_run bad-magic 2 '^FAIL runtime +badmagic\.pcap' '^PASS provenance badmagic\.pcap' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/badmagic.pcap" --benign "$B"
case_run truncated 2 '^FAIL runtime +truncated\.pcap: DAQ read error' '^PASS provenance truncated\.pcap' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/truncated.pcap" --benign "$B"
case_run no-packets 2 '^FAIL runtime +nopackets\.pcap: no packets analyzed' '^PASS provenance nopackets\.pcap' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/nopackets.pcap" --benign "$B"
case_run crafted 0 '^NOTE crafted +crafted\.pcap' '^RESULT PASS$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/crafted.pcap" --benign "$B"
case_run no-lab 3 '^NOTE attack +UNTESTED' '^RESULT PARTIAL$' -- --rule "$T/r/good.rules" --sid 1000001 --extra "$A"
case_run usage 1 'without --benign' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$A"

# scratch rules repo: register_test.sh and regression.sh
R="$T/repo"; NM=1000001.ftp_bruteforce; TD="$R/tests/$NM"
{ mkdir -p "$R/rules" "$R/labs/$NM/out" "$R/labs/$NM-v2/out" && : > "$R/.snort-rule-generator"; } || die "cannot create the scratch rules repo in $T"
cp "$T/r/good.rules" "$R/rules/$NM.rules"
cp "$T/lab/"* "$R/labs/$NM/out/"; cp "$T/lab/"* "$R/labs/$NM-v2/out/"
REG=("$S/register_test.sh" --sid 1000001 --name "$NM" --repo "$R")
mkdir -p "$R/labs/$NM-bad" && cp -R "$T/vfail" "$R/labs/$NM-bad/out" && cp "$A" "$T/lab/attack.provenance.json" "$R/labs/$NM-bad/out/" || die "cannot create labs/$NM-bad"
run_case register-verify-fail 2 '^FAIL cyberlab verify benign\.pcap: failed 1 of [0-9]+ check\(s\).*nothing copied' -- "${REG[@]}" --lab "$R/labs/$NM-bad" --variant bad
if [ -e "$TD" ]; then echo "FAIL case register-verify-fail tests/$NM was written: $(ls "$TD" | tr '\n' ' ')"; FAILS=$((FAILS + 1)); fi
run_case register 0 "^PASS tests/$NM/expect\.json: sid 1000001 [1-9][0-9]* alert\(s\) on attack\.pcap, 0 on benign\.pcap; 2 pcap" -- "${REG[@]}" --lab "$R/labs/$NM"
run_case register-variant 0 "^PASS tests/$NM/expect\.json: sid 1000001 [1-9][0-9]* alert\(s\) on v2-attack\.pcap, 0 on v2-benign\.pcap; 4 pcap" -- "${REG[@]}" --lab "$R/labs/$NM-v2" --variant v2
run_case variant-sidecar 0 '"trace": "v2-attack\.pcap"' '"original_trace": "attack\.pcap"' '"cyberlab_verify": "pass"' -- cat "$TD/v2-attack.provenance.json"
case_run variant-provenance 0 '^PASS provenance v2-attack\.pcap: lab capture' '^PASS provenance v2-benign\.pcap' '^RESULT PASS$' -- --rule "$R/rules/$NM.rules" --sid 1000001 --attack "$TD/v2-attack.pcap" --benign "$TD/v2-benign.pcap"
run_case regression-ok 0 "^OK +$NM\$" '^-- 0 failing of 1$' -- "$S/regression.sh" --repo "$R"
echo 'alert tcp any 21 -> any any (msg:"selftest second rule"; flow:to_client,established; content:"530 ",depth 4; sid:1000002; rev:1;)' > "$R/rules/1000002.second.rules"
run_case regression-new-sid 2 "^FAIL $NM \(differs: 1:1000002\)\$" '^-- 1 failing of 1$' -- "$S/regression.sh" --repo "$R"
run_case reregister-preexisting 2 "^FAIL pre-existing: other sids on tests/$NM/attack\.pcap differ from expect\.json: 1:1000002" -- "${REG[@]}" --lab "$R/labs/$NM"
rm -f "$R/rules/1000002.second.rules"
printf '<<<<<<< HEAD\n{"attack.pcap": {}}\n=======\n{}\n>>>>>>> other\n' > "$TD/expect.json"
run_case regression-unreadable 2 "^FAIL $NM \(differs: unreadable:expect\.json\)\$" '^-- 1 failing of 1$' -- "$S/regression.sh" --repo "$R"
: > "$TD/expect.json"
run_case regression-empty 2 "^FAIL $NM \(differs: unreadable:expect\.json\)\$" '^-- 1 failing of 1$' -- "$S/regression.sh" --repo "$R"

# second scratch repo (#109): role flags on two attack and two benign traces
R2="$T/repo2"; TD2="$R2/tests/$NM"; L2="$R2/labs/$NM-multi/out"
{ mkdir -p "$R2/rules" "$L2" "$R2/labs/$NM-nb/out" && : > "$R2/.snort-rule-generator" && cp "$T/r/good.rules" "$R2/rules/$NM.rules" \
  && cp "$T/lab/"* "$L2/" && cp "$B" "$T/lab/benign.provenance.json" "$T/lab/verify.json" "$R2/labs/$NM-nb/out/"; } || die "cannot create the second scratch rules repo in $T"
python3 -I - "$L2" <<'PY' || die "cannot create the renamed trace copies in $L2"
import json, os, shutil, sys
d = sys.argv[1]; vj = os.path.join(d, "verify.json"); v = json.load(open(vj))
for old, new in (("attack", "attack2"), ("benign", "benign2")):
    shutil.copyfile(os.path.join(d, old + ".pcap"), os.path.join(d, new + ".pcap"))
    s = json.load(open(os.path.join(d, old + ".provenance.json"))); s["trace"] = new + ".pcap"
    json.dump(s, open(os.path.join(d, new + ".provenance.json"), "w"))
    v[new + ".pcap"] = v[old + ".pcap"]
json.dump(v, open(vj, "w"), indent=1)
PY
REG2=("$S/register_test.sh" --sid 1000001 --name "$NM" --repo "$R2")
run_case register-notcopied 1 'holds no nope\.pcap with a valid cyberlab sidecar.*nothing copied' -- "${REG2[@]}" --lab "$R2/labs/$NM-multi" --attack attack.pcap --attack nope.pcap --benign benign.pcap
if [ -e "$TD2" ]; then echo "FAIL case register-notcopied tests/$NM was written"; FAILS=$((FAILS + 1)); fi
run_case register-multi-gate 2 "^FAIL sid 1000001 raised 0 alerts on tests/$NM/benign2\.pcap" "^FAIL sid 1000001 raised [1-9][0-9]* alert\(s\) on tests/$NM/attack2\.pcap" -- "${REG2[@]}" --lab "$R2/labs/$NM-multi" --attack attack.pcap --attack benign2.pcap --benign benign.pcap --benign attack2.pcap
run_case register-multi 0 "^PASS tests/$NM/expect\.json: sid 1000001 [1-9][0-9]* alert\(s\) on attack\.pcap, [1-9][0-9]* alert\(s\) on attack2\.pcap, 0 on benign\.pcap; 4 pcap" -- "${REG2[@]}" --lab "$R2/labs/$NM-multi" --attack attack.pcap --attack attack2.pcap --benign benign.pcap
run_case register-variant-benign 0 "^PASS tests/$NM/expect\.json: sid 1000001 0 on nb-benign\.pcap; 5 pcap" -- "${REG2[@]}" --lab "$R2/labs/$NM-nb" --variant nb --benign benign.pcap
run_case regression-multi 0 "^OK +$NM\$" '^-- 0 failing of 1$' -- "$S/regression.sh" --repo "$R2"

# a value-taking flag given last must exit 1 at once, never loop (watchdog: 20 s each)
LIMIT=20
run_case novalue-test_rule 1 '--sid needs a value' -- "$S/test_rule.sh" --rule "$T/r/good.rules" --sid
run_case novalue-snort-lint 1 '--log needs a value' -- "$S/snort.sh" lint --rules "$T/r/good.rules" --log
run_case novalue-snort-replay 1 '--pcap needs a value' -- "$S/snort.sh" replay --rules "$T/r/good.rules" --pcap
run_case novalue-snort-count 1 '--alerts needs a value' -- "$S/snort.sh" count --alerts
run_case novalue-snort-nextsid 1 '--repo needs a value' -- "$S/snort.sh" next-sid --repo
run_case novalue-register 1 '--lab needs a value' -- "$S/register_test.sh" --sid 1000001 --lab
run_case novalue-register-attack 1 '--attack needs a value' -- "$S/register_test.sh" --sid 1000001 --attack
run_case novalue-register-benign 1 '--benign needs a value' -- "$S/register_test.sh" --sid 1000001 --benign
run_case novalue-regression 1 '--repo needs a value' -- "$S/regression.sh" --repo
run_case novalue-selftest 1 '--lab needs a value' -- "$S/selftest.sh" --lab
LIMIT=0

report_result; exit $?
