#!/usr/bin/env bash
# Self-test of the test harness: prove that test_rule.sh fails each kind of bad rule or trace for
# the stated reason and passes a good rule. Run it after editing any script of this skill.
#
# Usage: selftest.sh --lab DIR [--keep]
#   DIR is a cyberlab FTP brute-force mission (template ftp-bruteforce) holding out/attack.pcap,
#   out/benign.pcap and their out/<trace>.provenance.json: attack.pcap has >= 5 server "530 " replies,
#   benign.pcap one login and no "530 ". Files are copied to a temp dir; the lab is never modified.
#
# Cases (each prints "PASS case <name>" when test_rule.sh gives the expected exit code and line):
#   good            530 rule with detection_filter            -> RESULT PASS, PASS attack
#   flowbits-pair   noalert setter + checker                  -> RESULT PASS
#   broken          unknown rule keyword                      -> FAIL lint
#   orphan-checker  flowbits:isset on a key nobody sets       -> FAIL lint
#   empty           no rule in the file                       -> FAIL rule
#   benign-firing   matches the USER command in both traces   -> FAIL benign
#   never-matching  content absent from the trace             -> FAIL attack
#   other-sid       sid 10000011 fires, sid 1000001 does not  -> FAIL attack (0 alerts for 1000001)
#   no-provenance   pcap without a cyberlab sidecar           -> FAIL provenance
#   sha-mismatch    sidecar sha256 of another file            -> FAIL provenance
#   bad-magic       not a pcap (sidecar valid)                -> FAIL runtime
#   truncated       pcap cut mid-record (sidecar valid)       -> FAIL runtime (DAQ read error)
#   no-packets      pcap header only (sidecar valid)          -> FAIL runtime (no packets analyzed)
#   crafted         origin "crafted (synthetic)"              -> RESULT PASS + NOTE crafted
#   no-lab          only --extra                              -> RESULT PARTIAL, exit 3
#   usage           --attack without --benign                 -> exit 1
#   hardening       only snort.sh starts containers, with every hardening flag and :ro inputs
# Exit: 0 every case as expected (RESULT PASS), 2 a case failed, 1 usage/environment error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
LAB=""; KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --lab) LAB="${2:-}"; shift 2;;
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$LAB" ] || die "missing --lab <cyberlab FTP brute-force mission dir>, e.g. --lab <rules repo>/labs/1000001.ftp_bruteforce"
for f in out/attack.pcap out/benign.pcap out/attack.provenance.json out/benign.provenance.json; do
  [ -f "$LAB/$f" ] || die "$LAB/$f not found. Run the cyberlab mission first (references/lab-traffic.md)."
done
command -v python3 >/dev/null 2>&1 || die "python3 not found on the host (needed for provenance JSON)."

T="$(mktemp -d "${TMPDIR:-/tmp}/snort-selftest.XXXXXX")" || die "cannot create a temp dir"
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $T" || rm -rf "$T"' EXIT
mkdir -p "$T/lab" "$T/x" "$T/r"
cp "$LAB/out/attack.pcap" "$LAB/out/benign.pcap" "$LAB/out/attack.provenance.json" "$LAB/out/benign.provenance.json" "$T/lab/"
A="$T/lab/attack.pcap"; B="$T/lab/benign.pcap"

# sidecar PCAP ORIGIN [SHA_OF_FILE]: write a cyberlab-shaped provenance file for PCAP
sidecar() {
  python3 -I - "$1" "$2" "${3:-$1}" <<'PY'
import hashlib, json, os, sys
p, origin, src = sys.argv[1:4]
h = hashlib.sha256(open(src, "rb").read()).hexdigest()
json.dump({"trace": os.path.basename(p), "origin": origin, "lab": "selftest", "frames": 0, "sha256": h},
          open(p[:-5] + ".provenance.json", "w"))
PY
}
cp "$A" "$T/x/noprov.pcap"
cp "$A" "$T/x/shamismatch.pcap"; sidecar "$T/x/shamismatch.pcap" "lab capture" "$B"
printf 'garbage' > "$T/x/badmagic.pcap"; sidecar "$T/x/badmagic.pcap" "lab capture"
head -c 3000 "$A" > "$T/x/truncated.pcap"; sidecar "$T/x/truncated.pcap" "lab capture"
head -c 24 "$A" > "$T/x/nopackets.pcap"; sidecar "$T/x/nopackets.pcap" "lab capture"
cp "$A" "$T/x/crafted.pcap"; sidecar "$T/x/crafted.pcap" "crafted (synthetic)"

GOOD='alert tcp any 21 -> any any (msg:"selftest FTP brute force"; flow:to_client,established; content:"530 ",depth 4; detection_filter:track by_dst, count 5, seconds 60; sid:1000001; rev:1;)'
printf '%s\n' "$GOOD" > "$T/r/good.rules"
cat > "$T/r/pair.rules" <<'EOF'
alert tcp any any -> any 21 (msg:"selftest helper USER"; flow:to_server,established; content:"USER ",depth 5; flowbits:set,st_user; flowbits:noalert; sid:1000002; rev:1;)
alert tcp any 21 -> any any (msg:"selftest 530 after USER"; flow:to_client,established; flowbits:isset,st_user; content:"530 ",depth 4; sid:1000001; rev:1;)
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

FAILS=0
# case_run NAME EXPECTED_EXIT REGEX... -- test_rule.sh ARGS...
case_run() {
  local name="$1" want="$2" res=() rc re miss=""; shift 2
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do res+=("$1"); shift; done
  shift
  "$S/test_rule.sh" "$@" > "$T/$name.out" 2>&1; rc=$?
  for re in ${res[@]+"${res[@]}"}; do grep -qE -- "$re" "$T/$name.out" || miss="$miss [$re]"; done
  if [ "$rc" = "$want" ] && [ -z "$miss" ]; then
    printf 'PASS case %-15s exit %s; %s\n' "$name" "$rc" "$(grep -E -- "${res[0]}" "$T/$name.out" | head -1)"
  else
    printf 'FAIL case %-15s exit %s (want %s); missing line(s):%s\n' "$name" "$rc" "$want" "${miss:- none}"
    sed 's/^/     | /' "$T/$name.out" | tail -15
    FAILS=$((FAILS + 1))
  fi
}
LABARGS=(--attack "$A" --benign "$B")
case_run good 0 '^PASS attack +attack\.pcap: [1-9][0-9]* alert' '^RESULT PASS$' -- --rule "$T/r/good.rules" --sid 1000001 "${LABARGS[@]}"
case_run flowbits-pair 0 '^PASS attack +attack\.pcap: [1-9]' '^PASS lint .*baseline [0-9]+ \+ 2' '^RESULT PASS$' -- --rule "$T/r/pair.rules" --sid 1000001 "${LABARGS[@]}"
case_run broken 2 '^FAIL lint .*exit 1' 'unknown rule keyword' '^RESULT FAIL$' -- --rule "$T/r/broken.rules" --sid 1000001 "${LABARGS[@]}"
case_run orphan-checker 2 '^FAIL lint .*flowbits' "flowbits key 'st_never_set'" '^RESULT FAIL$' -- --rule "$T/r/orphan.rules" --sid 1000001 "${LABARGS[@]}"
case_run empty 2 '^FAIL rule +no rule in the file' '^RESULT FAIL$' -- --rule "$T/r/empty.rules" --sid 1000001 "${LABARGS[@]}"
case_run benign-firing 2 '^FAIL benign +benign\.pcap: [1-9][0-9]* false-positive' '^PASS attack' '^RESULT FAIL$' -- --rule "$T/r/benignfire.rules" --sid 1000001 "${LABARGS[@]}"
case_run never-matching 2 '^FAIL attack +attack\.pcap: 0 alert' '^RESULT FAIL$' -- --rule "$T/r/never.rules" --sid 1000001 "${LABARGS[@]}"
case_run other-sid 2 '^FAIL attack +attack\.pcap: 0 alert\(s\) for sid 1000001' 'alerts by gid:sid: 1:10000011 [1-9]' '^RESULT FAIL$' -- --rule "$T/r/othersid.rules" --sid 1000001 "${LABARGS[@]}"
case_run no-provenance 2 '^FAIL provenance noprov\.pcap: no noprov\.provenance\.json' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/noprov.pcap" --benign "$B"
case_run sha-mismatch 2 '^FAIL provenance shamismatch\.pcap: sha256' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/shamismatch.pcap" --benign "$B"
case_run bad-magic 2 '^FAIL runtime +badmagic\.pcap' '^PASS provenance badmagic\.pcap' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/badmagic.pcap" --benign "$B"
case_run truncated 2 '^FAIL runtime +truncated\.pcap: DAQ read error' '^PASS provenance truncated\.pcap' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/truncated.pcap" --benign "$B"
case_run no-packets 2 '^FAIL runtime +nopackets\.pcap: no packets analyzed' '^PASS provenance nopackets\.pcap' '^RESULT FAIL$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/nopackets.pcap" --benign "$B"
case_run crafted 0 '^NOTE crafted +crafted\.pcap' '^RESULT PASS$' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$T/x/crafted.pcap" --benign "$B"
case_run no-lab 3 '^NOTE attack +UNTESTED' '^RESULT PARTIAL$' -- --rule "$T/r/good.rules" --sid 1000001 --extra "$A"
case_run usage 1 'without --benign' -- --rule "$T/r/good.rules" --sid 1000001 --attack "$A"

# hardening: containers start only in snort.sh, on one line carrying every flag; inputs mounted :ro
DR="docker"; DR="$DR run"
H=""
others="$(grep -n -- "$DR" "$S"/*.sh "$S"/*.py 2>/dev/null | grep -v "^$S/snort.sh:" || true)"
[ -z "$others" ] || H="$H container started outside snort.sh: $others;"
lines="$(grep -- "$DR" "$S/snort.sh" || true)"
[ "$(printf '%s\n' "$lines" | grep -c .)" = 1 ] || H="$H expected exactly one '$DR' line in snort.sh;"
for flag in "--rm" "--network none" "--cap-drop ALL" "--security-opt no-new-privileges" "--read-only" "--tmpfs /tmp" "--user \"\$(id -u):\$(id -g)\""; do
  grep -qF -- "$flag" <<<"$lines" || H="$H missing $flag;"
done
rw="$(grep -oE -- '-v "[^"]*"' "$S/snort.sh" | grep -vE ':ro"$' | grep -vE ':/out"$' || true)"
[ -z "$rw" ] || H="$H writable mount other than the out dir: $rw;"
if [ -z "$H" ]; then echo "PASS case hardening       one container entry point in snort.sh with every flag; inputs :ro"
else echo "FAIL case hardening      $H"; FAILS=$((FAILS + 1)); fi

if [ "$FAILS" = 0 ]; then echo "RESULT PASS"; exit 0; fi
echo "RESULT FAIL ($FAILS case(s))"; exit 2
