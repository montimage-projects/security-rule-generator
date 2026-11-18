#!/usr/bin/env bash
# Replay every registered test (tests/*/expect.json) with ALL rules/*.rules loaded and list failures.
#
# Each expect.json maps "<pcap>": {"<gid>:<sid>": count}. A test fails when any pcap's counts differ
# (a sid appears, disappears or changes count), Suricata fails on the pcap (runtime:<pcap>), a listed
# pcap is missing (missing:<pcap>), or expect.json is empty, not valid JSON or not that shape
# (unreadable:expect.json; nothing is replayed). For each failing test it prints the sids that
# differ, so a new rule's hits can be told apart from other breakage.
#
# Usage: regression.sh [--repo DIR] [--out FILE]   (FILE gets "<test> <sids...>" per failing test)
# Compare a baseline run (before the new rule) with a run after it, per test and token: a new test
# or a new token on a test already failing is a regression (references/integration-and-pr.md part 2).
# Rules repo: --repo, else $SURICATA_RULES_REPO, else the git top-level of the cwd; it must hold a
# .suricata-rule-generator marker or rules/*.rules (SKILL.md Step 0).
# Exit: 0 no failures, 2 at least one failure, 1 usage/environment error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
REPO=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) [ $# -ge 2 ] || die "$1 needs a value (the rules repo dir)"; REPO="$2"; shift 2;;
    --out) [ $# -ge 2 ] || die "$1 needs a value (a file path)"; OUT="$2"; [ -n "$OUT" ] || die "--out needs a file path, e.g. --out \"\$WORK/regression-baseline.txt\""; shift 2;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Usage: $0 [--repo DIR] [--out FILE]";;
  esac
done
REPO="${REPO:-${SURICATA_RULES_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || true)}}"
[ -n "$REPO" ] && [ -d "$REPO" ] || die "no rules repo: run inside it, or pass --repo DIR / set SURICATA_RULES_REPO."
REPO="$(cd "$REPO" && pwd)"
[ -f "$REPO/.suricata-rule-generator" ] || ls "$REPO"/rules/*.rules >/dev/null 2>&1 \
  || die "$REPO has no .suricata-rule-generator marker and no rules/*.rules; it is not a rules repo (SKILL.md Step 0)."
command -v python3 >/dev/null 2>&1 || die "python3 not found on the host (needed to read expect.json)."

W="$(mktemp -d "${TMPDIR:-/tmp}/suricata-regression.XXXXXX")" || die "cannot create a temp dir"
trap 'rm -rf "$W"' EXIT
: > "$W/fails"; total=0
# expect_pcaps FILE: print the pcap names of a valid expect.json, one per line. Exit 1 (fail closed)
# when it is empty, not JSON, or not {"<pcap>": {"<gid>:<sid>": int}} with at least one pcap.
expect_pcaps() {
  python3 -I - "$1" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
if not isinstance(d, dict) or not d or not all(
        isinstance(v, dict) and all(isinstance(c, int) for c in v.values()) for v in d.values()):
    sys.exit(1)
print("\n".join(sorted(d)))
PY
}
for e in "$REPO"/tests/*/expect.json; do
  [ -f "$e" ] || continue
  t="$(basename "$(dirname "$e")")"; total=$((total + 1)); : > "$W/$t.counts"; bad=""
  if ! pcaps="$(expect_pcaps "$e")" || [ -z "$pcaps" ]; then
    echo "FAIL $t (differs: unreadable:expect.json)"; echo "$t unreadable:expect.json" >> "$W/fails"; continue
  fi
  for b in $pcaps; do
    p="$(dirname "$e")/$b"
    [ -f "$p" ] || { bad="$bad missing:$b"; continue; }
    "$S/suricata.sh" replay --rules "$REPO/rules" --pcap "$p" --out "$W/$t/$b" > "$W/line"; rc=$?
    [ "$rc" = 1 ] && die "suricata.sh replay failed on $p (environment)."
    [ "$rc" = 0 ] || { bad="$bad runtime:$b"; continue; }
    "$S/suricata.sh" count --alerts "$W/$t/$b/eve.json" | sed "s|^|$b |" >> "$W/$t.counts"
  done
  if ! sids="$(python3 -I - "$e" "$W/$t.counts" <<'PY'
import json, sys
exp = json.load(open(sys.argv[1])); got = {}
for line in open(sys.argv[2]):
    p, k, c = line.split(); got.setdefault(p, {})[k] = int(c)
diff = set()
for p, want in exp.items():
    have = got.get(p, {})
    diff |= {k for k in set(want) | set(have) if want.get(k, 0) != have.get(k, 0)}
print(" ".join(sorted(diff)))
PY
)"; then sids="unreadable:expect.json"; fi
  sids="${sids}${bad}"; sids="${sids# }"
  if [ -n "$sids" ]; then echo "FAIL $t (differs: $sids)"; echo "$t $sids" >> "$W/fails"
  else echo "OK   $t"; fi
done
[ -n "$OUT" ] && cp "$W/fails" "$OUT"
n="$(grep -c . "$W/fails" || true)"
echo "-- $n failing of $total"
[ "$n" = 0 ] && exit 0 || exit 2
