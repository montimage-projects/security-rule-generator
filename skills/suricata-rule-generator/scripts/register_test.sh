#!/usr/bin/env bash
# Register a rule's cyberlab traces as a regression test of the rules repo.
#
# Usage: register_test.sh --sid <sid> --name <sid>.<short_name> --lab <labs/<sid>.<short_name>>
#                         [--attack <trace>]... [--benign <trace>]... [--variant <tag>] [--repo DIR]
#
# What it does:
#   1. copies <lab>/out/*.pcap that have a valid cyberlab sidecar (<trace>.provenance.json: trace,
#      sha256 and origin match) plus the sidecars into tests/<name>/.
#      Each such trace must also have passed cyberlab's verify (<lab>/out/verify.json entry with the
#      pcap's sha256 and every check ok); if any fails or is missing, it stops (exit 2) before copying
#      anything, and a trace named by its role (below) that is not among them stops it too (exit 1).
#      Each copied sidecar gets "cyberlab_verify": "pass" and "cyberlab_verify_checks": N.
#   2. replays every tests/<name>/*.pcap with ALL rules/*.rules loaded (suricata.sh replay)
#   3. requires >= 1 alert for sid <sid> on every attack trace and 0 on every benign trace; the other
#      copied traces are recorded in expect.json without a check
#   4. writes tests/<name>/expect.json = {"<pcap>": {"<gid>:<sid>": count}, ...} atomically. If an
#      expect.json already exists, the counts of every OTHER sid must be unchanged; otherwise the test
#      has a pre-existing failure and the script stops instead of hiding it.
# Roles: --attack <trace> and --benign <trace> (repeatable) name the traces of <lab>/out that step 3
#   checks, by bare file name (e.g. --attack attack-xss.pcap --benign benign.pcap): no '/', no '..',
#   ending in .pcap, never both roles. Without either flag they are attack.pcap and benign.pcap. Any
#   role flag replaces both defaults; it then needs >= 1 --attack and >= 1 --benign, except with
#   --variant, where one named trace is enough (e.g. only --benign for another lab's benign trace).
# --variant <tag> (letters, digits, _ and -): register a variant lab (labs/<sid>.<short_name>-<tag>, one
#   mission per server) next to the main traces: each trace is copied as <tag>-<trace>.pcap (so step 3
#   checks <tag>-attack.pcap / <tag>-benign.pcap, or <tag>-<trace> for each role flag) and its sidecar as
#   <tag>-<trace>.provenance.json with "trace" set to the new name and the cyberlab name kept in
#   "original_trace"; the bytes, sha256 and origin are unchanged, so test_rule.sh still verifies it
#   (with the cyberlab_verify fields, as no verify.json is copied to tests/).
# Rules repo: --repo, else $SURICATA_RULES_REPO, else the git top-level of the cwd; it must hold a
# .suricata-rule-generator marker or rules/*.rules (SKILL.md Step 0).
# Exit: 0 registered, 2 a check failed, 1 usage/environment error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
SID=""; NAME=""; LAB=""; REPO=""; TAG=""; ROLES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --sid|--name|--lab|--repo|--variant|--attack|--benign)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in --sid) SID="$2";; --name) NAME="$2";; --lab) LAB="$2";; --repo) REPO="$2";; --variant) TAG="$2";;
        --attack|--benign)
          case "$2" in
            */*|*..*|-*|.pcap) die "$1 takes the bare file name of a trace in <lab>/out (e.g. attack-xss.pcap), got '$2'";;
            *.pcap) ;;
            *) die "$1 takes the file name of a .pcap trace in <lab>/out (e.g. attack-xss.pcap), got '$2'";;
          esac
          if [ "$1" = --attack ]; then ROLES+=("A:$2"); else ROLES+=("B:$2"); fi;;
      esac
      shift 2;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$SID" ] && [ -n "$NAME" ] && [ -n "$LAB" ] || die "need --sid, --name and --lab. Example: $0 --sid 1000001 --name 1000001.ftp_bruteforce --lab labs/1000001.ftp_bruteforce"
case "$SID" in *[!0-9]*) die "--sid must be numeric, got '$SID'";; esac
case "$NAME" in "$SID".*) ;; *) die "--name must be <sid>.<short_name> (e.g. $SID.ftp_bruteforce), got '$NAME'";; esac
case "$TAG" in -*|*[!A-Za-z0-9_-]*) die "--variant must be a tag of letters, digits, _ and - (not starting with -), got '$TAG'";; esac
PFX="${TAG:+$TAG-}"
NA=0; NB=0
for r in ${ROLES[@]+"${ROLES[@]}"}; do
  case "$r" in
    A:*) NA=$((NA + 1))
      for q in "${ROLES[@]}"; do
        [ "$q" = "B:${r#A:}" ] && die "'${r#A:}' is given as both --attack and --benign; a trace has one role."
      done;;
    B:*) NB=$((NB + 1));;
  esac
done
if [ $((NA + NB)) = 0 ]; then
  ROLES=(A:attack.pcap B:benign.pcap)
elif [ -z "$TAG" ] && { [ "$NA" = 0 ] || [ "$NB" = 0 ]; }; then
  die "got $NA --attack and $NB --benign trace(s): name at least one of each (only a --variant registration may name a single role)."
fi
[ -d "$LAB/out" ] || die "$LAB/out not found; run the cyberlab mission first (references/lab-traffic.md)."
LAB="$(cd "$LAB" && pwd)"
REPO="${REPO:-${SURICATA_RULES_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || true)}}"
[ -n "$REPO" ] && [ -d "$REPO" ] || die "no rules repo: run inside it, or pass --repo DIR / set SURICATA_RULES_REPO."
REPO="$(cd "$REPO" && pwd)"
[ -f "$REPO/.suricata-rule-generator" ] || ls "$REPO"/rules/*.rules >/dev/null 2>&1 \
  || die "$REPO has no .suricata-rule-generator marker and no rules/*.rules; it is not a rules repo (SKILL.md Step 0)."
[ -f "$REPO/rules/$NAME.rules" ] || die "rules/$NAME.rules not found in $REPO. Write the rule first (Step 5)."
command -v python3 >/dev/null 2>&1 || die "python3 not found on the host (needed for the provenance and expect JSON)."

DEST="$REPO/tests/$NAME"
python3 -I - "$LAB/out" "$DEST" "$PFX" "${ROLES[@]}" <<'PY'
import glob, hashlib, json, os, shutil, sys
src, dest, pfx = sys.argv[1:4]
named = list(dict.fromkeys(r[2:] for r in sys.argv[4:]))  # role items are A:<trace> / B:<trace>
try:
    ver = json.load(open(os.path.join(src, "verify.json")))
    assert isinstance(ver, dict)
except Exception:
    ver = None
ok, refused = [], []
for p in sorted(glob.glob(os.path.join(src, "*.pcap"))):
    side = p[:-5] + ".provenance.json"
    try:
        d = json.load(open(side))
    except Exception:
        print(f"skip {os.path.basename(p)}: no valid provenance sidecar", file=sys.stderr); continue
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    if d.get("trace") != os.path.basename(p) or d.get("sha256") != h or d.get("origin") not in ("lab capture", "crafted (synthetic)"):
        print(f"skip {os.path.basename(p)}: sidecar does not match the pcap", file=sys.stderr); continue
    # cyberlab writes the sidecar before verifying and keeps a trace that failed verify
    b = os.path.basename(p); e = ver.get(b) if ver is not None else None
    checks = e.get("checks") if isinstance(e, dict) else None
    if ver is None:
        why = "no readable verify.json in the lab out/ dir"
    elif not isinstance(e, dict):
        why = "no entry in verify.json"
    elif e.get("sha256") != h:
        why = "verify.json sha256 is not the pcap's (stale entry)"
    elif not isinstance(checks, list) or not checks:
        why = "no checks recorded in verify.json"
    else:
        bad = [c for c in checks if not isinstance(c, dict) or c.get("ok") is not True]
        why = f"failed {len(bad)} of {len(checks)} check(s), first: {bad[0].get('check', '?') if isinstance(bad[0], dict) else bad[0]}" if bad else ""
    if why:
        refused.append(f"{b}: {why}"); continue
    ok.append((p, d, len(checks)))
if refused:
    for r in refused:
        print(f"FAIL cyberlab verify {r}; nothing copied to tests/. Fix the lab and re-run the mission.", file=sys.stderr)
    sys.exit(2)
have = {os.path.basename(p) for p, _, _ in ok}
missing = [n for n in named if n not in have]
if missing:
    print(f"Error: {src} holds no {', '.join(missing)} with a valid cyberlab sidecar and a passing verify; "
          f"verified traces: {' '.join(sorted(have)) or 'none'}. Name the rule's traces with --attack/--benign "
          "(--help); nothing copied to tests/.", file=sys.stderr)
    sys.exit(3)
os.makedirs(dest, exist_ok=True)
for p, d, n in ok:
    name = pfx + os.path.basename(p)
    shutil.copyfile(p, os.path.join(dest, name))
    if pfx:  # renamed copy: point "trace" at the new name, keep the cyberlab name; bytes and sha256 unchanged
        d["original_trace"] = d["trace"]; d["trace"] = name
    d["cyberlab_verify"] = "pass"; d["cyberlab_verify_checks"] = n  # no verify.json in tests/
    with open(os.path.join(dest, name[:-5] + ".provenance.json"), "w") as f:
        json.dump(d, f, indent=2); f.write("\n")
PY
rc=$?
[ "$rc" = 2 ] && exit 2
[ "$rc" = 3 ] && exit 1
[ "$rc" = 0 ] || die "copying traces from $LAB/out failed"

W="$(mktemp -d "${TMPDIR:-/tmp}/suricata-register.XXXXXX")" || die "cannot create a temp dir"
trap 'rm -rf "$W"' EXIT
: > "$W/counts"
for p in "$DEST"/*.pcap; do
  b="$(basename "$p")"
  "$S/suricata.sh" replay --rules "$REPO/rules" --pcap "$p" --out "$W/$b" >"$W/$b.line"; rc=$?
  cat "$W/$b.line"
  [ "$rc" = 1 ] && die "suricata.sh replay failed on $b (environment)."
  [ "$rc" = 0 ] || { echo "FAIL runtime on tests/$NAME/$b; fix the trace or rerun the cyberlab mission." >&2; exit 2; }
  "$S/suricata.sh" count --alerts "$W/$b/eve.json" | sed "s|^|$b |" >> "$W/counts"
done
python3 -I - "$W/counts" "$DEST/expect.json" "$SID" "$NAME" "$PFX" "${ROLES[@]}" <<'PY'
import json, os, sys, tempfile
counts, expect, sid, name, pfx = sys.argv[1:6]
key = f"1:{sid}"
att = list(dict.fromkeys(pfx + r[2:] for r in sys.argv[6:] if r.startswith("A:")))
ben = list(dict.fromkeys(pfx + r[2:] for r in sys.argv[6:] if r.startswith("B:")))
new = {}
for line in open(counts):
    pcap, k, c = line.split()
    new.setdefault(pcap, {})[k] = int(c)
for pcap in os.listdir(os.path.dirname(expect)):
    if pcap.endswith(".pcap"):
        new.setdefault(pcap, {})
fails = [f"FAIL sid {sid} raised 0 alerts on tests/{name}/{a}; nothing to register (run test_rule.sh first)"
         for a in att if new[a].get(key, 0) < 1]
fails += [f"FAIL sid {sid} raised {new[b][key]} alert(s) on tests/{name}/{b}; fix the rule (Step 6)"
          for b in ben if new[b].get(key, 0) != 0]
if fails:
    print("\n".join(fails), file=sys.stderr); sys.exit(2)
if os.path.isfile(expect):
    try:
        old = json.load(open(expect))
        assert isinstance(old, dict) and all(isinstance(v, dict) for v in old.values())
    except Exception:
        print(f"FAIL pre-existing: tests/{name}/expect.json is unreadable (empty, merge markers or not JSON); not rewriting it. Restore it from git and report it as pre-existing.", file=sys.stderr)
        sys.exit(2)
    for pcap in sorted(set(old) & set(new)):
        a = {k: v for k, v in old[pcap].items() if k != key}
        b = {k: v for k, v in new[pcap].items() if k != key}
        if a != b:
            diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
            print(f"FAIL pre-existing: other sids on tests/{name}/{pcap} differ from expect.json: {' '.join(diff)}; not rewriting it. Report it as pre-existing.", file=sys.stderr)
            sys.exit(2)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(expect), prefix=".expect.", suffix=".tmp")
with os.fdopen(fd, "w") as f:
    json.dump({p: dict(sorted(new[p].items())) for p in sorted(new)}, f, indent=2)
    f.write("\n")
os.replace(tmp, expect)
parts = [f"{new[a][key]} alert(s) on {a}" for a in att] + [f"0 on {b}" for b in ben]
print(f"PASS tests/{name}/expect.json: sid {sid} {', '.join(parts)}; {len(new)} pcap(s) registered")
PY
