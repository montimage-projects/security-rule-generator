#!/usr/bin/env bash
# Register a rule's cyberlab traces as a regression test of the rules repo.
#
# Usage: register_test.sh --sid <sid> --name <sid>.<short_name> --lab <labs/<sid>.<short_name>>
#                         [--variant <tag>] [--repo DIR]
#
# What it does:
#   1. copies <lab>/out/*.pcap that have a valid cyberlab sidecar (<trace>.provenance.json: trace,
#      sha256 and origin match) plus the sidecars into tests/<name>/; attack.pcap and benign.pcap required.
#      Each such trace must also have passed cyberlab's verify (<lab>/out/verify.json entry with the
#      pcap's sha256 and every check ok); if any fails or is missing, it stops (exit 2) before copying
#      anything. Each copied sidecar gets "cyberlab_verify": "pass" and "cyberlab_verify_checks": N.
#   2. replays every tests/<name>/*.pcap with ALL rules/*.rules loaded (suricata.sh replay)
#   3. requires >= 1 alert for sid <sid> on attack.pcap and 0 on benign.pcap
#   4. writes tests/<name>/expect.json = {"<pcap>": {"<gid>:<sid>": count}, ...} atomically. If an
#      expect.json already exists, the counts of every OTHER sid must be unchanged; otherwise the test
#      has a pre-existing failure and the script stops instead of hiding it.
# --variant <tag> (letters, digits, _ and -): register a variant lab (labs/<sid>.<short_name>-<tag>, one
#   mission per server) next to the main traces: each trace is copied as <tag>-<trace>.pcap (so
#   <tag>-attack.pcap / <tag>-benign.pcap are required and checked in step 3) and its sidecar as
#   <tag>-<trace>.provenance.json with "trace" set to the new name and the cyberlab name kept in
#   "original_trace"; the bytes, sha256 and origin are unchanged, so test_rule.sh still verifies it
#   (with the cyberlab_verify fields, as no verify.json is copied to tests/).
# Rules repo: --repo, else $SURICATA_RULES_REPO, else the git top-level of the cwd; it must hold a
# .suricata-rule-generator marker or rules/*.rules (SKILL.md Step 0).
# Exit: 0 registered, 2 a check failed, 1 usage/environment error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
SID=""; NAME=""; LAB=""; REPO=""; TAG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --sid|--name|--lab|--repo|--variant)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in --sid) SID="$2";; --name) NAME="$2";; --lab) LAB="$2";; --repo) REPO="$2";; --variant) TAG="$2";; esac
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
copied="$(python3 -I - "$LAB/out" "$DEST" "$PFX" <<'PY'
import glob, hashlib, json, os, shutil, sys
src, dest, pfx = sys.argv[1:4]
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
os.makedirs(dest, exist_ok=True)
for p, d, n in ok:
    name = pfx + os.path.basename(p)
    shutil.copyfile(p, os.path.join(dest, name))
    if pfx:  # renamed copy: point "trace" at the new name, keep the cyberlab name; bytes and sha256 unchanged
        d["original_trace"] = d["trace"]; d["trace"] = name
    d["cyberlab_verify"] = "pass"; d["cyberlab_verify_checks"] = n  # no verify.json in tests/
    with open(os.path.join(dest, name[:-5] + ".provenance.json"), "w") as f:
        json.dump(d, f, indent=2); f.write("\n")
    print(name)
PY
)"; rc=$?
[ "$rc" = 2 ] && exit 2
[ "$rc" = 0 ] || die "copying traces from $LAB/out failed"
if ! grep -qx "${PFX}attack.pcap" <<<"$copied" || ! grep -qx "${PFX}benign.pcap" <<<"$copied"; then
  die "$LAB/out must hold attack.pcap and benign.pcap with valid cyberlab provenance; copied: $(tr '\n' ' ' <<<"$copied")"
fi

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
python3 -I - "$W/counts" "$DEST/expect.json" "$SID" "$NAME" "$PFX" <<'PY'
import json, os, sys, tempfile
counts, expect, sid, name, pfx = sys.argv[1:6]
key = f"1:{sid}"; att, ben = pfx + "attack.pcap", pfx + "benign.pcap"
new = {}
for line in open(counts):
    pcap, k, c = line.split()
    new.setdefault(pcap, {})[k] = int(c)
for pcap in os.listdir(os.path.dirname(expect)):
    if pcap.endswith(".pcap"):
        new.setdefault(pcap, {})
if new[att].get(key, 0) < 1:
    print(f"FAIL sid {sid} raised 0 alerts on tests/{name}/{att}; nothing to register (run test_rule.sh first)", file=sys.stderr); sys.exit(2)
if new[ben].get(key, 0) != 0:
    print(f"FAIL sid {sid} raised {new[ben][key]} alert(s) on tests/{name}/{ben}; fix the rule (Step 6)", file=sys.stderr); sys.exit(2)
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
print(f"PASS tests/{name}/expect.json: sid {sid} {new[att][key]} alert(s) on {att}, 0 on {ben}; {len(new)} pcap(s) registered")
PY
