#!/usr/bin/env bash
# Convert a Snort 2 rule file to Snort 3 syntax with snort2lua, inside the pinned Snort image of
# snort-rule-generator (never on the host).
#
# Usage: to_snort3.sh --in snort2.rules --out snort3.rules
#
# Runs `snort2lua -c <in> -r <out>` in a container with --network none --cap-drop ALL
# --security-opt no-new-privileges --read-only, your uid, the input mounted read-only. Prints
# "PASS to_snort3 <n> rule(s) converted" or "FAIL to_snort3 <reason>", then a NOTE for every line
# of <out> that snort2lua commented out or flagged, every rule it rejected (with the reason from
# its reject file), and every event_filter/suppress/rate_filter it moved out of the rules into the
# Lua config (Snort 2 threshold/suppress): those are not in <out> and are a GAP for the conversion.
# The converted rules still go through verify_conversion.sh, whose snort-lint check loads them.
# Env: SRG (snort-rule-generator skill dir, default ../snort-rule-generator next to this skill, then
#      ~/.agents/skills/snort-rule-generator); SNORT_IMAGE (use this local image instead).
# Exit: 0 converted, 1 usage/environment error, 2 snort2lua failed or produced no rule.
set -u

die() { echo "Error: $*" >&2; exit 1; }
S="$(cd "$(dirname "$0")" && pwd)"
IN=""; OUTF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --in|--out)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in --in) IN="$2";; --out) OUTF="$2";; esac
      shift 2;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$IN" ] && [ -n "$OUTF" ] || die "missing --in/--out. Example: $0 --in snort2.rules --out snort3.rules"
[ -f "$IN" ] || die "input not found: $IN. Save the Snort 2 rule to a file first."
if [ -z "${SRG:-}" ]; then
  for d in "$S/../../snort-rule-generator" "$HOME/.agents/skills/snort-rule-generator"; do
    [ -f "$d/scripts/snort.sh" ] && { SRG="$(cd "$d" && pwd)"; break; }
  done
fi
[ -f "${SRG:-/nonexistent}/scripts/snort.sh" ] || die "snort-rule-generator not found. Set SRG=<its skill dir>."
IMG="${SNORT_IMAGE:-}"
if [ -z "$IMG" ]; then
  line="$("$SRG/scripts/snort.sh" image 2>&1 | tail -1)" || die "snort.sh image failed: $line"
  IMG="${line#OK image }"
  [ "$IMG" != "$line" ] || die "snort.sh image did not report an image: $line"
fi
IN_ABS="$(cd "$(dirname "$IN")" && pwd)/$(basename "$IN")"
mkdir -p "$(dirname "$OUTF")" || die "cannot create the directory of $OUTF"
TMPD="$(mktemp -d "${TMPDIR:-/tmp}/to-snort3.XXXXXX")" || die "cannot create a temp dir"
trap 'rm -rf "$TMPD"' EXIT
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp \
  --user "$(id -u):$(id -g)" -v "$IN_ABS:/in/in.rules:ro" -v "$TMPD:/out" --entrypoint snort2lua "$IMG" \
  -c /in/in.rules -r /out/out.rules -o /out/out.lua -e /out/snort.rej > "$TMPD/log" 2>&1
rc=$?
notes() {
  [ -s "$TMPD/snort.rej" ] && grep -vE '^[[:space:]]*$' "$TMPD/snort.rej" | sed 's/^/NOTE to_snort3 rejected: /'
  [ -f "$TMPD/out.lua" ] && grep -nE '(event_filter|suppress|rate_filter)' "$TMPD/out.lua" \
    | sed 's/^/NOTE to_snort3 GAP moved to the Lua config, not in the converted rule: /'
  [ -f "$TMPD/out.rules" ] && grep -nE '^[[:space:]]*#|snort2lua|unsupported|deleted|changed' "$TMPD/out.rules" | sed 's/^/NOTE to_snort3 /'
  return 0
}
if [ "$rc" != 0 ] || [ ! -s "$TMPD/out.rules" ]; then
  n="$(grep -cE '^[[:space:]]*(alert|drop|block|log|pass|reject|rewrite|react)[[:space:]]' "$TMPD/out.rules" 2>/dev/null || true)"
  echo "FAIL to_snort3 snort2lua exit $rc; ${n:-0} rule(s) converted, the rest rejected (see NOTE lines)"
  notes; sed 's/^/     /' "$TMPD/log" | tail -3; exit 2
fi
n="$(grep -cE '^[[:space:]]*(alert|drop|block|log|pass|reject|rewrite|react)[[:space:]]' "$TMPD/out.rules" || true)"
[ "${n:-0}" -gt 0 ] || { echo "FAIL to_snort3 snort2lua wrote no active rule (all commented out?)"; sed 's/^/     /' "$TMPD/out.rules" | head -5; exit 2; }
cp "$TMPD/out.rules" "$OUTF" || die "cannot write $OUTF"
echo "PASS to_snort3 $n rule(s) converted -> $OUTF (image $IMG)"
notes
exit 0
