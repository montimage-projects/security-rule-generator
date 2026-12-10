#!/usr/bin/env bash
# Register a rule in the `make _check.<name>` regression suite.
#
# Usage:
#   add_check.sh --id 230 --pcap check/pcap/77.foo.pcap            # pcap already in check/pcap
#   add_check.sh --id 230 --pcap /tmp/lab/attack.pcap --name 230.log4shell_jndi   # copies to check/pcap/<name>.pcap
#   add_check.sh --id 230 --pcap check/pcap/<name>.pcap --regen    # rewrite a stale expect (see below)
#
# What it does:
#   1. compiles rules/<id>.*.xml into rules/<id>.*.so (with -Werror)
#   2. runs mmt_sec_standalone on the pcap with every rules/*.so. The harness compares ALL alerts of
#      ALL rules (its `grep -e ""` matches every line), so the new expect file is the full output.
#      It is written only if the lines of every other rule equal the old file; otherwise the pcap
#      has a pre-existing failure and the script stops instead of hiding it — unless --regen is
#      given, which deliberately accepts the new full output and prints the rule ids it changed.
#      Before the run it warns when most rules are uncompiled (an expect written then holds only
#      the compiled rules' alerts and goes stale once the rest are built).
#   3. runs `make _check.<name>` and requires "=> OK"
# Exit: 0 registered, 2 a check failed, 1 usage/environment error.
set -u
die() { echo "Error: $*" >&2; exit 1; }
ID=""; PCAP=""; NAME=""; REGEN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --id) ID="$2"; shift 2;; --pcap) PCAP="$2"; shift 2;; --name) NAME="$2"; shift 2;;
    --regen) REGEN=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help'.";;
  esac
done
[ -n "$ID" ] && [ -n "$PCAP" ] || die "need --id <property_id> and --pcap <file>. Run '$0 --help'."
[ -f "$PCAP" ] || die "pcap not found: $PCAP"
REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
PCAP_ABS="$(cd "$(dirname "$PCAP")" && pwd)/$(basename "$PCAP")"
cd "$REPO" || die "cannot cd to $REPO; set MMT_SEC_REPO."
export LD_LIBRARY_PATH="${MMT_DPI_DIR:-/opt/mmt/dpi}/lib:${LD_LIBRARY_PATH:-}"
[ -x ./compile_rule ] && [ -x ./mmt_sec_standalone ] || die "compile_rule / mmt_sec_standalone missing in $REPO; see SKILL.md Step 0."

XML="$(ls rules/"$ID".*.xml 2>/dev/null | head -1)"
[ -n "$XML" ] || die "no rules/$ID.*.xml found. Write the rule file first (Step 5)."
case "$PCAP_ABS" in
  "$REPO"/check/pcap/*)
     [ -n "$NAME" ] && echo "note: --name $NAME ignored: the pcap is already in check/pcap, so the test is $(basename "$PCAP_ABS" .pcap)" >&2
     NAME="$(basename "$PCAP_ABS" .pcap)";;
  *) [ -n "$NAME" ] || die "pcap is outside check/pcap; pass --name <id>.<short_name> so it can be copied to check/pcap/<name>.pcap"
     cp "$PCAP_ABS" "check/pcap/$NAME.pcap" || die "cannot copy $PCAP to check/pcap/$NAME.pcap";;
esac
EXPECT="check/expect/$NAME.csv"

./compile_rule "${XML%.xml}.so" "$XML" "-Werror" > /tmp/add_check.$$ 2>&1
if [ ! -f "${XML%.xml}.so" ] || grep -qE 'ERROR_SEC|HALT_SEC|warning:' /tmp/add_check.$$; then
  cat /tmp/add_check.$$ >&2; rm -f /tmp/add_check.$$; die "compiling $XML failed; fix it with scripts/test_rule.sh first."
fi
rm -f /tmp/add_check.$$

# Expect files hold every compiled rule's alerts, so warn when most rules are
# not compiled: the file written now would go stale as soon as they are built.
XML_N=$(ls rules/*.xml 2>/dev/null | wc -l | tr -d ' ')
SO_N=$(ls rules/*.so 2>/dev/null | wc -l | tr -d ' ')
if [ "$XML_N" -gt 0 ] && [ $((SO_N * 2)) -lt "$XML_N" ]; then
  # stems EXT: the base names of rules/*.EXT without the extension, one per line
  stems() { local f; for f in rules/*."$1"; do [ -e "$f" ] || continue; f="${f##*/}"; printf '%s\n' "${f%."$1"}"; done; }
  UNCOMPILED="$(comm -23 <(stems xml | sort) <(stems so | sort) | head -5 | tr '\n' ' ')"
  echo "WARN only $SO_N of $XML_N rules are compiled (rules/*.so much lower than rules/*.xml);" >&2
  echo "     the expect written now holds only the compiled rules' alerts and goes stale once the" >&2
  echo "     rest are built. Run 'make sample_rules' first (or re-run with --regen afterwards)." >&2
  [ -n "$UNCOMPILED" ] && echo "     uncompiled: $UNCOMPILED" >&2
fi

OUT="$(mktemp -d /tmp/add_check.XXXXXX)"; trap 'rm -rf "$OUT"' EXIT
./mmt_sec_standalone -t "check/pcap/$NAME.pcap" -f "$OUT/" > "$OUT/run.log" 2>&1 \
  || { tail -5 "$OUT/run.log" >&2; die "mmt_sec_standalone failed on check/pcap/$NAME.pcap"; }
cat "$OUT"/mmt-security*.csv 2>/dev/null > "$OUT/expect.csv"
NEW=$(awk -F, -v id="$ID" '$5==id' "$OUT/expect.csv" | wc -l)
[ "$NEW" -ge 1 ] || { echo "FAIL rule $ID raised 0 alerts on check/pcap/$NAME.pcap; nothing to register." >&2; exit 2; }
# other rules' alerts must be identical to the old expect file (columns 5+),
# unless --regen deliberately rewrites a stale expect from the current output.
OTHERS=""
if [ -f "$EXPECT" ]; then
  if ! diff -q <(awk -F, -v id="$ID" '$5!=id' "$OUT/expect.csv" | cut -d, -f5-) <(awk -F, -v id="$ID" '$5!=id' "$EXPECT" | cut -d, -f5-) >/dev/null; then
    if [ "$REGEN" = 1 ]; then
      CHANGED_IDS="$(diff <(awk -F, -v id="$ID" '$5!=id' "$EXPECT" | cut -d, -f5-) <(awk -F, -v id="$ID" '$5!=id' "$OUT/expect.csv" | cut -d, -f5-) \
        | grep -E '^[<>] ' | cut -c3- | cut -d, -f1 | sort -un | tr '\n' ' ')"
      CHANGED_IDS="${CHANGED_IDS% }"
      echo "WARN --regen rewriting $EXPECT: accepting changed alert lines for rule id(s): ${CHANGED_IDS:-?}" >&2
      OTHERS="other rules regenerated (ids changed: ${CHANGED_IDS:-?})"
    else
      echo "FAIL pre-existing: alerts of other rules on check/pcap/$NAME.pcap differ from $EXPECT; not rewriting it." >&2
      echo "     Report it as a pre-existing failure, or register a separate copy: --pcap <file> --name $ID.<short_name>" >&2
      echo "     If the old expect went stale (stock rules compiled since it was written), re-run with --regen." >&2
      diff <(awk -F, -v id="$ID" '$5!=id' "$EXPECT" | cut -d, -f5- | cut -c1-120) <(awk -F, -v id="$ID" '$5!=id' "$OUT/expect.csv" | cut -d, -f5- | cut -c1-120) | head -6 >&2
      exit 2
    fi
  else
    OTHERS="other rules unchanged (verified against previous expect)"
  fi
elif [ "$REGEN" = 1 ]; then
  die "--regen only rewrites an existing expect; $EXPECT does not exist."
else
  OTHERS="other rules as compiled ($SO_N of $XML_N rules/*.xml built; no previous expect)"
fi
cp "$OUT/expect.csv" "$EXPECT"

out="$(make -s "_check.$NAME" 2>&1)"
if [ $? -ne 0 ] || grep -q "execution log:" <<<"$out" || ! grep -q "=> OK" <<<"$out"; then
  echo "$out" | tail -10 >&2; echo "FAIL make _check.$NAME after registering rule $ID" >&2; exit 2
fi
echo "PASS check/expect/$NAME.csv: $NEW line(s) for rule $ID added, $OTHERS; make _check.$NAME => OK"
