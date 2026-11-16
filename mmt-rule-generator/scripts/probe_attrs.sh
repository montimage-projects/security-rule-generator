#!/usr/bin/env bash
# Show which proto.att MMT-DPI actually extracts from a pcap, with sample values.
# An attribute listed in mmt_dpi.h is not proof the dissector fills it for this traffic.
#
# Usage: probe_attrs.sh <pcap> proto.att [proto.att ...]
# Output: one line per attribute: "<count> packets  proto.att  sample=<value>"; count 0 = never extracted.
# Exit: 0 every attribute seen at least once, 2 some attribute never seen, 1 usage/environment error.
set -u
die() { echo "Error: $*" >&2; exit 1; }
[ $# -ge 2 ] || die "usage: $0 <pcap> proto.att [proto.att ...]  (example: $0 x.pcap http.uri tcp.flags)"
PCAP="$1"; shift
[ -f "$PCAP" ] || die "pcap not found: $PCAP"
PCAP="$(cd "$(dirname "$PCAP")" && pwd)/$(basename "$PCAP")"
REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
export LD_LIBRARY_PATH="${MMT_DPI_DIR:-/opt/mmt/dpi}/lib:${LD_LIBRARY_PATH:-}"
for b in compile_rule mmt_sec_standalone; do
  [ -x "$REPO/$b" ] || die "$REPO/$b not built. Run 'make compile_rule standalone' in $REPO or set MMT_SEC_REPO."
done
WORK="$(mktemp -d /tmp/mmt-probe.XXXXXX)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/rules" "$WORK/out"
{
  echo "<beginning>"
  i=0
  for a in "$@"; do
    case "$a" in *.*) ;; *) die "'$a' is not proto.att (example: http.uri)";; esac
    i=$((i+1))
    echo "<property value=\"COMPUTE\" property_id=\"$((9000+i))\" type_property=\"TEST\" description=\"probe $a\">"
    echo "  <event value=\"COMPUTE\" event_id=\"1\" description=\"probe\" boolean_expression=\"($a == $a)\"/>"
    echo "</property>"
  done
  echo "</beginning>"
} > "$WORK/probe.xml"
( cd "$WORK" && "$REPO/compile_rule" rules/probe.so probe.xml "-Werror" ) > "$WORK/compile.log" 2>&1
if [ ! -f "$WORK/rules/probe.so" ] || grep -qE 'ERROR_SEC|HALT_SEC' "$WORK/compile.log"; then
  echo "Error: probe rule did not compile; an attribute is probably unknown to MMT-DPI. Check names with dpi_lookup.py check." >&2
  grep -E 'ERROR_SEC|HALT_SEC|error' "$WORK/compile.log" | head -5 >&2; exit 1
fi
( cd "$WORK" && "$REPO/mmt_sec_standalone" -t "$PCAP" -f "$WORK/out/" ) > "$WORK/run.log" 2>&1 \
  || { echo "Error: mmt_sec_standalone failed on $PCAP:" >&2; tail -5 "$WORK/run.log" >&2; exit 1; }
missing=0; i=0
for a in "$@"; do
  i=$((i+1)); id=$((9000+i))
  n=$(cat "$WORK"/out/mmt-security*.csv 2>/dev/null | awk -F, -v id="$id" '$5==id' | wc -l)
  sample=$(cat "$WORK"/out/mmt-security*.csv 2>/dev/null | awk -F, -v id="$id" '$5==id' | head -1 \
    | grep -o "\[\"$a\",[^]]*\]" | head -1 | cut -c1-160)
  printf '%6d packets  %-35s sample=%s\n' "$n" "$a" "${sample:-none}"
  [ "$n" -eq 0 ] && missing=1
done
[ "$missing" = 0 ] && exit 0 || { echo "-- some attributes were never extracted from this pcap (count 0)"; exit 2; }
