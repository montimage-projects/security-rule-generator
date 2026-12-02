#!/usr/bin/env bash
# Compile the bundle's MMT XML rules (mmt-rules/*.xml) into $ATT_EXP/mmt-run/rules/*.so with the
# read-only mmt-security 1.2.20 build in $MMT_SEC. Only these rules are loaded by
# mmt_sec_standalone, which reads ./rules from its working directory ($ATT_EXP/mmt-run).
set -euo pipefail
. "$(dirname "$0")/env.sh"
d="$ATT_EXP/mmt-run/rules"; mkdir -p "$d" "$ATT_EXP/logs"; rm -f "$d"/*.so
ls "$ATT_BUNDLE"/mmt-rules/*.xml > /dev/null || { echo "no $ATT_BUNDLE/mmt-rules/*.xml" >&2; exit 1; }
w="$(mktemp -d)"; cd "$w"      # compile_rule writes temp files in its cwd
for x in "$ATT_BUNDLE"/mmt-rules/*.xml; do
  b="$(basename "$x" .xml)"; log="$ATT_EXP/logs/compile-$b.log"
  LD_LIBRARY_PATH="$MMT_DPI_LIB" "$MMT_SEC/compile_rule" "$d/$b.so" "$x" "-Werror" > "$log" 2>&1
  # compile_rule exits 0 even when gcc fails: judge by the .so and the log
  if [ -f "$d/$b.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$log"; then echo "OK $b"
  else echo "FAIL $b"; tail -5 "$log"; exit 1; fi
done
rm -rf "$w"
ls "$d"
