#!/usr/bin/env bash
# Compile the bundle's MMT XML rules into $KIT_EXP/mmt-run/rules/*.so with the
# (read-only) mmt-security build in $MMT_SEC. Only these rules are loaded by
# mmt_sec_standalone, which reads ./rules from its working directory.
set -euo pipefail
. "$(dirname "$0")/env.sh"
d="$KIT_EXP/mmt-run/rules"; mkdir -p "$d"; rm -f "$d"/*.so
w="$(mktemp -d)"; cd "$w"      # compile_rule writes temp files in its cwd
for x in "$KIT_BUNDLE"/mmt-rules/*.xml; do
  b="$(basename "$x" .xml)"; log="$KIT_EXP/logs/compile-$b.log"
  LD_LIBRARY_PATH="$MMT_DPI_LIB" "$MMT_SEC/compile_rule" "$d/$b.so" "$x" "-Werror" > "$log" 2>&1
  # compile_rule exits 0 even when gcc fails: judge by the .so and the log
  if [ -f "$d/$b.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$log"; then echo "OK $b"
  else echo "FAIL $b"; tail -5 "$log"; exit 1; fi
done
rm -rf "$w"
ls "$d"
