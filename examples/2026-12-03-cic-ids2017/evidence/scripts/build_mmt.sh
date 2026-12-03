#!/usr/bin/env bash
# Compile the bundle's MMT XML rules (mmt-rules/*.xml) into $CIC_EXP/mmt-run/rules/*.so with the
# read-only mmt-security 1.2.20 build in $MMT_SEC. mmt_sec_standalone loads ./rules/*.so from its
# working directory ($CIC_EXP/mmt-run), so only these rules run.
set -euo pipefail
. "$(dirname "$0")/env.sh"
d="$CIC_EXP/mmt-run/rules"; mkdir -p "$d" "$CIC_EXP/logs"; rm -f "$d"/*.so
ls "$CIC_BUNDLE"/mmt-rules/*.xml > /dev/null || { echo "no $CIC_BUNDLE/mmt-rules/*.xml" >&2; exit 1; }
w="$(mktemp -d)"; cd "$w"      # compile_rule writes temp files in its cwd
for x in "$CIC_BUNDLE"/mmt-rules/*.xml; do
  b="$(basename "$x" .xml)"; log="$CIC_EXP/logs/compile-$b.log"
  LD_LIBRARY_PATH="$MMT_DPI_LIB" "$MMT_SEC/compile_rule" "$d/$b.so" "$x" "-Werror" > "$log" 2>&1 || true
  # compile_rule exits 0 even when gcc fails: judge by the .so and the log
  if [ -f "$d/$b.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$log"; then echo "OK $b"
  else echo "FAIL $b"; tail -5 "$log"; exit 1; fi
done
rm -rf "$w"
( cd "$CIC_EXP/mmt-run" && LD_LIBRARY_PATH="$MMT_DPI_LIB" "$MMT_SEC/mmt_sec_standalone" -l 2>&1 | grep -E '^\s*[0-9]+ - |rule' | head -60 ) || true
ls "$d"
