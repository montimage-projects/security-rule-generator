#!/usr/bin/env bash
# Replay every eval pcap through Snort 3, Suricata 7 and mmt-security; collect per-rule alert counts.
set -u
E="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23"
SK="$HOME/workspace/montimage-projects/security-rule-generator-tii/skills"
SEC="$HOME/workspace/montimage/mmt-security-tii"
SLICES="$E/eval/slices"
OUT="$E/eval/out"
export LD_LIBRARY_PATH="$HOME/mmt-latest/dpi/lib"
mkdir -p "$OUT/snort" "$OUT/suricata" "$OUT/mmt" "$E/eval/mmt-run/rules"
cp -f "$E"/eval/mmt-rules/*.so "$E/eval/mmt-run/rules/" 2>/dev/null

run_one() {
  local p="$1" name
  name="$(basename "$p" .pcap)"
  # --- snort ---
  rm -rf "$OUT/snort/$name"; "$SK/snort-rule-generator/scripts/snort.sh" replay --rules "$E/rules" --pcap "$p" --out "$OUT/snort/$name" > "$OUT/snort/$name.log" 2>&1
  # --- suricata ---
  rm -rf "$OUT/suricata/$name"; "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$E/rules-suricata" --pcap "$p" --out "$OUT/suricata/$name" > "$OUT/suricata/$name.log" 2>&1
  # --- mmt ---
  rm -rf "$OUT/mmt/$name"; mkdir -p "$OUT/mmt/$name"
  ( cd "$E/eval/mmt-run" && timeout 600 "$SEC/mmt_sec_standalone" -t "$p" -f "$OUT/mmt/$name/" ) > "$OUT/mmt/$name.log" 2>&1
}

for p in "$SLICES"/*.pcap; do
  echo "[$(date +%H:%M:%S)] $(basename "$p")"
  run_one "$p"
done
echo "DONE $(date +%H:%M:%S)"
