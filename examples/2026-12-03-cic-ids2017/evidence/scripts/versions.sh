#!/usr/bin/env bash
# Write evidence/versions.md: engines, rulesets, dataset checksums, harness host. Run on the replay host
# after et_prep.sh and the replays (it reads evidence/rulesets/ruleset.txt and out/*/thursday/status).
set -uo pipefail
. "$(dirname "$0")/env.sh"
EV="$CIC_BUNDLE/evidence"; SK="$CIC_REPO/skills"; D="$CIC_DATA"
o="$EV/versions.md"
s3=$("$SK/snort-rule-generator/scripts/snort.sh" info 2>&1 | tail -1)
su=$("$SK/suricata-rule-generator/scripts/suricata.sh" info 2>&1 | tail -1)
s2=$(docker run --rm --network none "$SNORT2_IMAGE" -V 2>&1 | grep -m1 -oE 'Version [0-9.]+ GRE \(Build [0-9]+\)')
s2id=$(docker image inspect -f '{{.Id}}' "$SNORT2_IMAGE" | cut -c8-19)
mmt=$(cd /tmp && LD_LIBRARY_PATH="$MMT_DPI_LIB" "$MMT_SEC/mmt_sec_standalone" -h 2>&1 | grep -m1 'MMT-Security version')
mmtgit=$(git -C "$MMT_SEC" log --oneline -1 2>/dev/null); mmttag=$(git -C "$MMT_SEC" describe --tags 2>/dev/null)
dpi=$(readlink "$MMT_DPI_LIB/libmmt_core.so")
{
echo "# Versions and checksums (CIC-IDS2017 Thursday, issue #90)"
echo
echo "Generated $(date -u +%FT%TZ) on the replay host by evidence/scripts/versions.sh."
echo
echo "## Harness host"
echo
echo "- $(hostname), $(uname -srm), $(nproc) cores, $(free -g | awk '/Mem:/{print $2}') GB RAM"
echo "- $(docker --version), $(python3 --version), $(tcpdump --version 2>&1 | head -1), $(capinfos -v 2>&1 | head -1)"
echo "- Nothing ran on macOS: the Mac only edited files and ran ssh/rsync."
echo
echo "## Engines"
echo
echo "| Engine | Version | How it was run |"
echo "|---|---|---|"
echo "| Snort 3 | \`$s3\` | skills/snort-rule-generator/scripts/snort.sh replay, via the copy .snort-cic.sh that adds \`-y -U\` (UTC timestamps with the year) and the HOME_NET/EXTERNAL_NET override (snort3_vars.sh) |"
echo "| Suricata 7 | \`$su\` | skills/suricata-rule-generator/scripts/suricata.sh replay --var HOME_NET=[$CIC_HOME_NET] --var EXTERNAL_NET=!\$HOME_NET |"
echo "| Snort 2 (supplementary) | $s2, image $SNORT2_IMAGE ($s2id) | stock Debian snort.conf adapted by et_prep.sh, \`-k none -y -U\` |"
echo "| MMT-Security | \`$mmt\`; git $mmtgit, tag $mmttag | \`mmt_sec_standalone -t <pcap> -f <outdir>/\` with LD_LIBRARY_PATH=$MMT_DPI_LIB |"
echo "| MMT-DPI | $dpi (from $MMT_DPI_LIB) | the task note said \`mmt_sec_standalone -h\` prints DPI 1.10.1; on this host it prints the version above, and the libraries are $dpi |"
echo
echo "## Dataset checksums"
echo
echo "| File | md5 | sha256 | Reference |"
echo "|---|---|---|---|"
pm=$(md5sum "$CIC_PCAP" | cut -d' ' -f1); ps=$(sha256sum "$CIC_PCAP" | cut -d' ' -f1)
echo "| pcap/Thursday-WorkingHours.pcap ($(stat -c %s "$CIC_PCAP") bytes) | $pm | $ps | CIC .md5: $(cut -d' ' -f1 "$D/pcap/Thursday-WorkingHours.md5") ($([ "$pm" = "$(cut -d' ' -f1 "$D/pcap/Thursday-WorkingHours.md5")" ] && echo match || echo MISMATCH)); sha256 agreed by four public mirrors: 38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01 ($([ "$ps" = 38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01 ] && echo match || echo MISMATCH)) |"
zm=$(md5sum "$D/GeneratedLabelledFlows.zip" | cut -d' ' -f1)
echo "| GeneratedLabelledFlows.zip | $zm | $(sha256sum "$D/GeneratedLabelledFlows.zip" | cut -d' ' -f1) | CIC .md5: $(cut -d' ' -f1 "$D/GeneratedLabelledFlows.md5") ($([ "$zm" = "$(cut -d' ' -f1 "$D/GeneratedLabelledFlows.md5")" ] && echo match || echo MISMATCH)) |"
echo "| CICIDS2017_improved.zip (CNS2022) | $(md5sum "$CIC_CNS" | cut -d' ' -f1) | $(sha256sum "$CIC_CNS" | cut -d' ' -f1) | no published checksum; thursday.csv inside: $(unzip -p "$CIC_CNS" thursday.csv | sha256sum | cut -d' ' -f1) |"
echo
echo "Both CIC files were downloaded through the official CIC form (cicresearch.ca download.php), not from mirrors."
echo "pcap: $(capinfos -c -a -e "$CIC_PCAP" 2>/dev/null | sed -n 's/^\(Number of packets\|First packet time\|Last packet time\): *//p' | tr '\n' ';' ) (UTC). Every replay must report 9,322,025 packets (score.py packets_ok)."
echo
echo "## Rulesets (baselines)"
echo
echo '~~~'
cat "$EV/rulesets/ruleset.txt"
echo '~~~'
echo
ein=$(grep -cE '^alert ' "$CIC_EXP/rs/et-snort3/et29-enabled.rules"); eld=$(grep -cE '^alert ' "$CIC_EXP/rs/et-snort3/rules.rules")
edis=$(wc -l < "$EV/rulesets/et-snort3.disabled.tsv"); econv=$((eld + edis))
echo "snort2lua conversion (et-snort3): $ein enabled ET 2.9 rules in; snort2lua converted $econv and commented out $((ein - econv)) it could not convert; the Snort 3 load test rejected $edis more; $eld loaded."
echo
echo "## Replays"
echo
echo "| Ruleset | rc | packets | seconds | vars | started (UTC) | rule files (sha256 in runs/<rs>/rules.sha256) |"
echo "|---|---|---|---|---|---|---|"
for s in "$CIC_EXP"/out/*/thursday/status; do r=$(basename "$(dirname "$(dirname "$s")")")
  case "$r" in oracle-*|null) continue;; esac
  g() { tr '\t' '\n' < "$s" | sed -n "s/^$1=//p" | tail -1; }
  nr=$([ -f "$(dirname "$s")/rules.sha256" ] && wc -l < "$(dirname "$s")/rules.sha256" || echo "")
  v=$(g vars); [ -n "$v" ] || v="HOME_NET=$CIC_HOME_NET,EXTERNAL_NET=!HOME_NET (default)"
  echo "| $r | $(g rc) | $(g analyzed) | $(g seconds) | $v | $(g started) | $nr |"
done
} > "$o"
cat "$o"
