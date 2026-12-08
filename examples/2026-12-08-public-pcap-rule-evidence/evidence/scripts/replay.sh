#!/usr/bin/env bash
# Replay every pcap of ../pcaps.tsv through Suricata 7 + ET Open and Snort 3 + the Snort 3 community
# rules, with the generator skills' Docker wrappers (no engine runs on the host).
# Usage: replay.sh PCAP_DEST ET_RULES_DIR SNORT_COMMUNITY_RULES OUT
#   PCAP_DEST              the directory fetch-pcaps.sh filled
#   ET_RULES_DIR           rules/ of https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz
#   SNORT_COMMUNITY_RULES  snort3-community.rules from https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
#   OUT                    per-pcap output: OUT/<id>/suricata (eve.json, fast.log) and OUT/<id>/snort (alert_json.txt)
# ET Open is replayed as shipped (rules disabled upstream stay disabled). HOME_NET is RFC 1918,
# EXTERNAL_NET stays any: with the wrapper's default HOME_NET=any, ET rules that negate server
# groups fail to load ("Complete IP space negated").
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../../.." && pwd)"
tsv="$here/../pcaps.tsv"
pcaps="${1:?usage: replay.sh PCAP_DEST ET_RULES_DIR SNORT_COMMUNITY_RULES OUT}"
et="${2:?ET_RULES_DIR}"; community="${3:?SNORT_COMMUNITY_RULES}"; out="${4:?OUT}"
sur="$repo/skills/suricata-rule-generator/scripts/suricata.sh"
sno="$repo/skills/snort-rule-generator/scripts/snort.sh"
home_net='HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]'
tail -n +2 "$tsv" | while IFS=$'\t' read -r id page url archive file sha packets; do
  case "$archive" in tgz) p="$pcaps/bluekeep-isc/$file" ;; *) p="$pcaps/$id/$file" ;; esac
  bash "$sur" replay --rules "$et" --pcap "$p" --out "$out/$id/suricata" --var "$home_net"
  bash "$sno" replay --rules "$community" --pcap "$p" --out "$out/$id/snort"
  echo "== $id (expected $packets packets)"
  bash "$sur" count --alerts "$out/$id/suricata/eve.json" || true
  bash "$sno" count --alerts "$out/$id/snort/alert_json.txt" || true
done
