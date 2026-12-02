#!/usr/bin/env bash
# Prepare the ET Open baselines (stand-ins for the paper's RS2 / RS5; the dataset omits snort/).
#   et2-default  ET Open for Snort 2.9.0, rules enabled as shipped ("alert" lines)
#   et2-max      the same plus every commented-out "#alert" rule uncommented, in every file,
#                emerging-deleted.rules included (the paper's "max": all commented rules enabled)
#   et-suricata  ET Open for Suricata 7.0.17, enabled rules only
# Rules that Snort 2 refuses to load are disabled one by one and listed in et2/<rs>.disabled.tsv.
# Output: $ATT_EXP/et2/conf/{snort.conf.<rs>,<rs>.rules,classification.config},
#         $ATT_EXP/et2/sidfile.tsv, $ATT_EXP/et/{enabled.rules,sidfile.tsv},
#         $ATT_BUNDLE/evidence/et-open/{ruleset.txt,*.log,*.disabled.tsv,per-file.tsv}
set -euo pipefail
. "$(dirname "$0")/env.sh"
E="$ATT_EXP"; EV="$ATT_BUNDLE/evidence/et-open"; mkdir -p "$E/et2/conf" "$E/et" "$EV" "$E/logs"
U2=https://rules.emergingthreats.net/open/snort-2.9.0/emerging.rules.tar.gz
US=https://rules.emergingthreats.net/open/suricata-7.0.17/emerging.rules.tar.gz
[ -f "$E/et2/emerging.rules.tar.gz" ] || curl -sSL -o "$E/et2/emerging.rules.tar.gz" "$U2"
[ -f "$E/et/emerging.rules.tar.gz" ] || curl -sSL -o "$E/et/emerging.rules.tar.gz" "$US"
for d in et2 et; do rm -rf "$E/$d/x"; mkdir "$E/$d/x"; tar -xzf "$E/$d/emerging.rules.tar.gz" -C "$E/$d/x"; done

# ---- sid -> file map and per-file counts (sid  file  default_enabled)
sidmap() {  # $1 rules dir
  for f in "$1"/*.rules; do b=$(basename "$f" .rules)
    sed -nE 's/^(#)? ?alert .*[(; ]sid: *([0-9]+);.*/\2\t'"$b"'\t\1/p' "$f"
  done | awk -F'\t' -v OFS='\t' '{print $1,$2,($3=="#"?0:1)}'
}
sidmap "$E/et2/x/rules" > "$E/et2/sidfile.tsv"
sidmap "$E/et/x/rules" > "$E/et/sidfile.tsv"
{ printf 'file\tsnort2_enabled\tsnort2_commented\n'
  for f in "$E"/et2/x/rules/*.rules; do printf '%s\t%s\t%s\n' "$(basename "$f")" "$(grep -cE '^alert ' "$f" || true)" "$(grep -cE '^#alert ' "$f" || true)"; done; } > "$EV/per-file.tsv"

# ---- rule files
C="$E/et2/conf"
cat "$E"/et2/x/rules/*.rules | grep -E '^alert ' > "$C/et2-default.rules"
{ cat "$C/et2-default.rules"; cat "$E"/et2/x/rules/*.rules | grep -E '^#alert ' | sed 's/^#//'; } > "$C/et2-max.rules"
cp "$E/et2/x/rules/classification.config" "$C/classification.config"
cat "$E"/et/x/rules/*.rules | grep -E '^alert ' > "$E/et/enabled.rules"

# ---- Snort 2 config: the image's stock snort.conf (Debian 2.9.20) with
#   HOME_NET = RFC 1918 (172.16.0.0/12 already holds the CIC2018 victim net 172.31.0.0/16),
#   EXTERNAL_NET any (ET rules use !$HOME_NET groups; "any" keeps internal->internal traffic visible),
#   checksum_mode none (offloaded checksums in the captures), stream5 max_tcp raised for the floods,
#   no Debian rule includes, no SO rules dir, alert_csv output only.
docker run --rm --network none --entrypoint sh "$SNORT2_IMAGE" -c "grep -vE '^\s*#|^\s*\$' /etc/snort/snort.conf" > "$E/et2/stock.conf"
for rs in et2-default et2-max; do
  sed -E -e 's/^ipvar HOME_NET any$/ipvar HOME_NET [10.0.0.0\/8,172.16.0.0\/12,192.168.0.0\/16]/' \
      -e 's/^config checksum_mode: all/config checksum_mode: none/' \
      -e 's/max_tcp 262144/max_tcp 1048576/' -e 's/max_active_responses 2/max_active_responses 0/' \
      -e 's#iis_unicode_map unicode.map#iis_unicode_map /etc/snort/unicode.map#' \
      -e '/^dynamicdetection /d' -e '/^output /d' -e '/^include /d' "$E/et2/stock.conf" > "$C/snort.conf.$rs"
  cat >> "$C/snort.conf.$rs" <<EOF
include /conf/classification.config
include /etc/snort/reference.config
include /conf/$rs.rules
output alert_csv: alert.csv timestamp,sig_generator,sig_id,proto,src,srcport,dst,dstport
EOF
  grep -q '^ipvar HOME_NET \[10' "$C/snort.conf.$rs" && grep -q 'max_tcp 1048576' "$C/snort.conf.$rs" || { echo "conf edit failed" >&2; exit 1; }
done

# ---- load test (-T); disable rules Snort 2 rejects, one at a time
s2test() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$C:/conf" "$SNORT2_IMAGE" -T -l /tmp -c "/conf/snort.conf.$1" 2>&1; }
for rs in et2-default et2-max; do
  : > "$EV/$rs.disabled.tsv"
  for i in $(seq 1 500); do
    out=$(s2test "$rs") && { echo "$out" | grep -E 'Snort rules read|detection rules|Initialization Complete|Snort successfully validated|Version' > "$EV/$rs.lint.log"; break; }
    # only the fatal ERROR line; WARNING lines also name file(line) (e.g. deprecated "threshold")
    eline=$(echo "$out" | grep -m1 -E "ERROR.*/conf/$rs\.rules\([0-9]+\)" || true)
    ln=$(echo "$eline" | sed -nE "s#.*/conf/$rs\.rules\(([0-9]+)\).*#\1#p")
    if [ -z "$ln" ]; then echo "$out" | tail -20 > "$EV/$rs.lint.log"; echo "FATAL $rs: not a rule-line error" >&2; exit 1; fi
    sid=$(sed -n "${ln}p" "$C/$rs.rules" | sed -nE 's/.*[(; ]sid: *([0-9]+);.*/\1/p')
    why=$(echo "$eline" | sed -E 's/.*\) ?:? ?//' | tr '\t' ' ' | cut -c1-200)
    printf '%s\t%s\n' "$sid" "$why" >> "$EV/$rs.disabled.tsv"
    sed -i "${ln}s/^/#/" "$C/$rs.rules"
  done
done

# ---- Suricata lint of et-suricata
"$ATT_REPO/skills/suricata-rule-generator/scripts/suricata.sh" lint --rules "$E/et/enabled.rules" \
  --var "HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]" --var EXTERNAL_NET=any > "$EV/et-suricata.lint.log" 2>&1 || true

# ---- provenance
v2=$(curl -sSL https://rules.emergingthreats.net/open/snort-2.9.0/version.txt | tr -d '\r\n' || true)
vs=$(curl -sSL https://rules.emergingthreats.net/open/suricata-7.0.17/version.txt | tr -d '\r\n' || true)
lm2=$(curl -sSI "$U2" | sed -nE 's/^last-modified: (.*)\r?$/\1/Ip' | tr -d '\r')
lms=$(curl -sSI "$US" | sed -nE 's/^last-modified: (.*)\r?$/\1/Ip' | tr -d '\r')
n_def=$(grep -cE '^alert ' "$C/et2-default.rules"); n_max=$(grep -cE '^alert ' "$C/et2-max.rules")
n_del=$(grep -cE '^#alert ' "$E/et2/x/rules/emerging-deleted.rules" || true)
cat > "$EV/ruleset.txt" <<EOF
ET Open rulesets used for the baseline re-run (stand-ins for the paper's RS2 / RS5)
Downloaded: $(date -u +%F) on the replay host

Snort 2.9 ruleset
  URL:            $U2
  sha256:         $(sha256sum "$E/et2/emerging.rules.tar.gz" | cut -d' ' -f1)
  version.txt:    $v2      Last-Modified: $lm2
  files:          $(ls "$E"/et2/x/rules/*.rules | wc -l) *.rules (per-file.tsv)
  et2-default:    $(grep -cE '^alert ' "$E/et2/conf/et2-default.rules") rules loaded, $(wc -l < "$EV/et2-default.disabled.tsv") disabled as unloadable (enabled "alert" lines as shipped)
  et2-max:        $n_max rules loaded, $(wc -l < "$EV/et2-max.disabled.tsv") disabled as unloadable (every "#alert" uncommented, all files;
                  $n_del of them come from emerging-deleted.rules, so without that file et2-max would hold $((n_max - n_del)))
  Paper (Apr 2026): RS2 ET Open 36,658 active rules, RS5 ET Open max 64,762.
  Engine:         Snort 2.9.20 (Ubuntu 24.04 package 2.9.20-0+deb11u1ubuntu1, image $SNORT2_IMAGE), -k none -y -U
  Config:         stock Debian snort.conf: stream5 (max_tcp 1048576), frag3, http_inspect, smtp, ftp_telnet, ssh,
                  ssl, dcerpc2, dns, sip, imap, pop, modbus, dnp3, sensitive_data; no SO rules, no Debian rules
                  HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] EXTERNAL_NET=any

Suricata 7.0.17 ruleset (secondary baseline et-suricata)
  URL:            $US
  sha256:         $(sha256sum "$E/et/emerging.rules.tar.gz" | cut -d' ' -f1)
  version.txt:    $vs      Last-Modified: $lms
  enabled:        $(wc -l < "$E/et/enabled.rules") rules ("alert" lines as shipped); load result in et-suricata.lint.log
  Vars:           HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] EXTERNAL_NET=any
EOF
cat "$EV/ruleset.txt"
