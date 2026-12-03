#!/usr/bin/env bash
# Prepare the 2026 baseline rulesets for the like-for-like re-run on Thursday (issue #90).
#   et-suricata      ET Open for Suricata 7.0.17, rules enabled as shipped ("alert" lines)
#   et-snort3        ET Open for Snort 2.9.0, enabled rules, converted to Snort 3 with snort2lua
#                    (ET publishes no Snort 3 ruleset); rules Snort 3 still rejects are disabled
#   community-snort3 Snort 3 community ruleset (snort3-community.rules), enabled rules as shipped
#   et-snort2        ET Open for Snort 2.9.0 on Snort 2.9.20 (closest engine to Asad's Snort 2.9.7;
#                    supplementary, the Snort 2 image comes from the US26 bundle)
# Vars everywhere: HOME_NET=$CIC_HOME_NET, EXTERNAL_NET=!$HOME_NET, *_SERVERS=$HOME_NET.
# Output: $CIC_EXP/rs/<ruleset>/{rules.rules,sidmsg.tsv}, $CIC_EXP/et2/conf/*,
#         $CIC_BUNDLE/evidence/rulesets/{ruleset.txt,*.disabled.tsv,*.lint.log}
set -euo pipefail
. "$(dirname "$0")/env.sh"
E="$CIC_EXP"; EV="$CIC_BUNDLE/evidence/rulesets"; RS="$E/rs"; H="$CIC_HOME_NET"
mkdir -p "$RS"/{dl,et-suricata,et-snort3,community-snort3,et-snort2} "$EV" "$E/logs" "$E/et2/conf"
S3IMG=snort-rule-generator/snort:3.7.3.0
USU=https://rules.emergingthreats.net/open/suricata-7.0.17/emerging.rules.tar.gz
U29=https://rules.emergingthreats.net/open/snort-2.9.0/emerging.rules.tar.gz
UCO=https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
dl() { [ -s "$RS/dl/$2" ] || { curl -sSL --retry 3 -o "$RS/dl/$2" "$1"; date -u +%FT%TZ > "$RS/dl/$2.date"; }; }
dl "$USU" et-suricata-7.0.17.tar.gz; dl "$U29" et-snort-2.9.0.tar.gz; dl "$UCO" snort3-community-rules.tar.gz
for d in et-suricata-7.0.17 et-snort-2.9.0 snort3-community-rules; do
  rm -rf "$RS/dl/$d"; mkdir "$RS/dl/$d"; tar -xzf "$RS/dl/$d.tar.gz" -C "$RS/dl/$d"; done

# sidmsg: sid <tab> msg <tab> source file  (from every rule line, enabled or not)
sidmsg() { python3 -I - "$@" <<'PY'
import re, sys, os
for p in sys.argv[1:]:
    b = os.path.basename(p).rsplit(".", 1)[0]
    for line in open(p, errors="replace"):
        if not re.match(r"^\s*#?\s*(alert|drop|reject|pass)\s", line):
            continue
        s = re.search(r"[(; ]sid\s*:\s*(\d+)\s*;", line); m = re.search(r'msg\s*:\s*"((?:[^"\\]|\\.)*)"', line)
        if s:
            print(f"{s.group(1)}\t{(m.group(1) if m else '').replace(chr(9), ' ')}\t{b}")
PY
}

# ---- et-suricata
cat "$RS"/dl/et-suricata-7.0.17/rules/*.rules | grep -E '^alert ' > "$RS/et-suricata/rules.rules"
sidmsg "$RS"/dl/et-suricata-7.0.17/rules/*.rules > "$RS/et-suricata/sidmsg.tsv"
"$CIC_REPO/skills/suricata-rule-generator/scripts/suricata.sh" lint --rules "$RS/et-suricata/rules.rules" \
  --var "HOME_NET=[$H]" --var 'EXTERNAL_NET=!$HOME_NET' --log "$EV/et-suricata.lint.log" > "$EV/et-suricata.lint.txt" 2>&1 || true

# ---- community-snort3 (enabled lines as shipped)
grep -E '^alert ' "$RS/dl/snort3-community-rules/snort3-community-rules/snort3-community.rules" > "$RS/community-snort3/rules.rules"
sidmsg "$RS/dl/snort3-community-rules/snort3-community-rules/snort3-community.rules" > "$RS/community-snort3/sidmsg.tsv"

# ---- et-snort3 (snort2lua conversion of the enabled ET Open 2.9 rules)
cat "$RS"/dl/et-snort-2.9.0/rules/*.rules | grep -E '^alert ' > "$RS/et-snort3/et29-enabled.rules"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$RS/et-snort3:/w" --entrypoint snort2lua "$S3IMG" \
  -c /w/et29-enabled.rules -r /w/rules.rules -e /w/snort2lua.err -o /w/snort2lua.lua -q > "$RS/et-snort3/snort2lua.out" 2>&1 || true
sidmsg "$RS"/dl/et-snort-2.9.0/rules/*.rules > "$RS/et-snort3/sidmsg.tsv"
# snort2lua moves every "threshold:" option out of the rules into event_filter entries of its config output;
# keep those tables (event_filter, suppress, rate_filter) in filters.lua, which run_one.sh loads for et-snort3.
python3 -I - "$RS/et-snort3/snort2lua.lua" "$RS/et-snort3/filters.lua" <<'PY'
import re, sys
src = open(sys.argv[1]).read(); out = []
for name in ("event_filter", "suppress", "rate_filter"):
    m = re.search(r"^%s\s*=\s*\{" % name, src, re.M)
    if not m:
        continue
    i, depth = m.end() - 1, 0
    for j in range(i, len(src)):
        depth += {"{": 1, "}": -1}.get(src[j], 0)
        if depth == 0:
            out.append(src[m.start():j + 1]); break
open(sys.argv[2], "w").write(chr(10).join(out) + chr(10))
print(" ".join(f"{n}:{src.count(n)}" for n in ("event_filter", "suppress", "rate_filter")))
PY
cp "$RS/et-snort3/sidmsg.tsv" "$RS/et-snort2/sidmsg.tsv"

# Snort 3 load test with the harness vars; comment out every rule line Snort 3 rejects, repeat.
. "$(dirname "$0")/snort3_vars.sh"
s3test() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$1:/in/rules.rules:ro" "$S3IMG" \
             -c /etc/snort/snort.lua -R /in/rules.rules --lua "$SNORT_VARS_LUA" -T 2>&1; }
for rs in et-snort3 community-snort3; do
  f="$RS/$rs/rules.rules"; : > "$EV/$rs.disabled.tsv"
  for i in $(seq 1 20); do
    out=$(s3test "$f") && { echo "$out" | grep -E 'text rules|option chains|Snort successfully validated|Version' > "$EV/$rs.lint.log"; break; }
    lines=$(echo "$out" | sed -nE 's#^ERROR: /in/rules\.rules:([0-9]+) .*#\1#p' | sort -un)
    [ -n "$lines" ] || { echo "$out" | tail -20 > "$EV/$rs.lint.log"; echo "FATAL $rs: not a rule-line error" >&2; exit 1; }
    for ln in $lines; do
      sid=$(sed -n "${ln}p" "$f" | sed -nE 's/.*[(; ]sid: *([0-9]+);.*/\1/p')
      why=$(echo "$out" | grep -m1 -E "^ERROR: /in/rules\.rules:$ln " | sed -E 's/^ERROR: [^ ]+ //' | tr '\t' ' ' | cut -c1-200)
      printf '%s\t%s\n' "$sid" "$why" >> "$EV/$rs.disabled.tsv"
      sed -i "${ln}s/^/# /" "$f"
    done
  done
done

# ---- et-snort2: Snort 2.9.20 with the stock Debian snort.conf (as in the US26 harness)
C="$E/et2/conf"
cp "$RS/et-snort3/et29-enabled.rules" "$C/et-snort2.rules"
cp "$RS/dl/et-snort-2.9.0/rules/classification.config" "$C/classification.config"
docker run --rm --network none --entrypoint sh "$SNORT2_IMAGE" -c "grep -vE '^\s*#|^\s*\$' /etc/snort/snort.conf" > "$E/et2/stock.conf"
Hs=$(echo "$H" | sed 's#/#\\/#g')
sed -E -e "s/^ipvar HOME_NET any$/ipvar HOME_NET [$Hs]/" -e 's/^ipvar EXTERNAL_NET any$/ipvar EXTERNAL_NET !$HOME_NET/' \
    -e 's/^config checksum_mode: all/config checksum_mode: none/' \
    -e 's/max_tcp 262144/max_tcp 1048576/' -e 's/max_active_responses 2/max_active_responses 0/' \
    -e 's#iis_unicode_map unicode.map#iis_unicode_map /etc/snort/unicode.map#' \
    -e '/^dynamicdetection /d' -e '/^output /d' -e '/^include /d' "$E/et2/stock.conf" > "$C/snort.conf.et-snort2"
cat >> "$C/snort.conf.et-snort2" <<EOF
include /conf/classification.config
include /etc/snort/reference.config
include /conf/et-snort2.rules
output alert_csv: alert.csv timestamp,sig_generator,sig_id,proto,src,srcport,dst,dstport
EOF
grep -q "^ipvar HOME_NET \[$H\]" "$C/snort.conf.et-snort2" && grep -q '^ipvar EXTERNAL_NET !\$HOME_NET' "$C/snort.conf.et-snort2" \
  || { echo "snort2 conf edit failed" >&2; exit 1; }
s2test() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$C:/conf" "$SNORT2_IMAGE" -T -l /tmp -c /conf/snort.conf.et-snort2 2>&1; }
: > "$EV/et-snort2.disabled.tsv"
for i in $(seq 1 300); do
  out=$(s2test) && { echo "$out" | grep -E 'Snort rules read|detection rules|Snort successfully validated|Version' > "$EV/et-snort2.lint.log"; break; }
  eline=$(echo "$out" | grep -m1 -E "ERROR.*/conf/et-snort2\.rules\([0-9]+\)" || true)
  ln=$(echo "$eline" | sed -nE "s#.*/conf/et-snort2\.rules\(([0-9]+)\).*#\1#p")
  [ -n "$ln" ] || { echo "$out" | tail -20 > "$EV/et-snort2.lint.log"; echo "FATAL et-snort2: not a rule-line error" >&2; exit 1; }
  sid=$(sed -n "${ln}p" "$C/et-snort2.rules" | sed -nE 's/.*[(; ]sid: *([0-9]+);.*/\1/p')
  printf '%s\t%s\n' "$sid" "$(echo "$eline" | sed -E 's/.*\) ?:? ?//' | tr '\t' ' ' | cut -c1-200)" >> "$EV/et-snort2.disabled.tsv"
  sed -i "${ln}s/^/#/" "$C/et-snort2.rules"
done

# ---- provenance
ver() { curl -sSL "$(dirname "$1")/version.txt" 2>/dev/null | tr -d '\r\n' || true; }
lm() { curl -sSI "$1" | sed -nE 's/^last-modified: (.*)\r?$/\1/Ip' | tr -d '\r' || true; }
n() { grep -cE '^alert ' "$1" || true; }
cat > "$EV/ruleset.txt" <<EOF
Baseline rulesets for the CIC-IDS2017 Thursday re-run (issue #90). Replay host: $(hostname), $(uname -sm)
Vars (all baselines): HOME_NET=[$H] EXTERNAL_NET=!\$HOME_NET, every *_SERVERS = HOME_NET.
  172.16.0.1 (firewall inside address; NATed attacker traffic to 192.168.10.50) is therefore EXTERNAL.

et-suricata: ET Open for Suricata 7.0.17 (Suricata 7.0.17, jasonish/suricata pinned digest)
  URL $USU
  downloaded $(cat "$RS/dl/et-suricata-7.0.17.tar.gz.date")   sha256 $(sha256sum "$RS/dl/et-suricata-7.0.17.tar.gz" | cut -d' ' -f1)
  version.txt $(ver "$USU")   Last-Modified $(lm "$USU")
  enabled rules: $(n "$RS/et-suricata/rules.rules")   load: $(grep -oE '[0-9]+ rules successfully loaded, [0-9]+ rules failed' "$EV/et-suricata.lint.log" | head -1)

et-snort3: ET Open for Snort 2.9.0, enabled rules, converted with snort2lua (Snort 3.7.3.0 image)
  URL $U29
  downloaded $(cat "$RS/dl/et-snort-2.9.0.tar.gz.date")   sha256 $(sha256sum "$RS/dl/et-snort-2.9.0.tar.gz" | cut -d' ' -f1)
  version.txt $(ver "$U29")   Last-Modified $(lm "$U29")
  enabled 2.9 rules: $(n "$RS/et-snort3/et29-enabled.rules")   after snort2lua and the Snort 3 load test: $(n "$RS/et-snort3/rules.rules") loaded ($(wc -l < "$EV/et-snort3.disabled.tsv") disabled by the load test, et-snort3.disabled.tsv)
  snort2lua output: $(tr '\n' ' ' < "$RS/et-snort3/snort2lua.out" | cut -c1-200)
  thresholds: snort2lua moved $(grep -c 'threshold:' "$RS/et-snort3/et29-enabled.rules") "threshold:" options into $(grep -c "sid = " "$RS/et-snort3/filters.lua") event_filter entries; run_one.sh loads them (filters.lua)

community-snort3: Snort 3 community ruleset (Snort 3.7.3.0)
  URL $UCO
  downloaded $(cat "$RS/dl/snort3-community-rules.tar.gz.date")   sha256 $(sha256sum "$RS/dl/snort3-community-rules.tar.gz" | cut -d' ' -f1)
  rule lines in file: $(grep -cE '^#? ?alert ' "$RS/dl/snort3-community-rules/snort3-community-rules/snort3-community.rules")   enabled as shipped and loaded: $(n "$RS/community-snort3/rules.rules")   disabled by load test: $(wc -l < "$EV/community-snort3.disabled.tsv")

et-snort2 (supplementary): the same ET Open 2.9.0 enabled rules on Snort 2.9.20 ($SNORT2_IMAGE), stock Debian snort.conf
  (stream5 max_tcp 1048576, frag3, http_inspect, ...; checksum_mode none; no SO rules), -k none -y -U
  loaded rules: $(n "$C/et-snort2.rules")   disabled as unloadable: $(wc -l < "$EV/et-snort2.disabled.tsv")
EOF
cat "$EV/ruleset.txt"
