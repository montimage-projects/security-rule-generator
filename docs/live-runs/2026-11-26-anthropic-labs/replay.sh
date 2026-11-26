#!/usr/bin/env bash
# Independent replay of rule 230 on the four lab pcaps of the #57 run (not done by the model).
# Run from the repository root:
#   docker run --rm -v "$PWD/docs/live-runs/2026-11-26-anthropic-labs:/ck:ro" \
#     --entrypoint bash secrulegen:issue57 /ck/replay.sh
set -u
S=/home/agent/mmt-security; T=$(mktemp -d); mkdir -p "$T/rules"
cd "$T" && "$S/compile_rule" "$T/rules/230.so" /ck/rules/230.ftp_password_guessing.xml -Werror >"$T/c.log" 2>&1
echo "compile_rule exit=$? so=$(test -f "$T/rules/230.so" && echo yes || echo no) warnings_or_errors=$(grep -cE 'warning:|error:|ERROR_SEC|HALT_SEC' "$T/c.log")"
for p in attack attack-session benign benign-typo; do
  f=/ck/lab/out/$p.pcap; o="$T/out-$p"; mkdir -p "$o"
  (cd "$T" && "$S/mmt_sec_standalone" -t "$f" -f "$o/" >"$T/$p.log" 2>&1); ec=$?
  n=$(cat "$o"/mmt-security*.csv 2>/dev/null | awk -F, '$5==230' | wc -l)
  echo "$p.pcap sha256=$(sha256sum "$f" | cut -c1-12) standalone_exit=$ec rule230_alerts=$n"
done
