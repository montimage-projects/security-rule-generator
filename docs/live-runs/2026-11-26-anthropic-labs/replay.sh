#!/usr/bin/env bash
# Independent replay of rule 230 on the four lab pcaps of the #57 run (not done by the model).
# The rule is this record's rules/; the pcaps are in the example bundle
# examples/2026-11-26-secrulegen-ftp-password-guessing/lab/230.ftp_bruteforce/out/. Run from the repository root:
#   docker run --rm -v "$PWD:/repo:ro" --entrypoint bash secrulegen:issue57 \
#     /repo/docs/live-runs/2026-11-26-anthropic-labs/replay.sh
set -u
S=/home/agent/mmt-security; T=$(mktemp -d); mkdir -p "$T/rules"
RULE=/repo/docs/live-runs/2026-11-26-anthropic-labs/rules/230.ftp_password_guessing.xml
PCAPS=/repo/examples/2026-11-26-secrulegen-ftp-password-guessing/lab/230.ftp_bruteforce/out
cd "$T" && "$S/compile_rule" "$T/rules/230.so" "$RULE" -Werror >"$T/c.log" 2>&1
echo "compile_rule exit=$? so=$(test -f "$T/rules/230.so" && echo yes || echo no) warnings_or_errors=$(grep -cE 'warning:|error:|ERROR_SEC|HALT_SEC' "$T/c.log")"
for p in attack attack-session benign benign-typo; do
  f=$PCAPS/$p.pcap; o="$T/out-$p"; mkdir -p "$o"
  (cd "$T" && "$S/mmt_sec_standalone" -t "$f" -f "$o/" >"$T/$p.log" 2>&1); ec=$?
  n=$(cat "$o"/mmt-security*.csv 2>/dev/null | awk -F, '$5==230' | wc -l)
  echo "$p.pcap sha256=$(sha256sum "$f" | cut -c1-12) standalone_exit=$ec rule230_alerts=$n"
done
