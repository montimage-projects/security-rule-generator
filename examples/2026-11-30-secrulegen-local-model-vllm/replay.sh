#!/usr/bin/env bash
# Independent replay of rule 230 (done by the issue #58 resolver after the live run, not by the
# model). The rule is rules/230.log4shell_jndi_injection.xml, the copy live_run.sh took from the run's
# container. It is compiled with -Werror next to stock rule 77 (the image's mmt-security checkout),
# and both are replayed on the two repo pcaps the run tested on.
# Run from the repository root:
#   docker run --rm -v "$PWD:/repo:ro" --entrypoint bash secrulegen:issue58 \
#     /repo/examples/2026-11-30-secrulegen-local-model-vllm/replay.sh
set -u
EX=/repo/examples/2026-11-30-secrulegen-local-model-vllm
S=/home/agent/mmt-security; T=$(mktemp -d); mkdir -p "$T/rules"
cd "$T" || exit 1
for r in "230 $EX/rules/230.log4shell_jndi_injection.xml" "77 $S/rules/77.log4shell_attack.xml"; do
  set -- $r
  "$S/compile_rule" "$T/rules/$1.so" "$2" -Werror >"$T/c$1.log" 2>&1
  echo "rule $1: compile_rule exit=$? so=$(test -f "$T/rules/$1.so" && echo yes || echo no) warnings_or_errors=$(grep -cE 'warning:|error:|ERROR_SEC|HALT_SEC' "$T/c$1.log")"
done
for f in "$S/check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap" "$S/check/pcap/http_1flow_p30.pcap"; do
  o=$(mktemp -d "$T/out.XXXX")
  "$S/mmt_sec_standalone" -t "$f" -f "$o/" >"$o.log" 2>&1; ec=$?
  n230=$(cat "$o"/mmt-security*.csv 2>/dev/null | awk -F, '$5==230' | wc -l)
  n77=$(cat "$o"/mmt-security*.csv 2>/dev/null | awk -F, '$5==77' | wc -l)
  echo "$(basename "$f"): standalone_exit=$ec rule230_alerts=$n230 rule77_alerts=$n77"
done
