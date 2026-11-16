#!/usr/bin/env bash
# Run one Docker lab capture and always tear the lab down.
#
# Usage: run_lab.sh <lab dir> <mode>        e.g. run_lab.sh check/lab/230.ftp_bruteforce attack
#   The lab's docker-compose.yml must follow references/lab-traffic.md:
#   services victim / capture / attacker, capture writes /out/${PCAP}.pcap with
#   `tcpdump --immediate-mode -U`, attacker reads ${MODE}, network internal, no ports.
#
# Steps: isolation check -> build (if any build:) -> up -d -> wait for attacker ->
#        2 s grace (libpcap delivers packets in batches; stopping at once loses them) ->
#        stop capture -> down -v -> verify nothing is left -> print the pcap's packet count.
# Output: <lab dir>/out/<mode>.pcap
# Exit: 0 ok, 1 usage/environment error, 2 lab or capture failure.
set -u
die() { echo "Error: $1" >&2; exit "${2:-1}"; }
case "${1:-}" in -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;; esac
[ $# -eq 2 ] || die "usage: $0 <lab dir> <mode>  (example: $0 check/lab/230.ftp_bruteforce attack)"
LAB="$1"; MODE="$2"
[ -f "$LAB/docker-compose.yml" ] || die "no docker-compose.yml in $LAB. Copy an example from assets/lab-examples/."
command -v docker >/dev/null || die "docker not found. Install Docker or use a Scapy pcap (references/lab-traffic.md)."
cd "$LAB" || die "cannot cd to $LAB"
if grep -nE '^\s*ports:|internal:\s*false' docker-compose.yml; then
  die "the lab publishes ports or uses a non-internal network (lines above). Remove them: labs must be isolated." 2
fi
grep -q -- '--immediate-mode' docker-compose.yml || echo "warning: capture lacks 'tcpdump --immediate-mode'; packets may be lost" >&2
mkdir -p out; rm -f "out/$MODE.pcap"
export PCAP="$MODE" MODE
cleanup() { docker compose down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT
if grep -q '^\s*build:' docker-compose.yml; then
  docker compose build -q || die "docker compose build failed (see above)." 2
fi
docker compose up -d >/tmp/run_lab.$$ 2>&1 || { cat /tmp/run_lab.$$ >&2; rm -f /tmp/run_lab.$$; die "docker compose up failed." 2; }
rm -f /tmp/run_lab.$$
rc="$(docker compose wait attacker 2>&1 | grep -oE '[0-9]+$' | tail -1)"
echo "--- attacker log (last 5 lines)"; docker compose logs --no-log-prefix attacker 2>&1 | tail -5
sleep 2
docker compose stop -t 5 capture >/dev/null 2>&1
cleanup; trap - EXIT
left="$(docker compose ps -a -q 2>/dev/null)"
[ -z "$left" ] || die "containers still present after teardown: $left. Run 'docker compose down -v' in $LAB." 2
[ "${rc:-1}" = 0 ] || die "attacker exited with code ${rc:-unknown}; fix the lab before using its pcap (never fall back silently to a crafted pcap)." 2
[ -s "out/$MODE.pcap" ] || die "out/$MODE.pcap missing or empty." 2
n="$(capinfos -c "out/$MODE.pcap" 2>/dev/null | awk '/Number of packets/{print $NF}')"
[ "${n:-0}" -gt 0 ] || die "out/$MODE.pcap has 0 packets: the capture missed the traffic." 2
echo "PASS lab $MODE: $LAB/out/$MODE.pcap, $n packets, teardown clean"
