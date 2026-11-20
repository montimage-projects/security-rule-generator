#!/usr/bin/env bash
# Extract unique observed flow keys (src-dst-sport-dport-proto) from a pcap
# via tcpdump. Protos other than TCP(6)/UDP(17) are normalized to proto 0,
# matching CICFlowMeter's convention for unflowed packets (labels.tsv).
# GRE lines yield the outer tuple (proto 0) and the inner 5-tuple.
# Usage: mk_tuples.sh <name> <pcap>
set -u
F="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/full"
name="$1"; p="$2"
tcpdump -nn -t -r "$p" 2>/dev/null | awk '
function ep(e,   n, a, ip, pt) {
  sub(/:$/, "", e)
  n = split(e, a, ".")
  if (n > 4 && a[n] ~ /^[0-9]+$/) { pt = a[n]; sub(/\.[0-9]+$/, "", e); return e " " pt }
  return e " 0"
}
/^IP6? / {
  line = $0
  if (line ~ / GRE/) {
    # outer flow: proto 0, no ports (CICFlowMeter convention)
    s = $2; d = $4; sub(/:$/, "", d)
    print s "-" d "-0-0-0"
    # inner flow: reparse the section after "GRE..., :"
    if (sub(/^([^:]*: ){2}/, "", line)) {
      ns = split(line, f, " ")
      if (ns >= 4 && f[1] ~ /^IP6?$/) {
        proto = (line ~ /Flags \[/) ? 6 : ((line ~ / UDP/) ? 17 : 0)
        if (proto == 6 || proto == 17) {
          split(ep(f[2]), S, " "); split(ep(f[4]), D, " ")
          print S[1] "-" D[1] "-" S[2] "-" D[2] "-" proto
        }
      }
    }
    next
  }
  proto = (line ~ /Flags \[/) ? 6 : ((line ~ / UDP/) ? 17 : 0)
  s = $2; d = $4; sub(/:$/, "", d)
  split(ep(s), S, " "); split(ep(d), D, " ")
  if (proto == 0 && S[2] != 0 && D[2] != 0) proto = 17  # UDP app decode (DNS/NTP)
  if (proto == 6 || proto == 17) {
    print S[1] "-" D[1] "-" S[2] "-" D[2] "-" proto
  } else {
    print S[1] "-" D[1] "-0-0-0"
  }
}' | awk '!seen[$0]++' > "$F/tuples/$name.tuples"
wc -l < "$F/tuples/$name.tuples" | xargs echo "tuples $name:"
