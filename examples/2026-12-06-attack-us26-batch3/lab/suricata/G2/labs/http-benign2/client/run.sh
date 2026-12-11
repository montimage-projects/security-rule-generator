#!/bin/bash
# suricata-G2 benign look-alike HTTP generator (curl, real tool). Arg1=server, Arg2=mode.
set -u
HOST="${1:-victim}"; MODE="${2:-benign-lookalike}"
UA_FF="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"
sleep 3
G() { curl -sS --max-time 20 -A "$UA_FF" "$@" -o /dev/null || true; }
case "$MODE" in
  benign-lookalike)
    G "http://$HOST/extra/q3-report.pdf"
    G "http://$HOST/extra/tools.zip"
    G "http://$HOST/extra/hta-faq.html"
    G "http://$HOST/extra/search.html?q=whoami+command+meaning"
    G "http://$HOST/extra/status.json?cmd=status&format=json"
    G --data "user=alice&pass=correct-horse" "http://$HOST/login/"
    G "http://$HOST/extra/report.pdf.html" ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
echo "mode $MODE done"
