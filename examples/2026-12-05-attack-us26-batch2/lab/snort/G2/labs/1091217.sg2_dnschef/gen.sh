#!/bin/bash
# One branch per trace (MODE = trace name without .pcap); an unknown mode fails.
set -u
host="$1"; mode="$2"
sleep 4
VIP=$(getent hosts "$host" | awk '{print $1}')
echo "victim=$VIP mode=$mode"
Q() { dig +time=2 +tries=1 @"$VIP" "$@" || true; sleep 0.3; }
case "$mode" in
  attack|benign)   # the victim's resolver is asked for a bank, a login portal and update hosts
    for n in www.examplebank.com login.microsoftonline.com update.microsoft.com intranet.corp.example www.google.com; do Q A $n; Q +noedns A $n; done ;;
  *) echo "Error: mode '$mode' has no branch in gen.sh" >&2; exit 2;;
esac
