#!/bin/sh
# The victim's resolver lookups: dig with EDNS (default) and without, A queries for the bank names, repeated.
set -e
host="$1"; mode="${2:-attack}"
case "$mode" in attack|benign|lookalike) ;; *) echo "Error: unknown mode $mode" >&2; exit 2;; esac
sleep 3
ip=$(getent hosts "$host" | cut -d' ' -f1)
for i in 1 2 3; do
  for n in bank.example www.bank.example login.bank.example; do dig +tries=1 +time=2 @"$ip" "$n" A; done
  dig +tries=1 +time=2 +noedns @"$ip" www.bank.example A
  sleep 1
done
