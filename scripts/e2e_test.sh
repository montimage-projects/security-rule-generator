#!/usr/bin/env bash
# scripts/e2e_test.sh: run every secrulegen command that works offline and check
# its exit code and output. run, resume, preflight and eval need a model, so they
# get their --help only; tests/ covers them with a scripted model.
set -uo pipefail

sg() { uv run --locked --quiet secrulegen "$@"; }
fail=0
check() { # check <name> <expected exit> <pattern> -- <args...>
  local name=$1 want=$2 pat=$3; shift 4
  local out code
  out=$(sg "$@" 2>&1); code=$?
  if [ "$code" != "$want" ]; then
    echo "FAIL $name: exit $code, want $want"; echo "$out" | tail -5; fail=1
  elif [ -n "$pat" ] && ! grep -Eq -- "$pat" <<<"$out"; then
    echo "FAIL $name: output lacks /$pat/"; echo "$out" | tail -5; fail=1
  else
    echo "ok   $name"
  fi
}

version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
check "--version"       0  "secrulegen $version" -- --version
check "--help"          0  "run,resume,list,doctor,preflight,eval" -- --help
check "list"            0  "mmt-rule-generator" -- list
for cmd in run resume list doctor preflight eval; do
  check "$cmd --help"   0  "usage: secrulegen $cmd" -- "$cmd" --help
done
check "unknown command" 64 "" -- no-such-command

# doctor reports the host's toolchain: exit 0 with everything present, 1 with a
# required item missing (no MMT on a developer laptop), 2 with only optional items
# missing (src/secrulegen/doctor.py). Anything else is a crash.
out=$(sg doctor 2>&1); code=$?
if [ "$code" = 0 ] || [ "$code" = 1 ] || [ "$code" = 2 ]; then echo "ok   doctor (exit $code)"; else echo "FAIL doctor: exit $code"; echo "$out" | tail -5; fail=1; fi

[ "$fail" = 0 ] && echo "e2e: all passed" || echo "e2e: FAILED"
exit "$fail"
