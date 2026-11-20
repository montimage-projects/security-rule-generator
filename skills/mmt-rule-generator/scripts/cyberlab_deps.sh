#!/usr/bin/env bash
# cyberlab_deps.sh — locate or lease the cyberlab dependency for this skill.
#
# Lab traffic comes from the cyberlab skill (`github:montimage-projects/cyberlab:skills/cyberlab`).
# The canonical path is `asm deps` (discover/acquire/release). Older asm installs
# (e.g. 2.7.0) have no `deps` subcommand — `asm deps` answers `Unknown command:
# "deps"` — so every use is gated on a capability probe (`asm deps --help`), and an
# unusable `asm deps` falls back to a local cyberlab checkout: `$CYBERLAB_DIR`
# first, then a sibling `cyberlab/` of the pinned repository (`--repo`).
#
# A candidate checkout is usable when it holds an executable `cyberlab` entry
# script at one of:
#   <root>/skills/cyberlab/scripts/cyberlab        (a checkout of the cyberlab repo)
#   <root>/.agents/skills/cyberlab/scripts/cyberlab (a repo with cyberlab installed)
#   <root>/scripts/cyberlab                        (the skill directory itself)
#   <root>/cyberlab                                (the scripts directory itself)
#
# Usage:
#   cyberlab_deps.sh probe [--repo DIR]
#       print the route cyberlab can take on this host and exit 0, or the reason
#       it cannot and exit 2:
#         asm deps                    — `asm deps` is usable; lease via acquire
#         local checkout: <dir>       — no usable `asm deps`; a checkout's scripts/
#         unavailable: <reason>       — neither (reason: asm missing | asm <ver>
#                                       has no deps subcommand; + no local checkout)
#   cyberlab_deps.sh acquire --session ID [--session-file FILE] [--repo DIR]
#       print shell assignments for eval:
#         CL='<cyberlab scripts dir>'
#         SOURCE='asm lease <ID>' | 'local checkout <dir>'
#       On the asm path the session id is written to --session-file BEFORE the
#       acquire so a crash cannot leak the lease; on the local path no session
#       file is written (nothing to release). On failure prints REASON='<text>'
#       and exits 2.
#   cyberlab_deps.sh release --session-file FILE
#       release the lease in FILE when `asm deps` is usable; a missing FILE is a
#       no-op (local path or never acquired). Always exits 0; a lease that cannot
#       be released is reported on stderr.
#
# Exit: 0 ok, 1 usage/environment error, 2 cyberlab unreachable (probe/acquire).
set -u

die() { echo "Error: $*" >&2; exit 1; }
REF="github:montimage-projects/cyberlab:skills/cyberlab"
MODE=""; SESSION=""; SFILE=""; REPO=""
while [ $# -gt 0 ]; do
  case "$1" in
    probe|acquire|release) [ -z "$MODE" ] || die "only one mode"; MODE="$1"; shift;;
    --session) [ $# -ge 2 ] || die "$1 needs a value (the lease session id)"; SESSION="$2"; shift 2;;
    --session-file) [ $# -ge 2 ] || die "$1 needs a value (a file path)"; SFILE="$2"; shift 2;;
    --repo) [ $# -ge 2 ] || die "$1 needs a value (the pinned repository dir)"; REPO="$2"; shift 2;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$MODE" ] || die "a mode is required: probe, acquire or release. Run '$0 --help'."
if [ -n "$REPO" ]; then
  [ -d "$REPO" ] || die "--repo $REPO is not a directory"
  REPO="$(cd "$REPO" && pwd)" || die "cannot resolve --repo $REPO"
else
  REPO="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
fi

# sq VALUE: single-quote VALUE for eval-safe printing (O'Brien -> 'O'\''Brien').
sq() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# asm_deps_ok: exit 0 when an asm binary exists AND answers `deps --help`
# (the capability probe — a version floor is unnecessary; older asm such as
# 2.7.0 exits non-zero with `Unknown command: "deps"`).
asm_deps_ok() { command -v asm >/dev/null 2>&1 && asm deps --help >/dev/null 2>&1; }

# asm_missing_reason: why `asm deps` cannot be used.
asm_missing_reason() {
  if ! command -v asm >/dev/null 2>&1; then
    printf 'asm missing'
  else
    v="$(asm --version 2>/dev/null | sed -n 's/.*v\([0-9][0-9.]*\).*/\1/p' | head -1)"
    printf 'asm %s has no deps subcommand' "${v:-unknown}"
  fi
}

# locate_cyberlab: print the usable scripts dir of a local checkout, else exit 1.
# Order: $CYBERLAB_DIR, then a sibling `cyberlab/` of --repo.
locate_cyberlab() {
  local root sub d
  for root in ${CYBERLAB_DIR:+"$CYBERLAB_DIR"} "$REPO/../cyberlab"; do
    [ -n "$root" ] && [ -d "$root" ] || continue
    for sub in skills/cyberlab/scripts .agents/skills/cyberlab/scripts scripts; do
      d="$root/$sub"
      if [ -x "$d/cyberlab" ]; then (cd "$d" && pwd); return 0; fi
    done
    if [ "$(basename "$root")" = "scripts" ] && [ -x "$root/cyberlab" ]; then
      (cd "$root" && pwd); return 0
    fi
  done
  return 1
}

case "$MODE" in
  probe)
    if asm_deps_ok; then
      echo "asm deps"; exit 0
    fi
    if CL_DIR="$(locate_cyberlab)"; then
      echo "local checkout: $CL_DIR"; exit 0
    fi
    echo "unavailable: $(asm_missing_reason), no local checkout (CYBERLAB_DIR, $REPO/../cyberlab)"
    exit 2
    ;;

  acquire)
    [ -n "$SESSION" ] || die "acquire needs --session <id>"
    if asm_deps_ok; then
      # write the session id first: a crash after the lease cannot leak it.
      [ -n "$SFILE" ] && printf '%s\n' "$SESSION" > "$SFILE"
      out="$(asm deps acquire "$REF" --session "$SESSION" --json)" \
        || { printf 'REASON=%s\n' "$(sq "asm deps acquire failed")"; exit 2; }
      smp="$(printf '%s\n' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("skillMdPath",""))' 2>/dev/null)"
      [ -n "$smp" ] || smp="$(printf '%s\n' "$out" | sed -n 's/.*"skillMdPath"[^"]*"\([^"]*\)".*/\1/p' | head -1)"
      [ -n "$smp" ] || { printf 'REASON=%s\n' "$(sq "asm deps acquire returned no skillMdPath")"; exit 2; }
      [ -f "$smp" ] || { printf 'REASON=%s\n' "$(sq "skillMdPath missing on disk: $smp")"; exit 2; }
      CL_DIR="$(cd "$(dirname "$smp")/scripts" && pwd)" \
        || { printf 'REASON=%s\n' "$(sq "$smp has no scripts/ directory")"; exit 2; }
      printf 'CL=%s\n' "$(sq "$CL_DIR")"
      printf 'SOURCE=%s\n' "$(sq "asm lease $SESSION")"
      exit 0
    fi
    if CL_DIR="$(locate_cyberlab)"; then
      printf 'CL=%s\n' "$(sq "$CL_DIR")"
      printf 'SOURCE=%s\n' "$(sq "local checkout $CL_DIR")"
      exit 0
    fi
    printf 'CL=%s\n' "$(sq "")"
    printf 'REASON=%s\n' "$(sq "$(asm_missing_reason), no local checkout (CYBERLAB_DIR, $REPO/../cyberlab)")"
    exit 2
    ;;

  release)
    [ -n "$SFILE" ] || die "release needs --session-file <file>"
    [ -f "$SFILE" ] || exit 0
    if asm_deps_ok; then
      asm deps release --session "$(cat "$SFILE")" --json \
        || echo "cyberlab_deps: asm deps release failed for $(cat "$SFILE")" >&2
    else
      echo "cyberlab_deps: lease in $SFILE not released — $(asm_missing_reason)" >&2
    fi
    exit 0
    ;;
esac
