#!/usr/bin/env bash
# Leak guard: scan review bundles, the skill itself or a draft PR body for the SHAPES of private
# data before anything is committed or published. Run it on every bundle before it enters
# examples/ and on the text of a pull request before it is opened.
#
# Usage: check_bundle.sh <dir-or-file>...
#
# Shapes (no dataset, repository or host name is written in this script: only shapes):
#   digest        64 hexadecimal characters in a row (a capture or file checksum)
#   lab-id        an 8-digit date starting with 20, then two or more dash-separated words
#                 (the identifier a lab run gets)
#   host-path     an absolute path below a user home root (macOS or Linux) or the private
#                 temp root
#   mount-path    an absolute path below the container's capture mount
#   capture-file  a file with a capture extension (pcap, pcapng, cap): captures are never
#                 committed, a bundle describes its traces in words
#
# Output: one "<file>:<line>: <shape>" per hit (line 0 = the file itself or its name; the
# matched text is not printed), then "RESULT CLEAN" or "RESULT LEAK (<n> hit(s))".
# Exit: 0 clean, 2 at least one hit, 1 usage error.
set -u

die() { echo "Error: $*" >&2; exit 1; }
case "${1:-}" in
  -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
  "") die "give at least one directory or file to scan, e.g. $0 examples/<run> skills/mmt-rule-review";;
esac
for t in "$@"; do [ -e "$t" ] || die "not found: $t"; done

# The patterns are assembled here so that this file does not contain what it searches for.
SL="/"
HEX='[0-9A-Fa-f]'
LEFT='(^|[^A-Za-z0-9._~-])'   # a path only counts when it starts here: absolute, not a sub-path
P_DIGEST="(^|[^0-9A-Fa-f])${HEX}{64}(\$|[^0-9A-Fa-f])"
P_LABID='(^|[^A-Za-z0-9])20[0-9]{6}-[a-z0-9]+-[a-z0-9]+'
P_HOST="${LEFT}${SL}(Users|home|private${SL}tmp)${SL}"
P_MOUNT="${LEFT}${SL}data${SL}"

HITS=0
scan() { # $1 file
  local f="$1" shape pattern n
  case "$f" in
    *.pcap|*.pcapng|*.cap) echo "$f:0: capture-file"; HITS=$((HITS+1)); return;;
  esac
  for shape in digest lab-id; do
    [ "$shape" = digest ] && pattern="$P_DIGEST" || pattern="$P_LABID"
    if printf '%s\n' "$f" | grep -qE -- "$pattern"; then echo "$f:0: $shape"; HITS=$((HITS+1)); fi
  done
  for shape in digest lab-id host-path mount-path; do
    case "$shape" in digest) pattern="$P_DIGEST";; lab-id) pattern="$P_LABID";; host-path) pattern="$P_HOST";; *) pattern="$P_MOUNT";; esac
    # -I: binary files are skipped, the extension rule above covers captures
    for n in $(grep -nIE -- "$pattern" "$f" 2>/dev/null | cut -d: -f1); do
      echo "$f:$n: $shape"; HITS=$((HITS+1))
    done
  done
}
for t in "$@"; do
  if [ -d "$t" ]; then
    while IFS= read -r f; do scan "$f"; done < <(find "$t" -type f -not -path '*/.git/*' | LC_ALL=C sort)
  else
    scan "$t"
  fi
done
if [ "$HITS" -eq 0 ]; then echo "RESULT CLEAN"; exit 0; fi
echo "RESULT LEAK ($HITS hit(s))"
exit 2
