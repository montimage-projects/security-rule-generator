#!/usr/bin/env bash
# Print the next free property_id and list the ids already used. Ids are taken
# from rules/*.xml property_id values AND from check/pcap|expect file-name
# prefixes — an id registered in check/ stays taken even when its rule is gone.
#
# Usage: next_rule_id.sh [--check ID] [--series N]
#   (no args)   print the smallest free id above the highest used id
#   --check ID  exit 2 if ID is already used (rules/ or check/)
#   --series N  print the smallest free id at or above N — for the generated
#               example bundles, which continue the 230+ series
#
# Target checkout resolution: $MMT_SEC_REPO, else the current directory's git
# top-level when that is an mmt-security checkout (holds src/main_gen_plugin.c),
# else this script's own git top-level (the generator repo, legacy behaviour).
set -u

usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }

REPO="${MMT_SEC_REPO:-}"
if [ -z "$REPO" ]; then
  CWD_TOP="$(git rev-parse --show-toplevel 2>/dev/null || true)"
  if [ -n "$CWD_TOP" ] && [ -f "$CWD_TOP/src/main_gen_plugin.c" ]; then
    REPO="$CWD_TOP"
  else
    REPO="$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)"
  fi
fi

CHECK=""; SERIES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check)  [ -n "${2:-}" ] || { echo "Error: --check needs an id, e.g. --check 230" >&2; exit 1; }; CHECK="$2"; shift 2;;
    --series) [ -n "${2:-}" ] || { echo "Error: --series needs a number, e.g. --series 230" >&2; exit 1; }; SERIES="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    *) echo "Error: unknown option '$1'. Usage: $0 [--check ID] [--series N]" >&2; exit 1;;
  esac
done
[ -z "$CHECK" ] || [ -z "$SERIES" ] || { echo "Error: --check and --series are exclusive." >&2; exit 1; }
for v in "$CHECK" "$SERIES"; do
  [ -z "$v" ] || [[ "$v" =~ ^[0-9]+$ ]] || { echo "Error: '$v' is not a number." >&2; exit 1; }
done

ls "$REPO"/rules/*.xml >/dev/null 2>&1 || { echo "Error: no rules/*.xml under $REPO; run from the mmt-security repo or set MMT_SEC_REPO." >&2; exit 1; }
USED="$( { grep -ho 'property_id="[0-9]*"' "$REPO"/rules/*.xml | grep -o '[0-9]*'
          for d in "$REPO"/check/pcap "$REPO"/check/expect; do
            [ -d "$d" ] || continue
            for f in "$d"/*; do f="${f##*/}"; [[ "$f" =~ ^([0-9]+) ]] && echo "${BASH_REMATCH[1]}"; done
          done; } | sort -n | uniq )"

if [ -n "$CHECK" ]; then
  if grep -qx "$CHECK" <<<"$USED"; then
    HITS="$( { grep -l "property_id=\"$CHECK\"" "$REPO"/rules/*.xml 2>/dev/null;
              ls "$REPO"/check/pcap/"$CHECK".*.pcap "$REPO"/check/expect/"$CHECK".*.csv 2>/dev/null; } \
             | xargs -n1 basename 2>/dev/null | sort -u | tr '\n' ' ')"
    HITS="${HITS% }"
    echo "TAKEN $CHECK${HITS:+ ($HITS)}"; exit 2
  fi
  echo "FREE $CHECK"; exit 0
fi
if [ -n "$SERIES" ]; then
  awk -v x="$SERIES" '$1==x{x++} END{print x}' <<<"$USED"; exit 0
fi
echo "$(( $(tail -1 <<<"$USED") + 1 ))"
