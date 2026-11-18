#!/usr/bin/env bash
# Print the next free property_id (max id used in rules/*.xml + 1), and list ids already used.
# Usage: next_rule_id.sh [--check ID]   (--check exits 2 if ID is already used)
set -u
REPO="${MMT_SEC_REPO:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null || pwd)}"
ls "$REPO"/rules/*.xml >/dev/null 2>&1 || { echo "Error: no rules/*.xml under $REPO; run from the mmt-security repo or set MMT_SEC_REPO." >&2; exit 1; }
USED="$(grep -ho 'property_id="[0-9]*"' "$REPO"/rules/*.xml | grep -o '[0-9]*' | sort -n | uniq)"
case "${1:-}" in
  ""|--check) ;;
  -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
  *) echo "Error: unknown option '$1'. Usage: $0 [--check ID]" >&2; exit 1;;
esac
if [ "${1:-}" = "--check" ]; then
  [ -n "${2:-}" ] || { echo "Error: --check needs an id, e.g. --check 230" >&2; exit 1; }
  if grep -qx "$2" <<<"$USED"; then echo "TAKEN $2 ($(grep -l "property_id=\"$2\"" "$REPO"/rules/*.xml | xargs -n1 basename))"; exit 2; fi
  echo "FREE $2"; exit 0
fi
echo "$(( $(tail -1 <<<"$USED") + 1 ))"
