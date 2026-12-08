#!/usr/bin/env bash
# Download the public pcaps listed in ../pcaps.tsv into DEST, unpack them, and check each file's sha256.
# The pcaps are not committed: several contain live malware payloads, and the bundle policy keeps
# third-party dataset captures out of the repo.
# Usage: fetch-pcaps.sh DEST
#   malware-traffic-analysis.net zips use the site's password scheme infected_YYYYMMDD
#   (the "archive" column); BlueKeepPCAPs.tgz is fetched once and unpacked.
# Keep DEST outside the repo and use a new, empty directory per run: the files are untrusted.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tsv="$here/../pcaps.tsv"
dest="${1:?usage: fetch-pcaps.sh DEST}"
mkdir -p "$dest"
fail=0
# Read the TSV through process substitution, not a pipe: a piped while loop runs in a subshell
# and would lose fail=1, so the script would exit 0 on a sha256 mismatch.
while IFS=$'\t' read -r id _page url archive file sha _packets; do
  case "$archive" in
    tgz) dir="$dest/bluekeep-isc" ;;
    *)   dir="$dest/$id" ;;
  esac
  mkdir -p "$dir"
  name="$(basename "$url")"
  # Download to a temporary name and rename on success, so a timed-out partial file is never
  # mistaken for a cached download on the next run.
  if [ ! -s "$dir/$name" ]; then
    curl -sSfL --max-time 900 -o "$dir/$name.part" "$url"
    mv "$dir/$name.part" "$dir/$name"
  fi
  case "$archive" in
    infected_*) [ -s "$dir/$file" ] || (cd "$dir" && unzip -o -q -P "$archive" "$name") ;;
    tgz)        [ -s "$dir/$file" ] || (cd "$dir" && tar xzf "$name") ;;
  esac
  got="$(shasum -a 256 "$dir/$file" | awk '{print $1}')"
  if [ "$got" = "$sha" ]; then echo "OK   $id $dir/$file"; else echo "FAIL $id sha256 $got != $sha"; fail=1; fi
done < <(tail -n +2 "$tsv")
exit "$fail"
