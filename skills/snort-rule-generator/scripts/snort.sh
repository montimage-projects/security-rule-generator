#!/usr/bin/env bash
# Run Snort 3 in the pinned Docker image. Every Snort run of this skill goes through this file;
# Snort is never installed or run on the host.
#
# Usage:
#   snort.sh image                       build or verify the pinned image (assets/snort.Dockerfile)
#   snort.sh info                        print "INFO image <ref> <id> <snort version> [override]"
#   snort.sh lint --rules F|DIR... [--log FILE]
#        -T --warn-rules --warn-vars --warn-flowbits; FAIL on exit != 0, "duplicates previous rule",
#        "flowbits key", or text-rule count != baseline (empty rule file) + rules in the files
#   snort.sh replay --rules F|DIR... --pcap P --out DIR [--checksum MODE]
#        one container per pcap; writes DIR/alert_json.txt, DIR/snort.log, DIR/rules.rules;
#        FAIL runtime on exit != 0, no "analyzed:" count > 0, or a DAQ read error.
#        --checksum MODE is Snort's -k checksum mode: all|noip|notcp|noudp|noicmp|none
#        (default none: checksum checks off; all is Snort's own default, which skips packets
#        whose checksum is wrong)
#   snort.sh count --alerts FILE [--sid N]   alerts with gid 1 and exactly sid N, or "gid:sid count" lines
#   snort.sh probe <pcap> [module...]    replay with no custom rules; print the stats of each module
#                                        (default: binder wizard); a missing module prints NOTE ... 0
#   snort.sh buffers [pattern]           list the rule buffers (sticky buffers) Snort knows, e.g. http_
#   snort.sh module <name>               help for an inspector or rule option, e.g. ftp_server, content
#   snort.sh next-sid [--repo DIR] [--check SID]   next free local sid (>= 1000001) in rules/*.rules
#   snort.sh <subcommand> --help         print this usage
#   Any subcommand also takes --label K=V (repeatable) and --max-parallel N (scripts/srg_docker.sh).
#
# Container hardening (every run): --rm --network none --cap-drop ALL --security-opt no-new-privileges
# --read-only --tmpfs /tmp --user <uid>:<gid>; inputs mounted :ro, only the replay out dir writable.
# Labels: every container carries --label=security-rule-generator.skill=snort-rule-generator, plus the
# k=v labels of SRG_DOCKER_LABEL (comma-separated) and of --label, so a shared host can tell whose it is.
# Cap: SRG_MAX_CONTAINERS=N or --max-parallel N: at most N containers started through the skills'
# wrappers run at once for this user; a run waits for a free slot (SRG_SLOT_WAIT seconds, default 1800).
# Env: SNORT_IMAGE  use this local image instead of the pinned build (reported as "override").
#      SNORT_RULE_GEN_CACHE  cache dir for the build lock and lint baselines
#                            (default ${XDG_CACHE_HOME:-$HOME/.cache}/snort-rule-generator).
# Exit: 0 ok, 1 usage/environment error, 2 a check failed.
set -u

die() { echo "Error: $*" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DOCKERFILE="$HERE/../assets/snort.Dockerfile"
PINNED="snort-rule-generator/snort:3.7.3.0"
LABEL="snort-rule-generator.dockerfile-sha256"
CACHE="${SNORT_RULE_GEN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/snort-rule-generator}"
IMAGE=""; OVERRIDE=""; TMPS=(); TMPD=""; LOCK_HELD=""; BASE=""; NRULES=0
[ -f "$HERE/srg_docker.sh" ] || die "missing $HERE/srg_docker.sh; reinstall the skill."
. "$HERE/srg_docker.sh"
srg_labels_init snort-rule-generator
[ -z "${SRG_MAX_CONTAINERS:-}" ] || srg_max_set "$SRG_MAX_CONTAINERS"

cleanup() {
  srg_slot_release
  [ -n "$LOCK_HELD" ] && rm -rf "$LOCK_HELD"
  [ ${#TMPS[@]} -gt 0 ] && rm -rf "${TMPS[@]}"
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# mktmp: create a temp dir, removed on exit; its path is in $TMPD (no subshell, so cleanup sees it)
mktmp() { TMPD="$(mktemp -d "${TMPDIR:-/tmp}/snort-rule-gen.XXXXXX")" || die "cannot create a temp dir in ${TMPDIR:-/tmp}"; TMPS+=("$TMPD"); }
abspath() { [ -e "$1" ] || die "path not found: $1"; echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }

# The only place a container is started. Callers add mounts, the image and Snort arguments.
drun() {
  srg_docker_run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --user "$(id -u):$(id -g)" "$@"
}

need_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found on PATH. Install Docker Desktop (macOS) or Docker Engine (Linux); Snort only runs in a container."
  docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable. Start Docker Desktop / dockerd and retry."
}

acquire_lock() {
  local lock="$CACHE/image.lock" waited=0 pid
  mkdir -p "$CACHE" || die "cannot create cache dir $CACHE; set SNORT_RULE_GEN_CACHE to a writable dir."
  while ! mkdir "$lock" 2>/dev/null; do
    pid="$(cat "$lock/pid" 2>/dev/null || true)"
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null || [ -n "$(find "$lock" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then
      rm -rf "$lock"; continue
    fi
    [ "$waited" -ge 600 ] && die "image build lock $lock held by pid $pid for 10 minutes. If no build is running, remove it: rm -rf '$lock'"
    sleep 5; waited=$((waited + 5))
  done
  echo $$ > "$lock/pid"; LOCK_HELD="$lock"
}

ensure_image() {
  need_docker
  if [ -n "${SNORT_IMAGE:-}" ]; then
    IMAGE="$SNORT_IMAGE"; OVERRIDE="override"
    docker image inspect "$IMAGE" >/dev/null 2>&1 || die "SNORT_IMAGE=$IMAGE is not a local image. Pull or build it, or unset SNORT_IMAGE to use the pinned $PINNED."
    return 0
  fi
  IMAGE="$PINNED"
  [ -f "$DOCKERFILE" ] || die "missing $DOCKERFILE; reinstall the skill."
  local want have
  want="$(sha256 "$DOCKERFILE")"
  have="$(docker image inspect -f "{{ index .Config.Labels \"$LABEL\" }}" "$IMAGE" 2>/dev/null || true)"
  [ "$have" = "$want" ] && return 0
  acquire_lock
  have="$(docker image inspect -f "{{ index .Config.Labels \"$LABEL\" }}" "$IMAGE" 2>/dev/null || true)"
  if [ "$have" != "$want" ]; then
    echo "building $IMAGE from $DOCKERFILE (first use or Dockerfile changed) ..." >&2
    docker build -q --label "$LABEL=$want" -t "$IMAGE" -f "$DOCKERFILE" "$(dirname "$DOCKERFILE")" >&2 \
      || die "building $IMAGE failed (pin: alpine:3.22 digest, snort=3.7.3.0-r0, daq=3.0.19-r0). Check network access to the Alpine mirror, or set SNORT_IMAGE=<a local Snort 3 image> to use another image."
  fi
  rm -rf "$LOCK_HELD"; LOCK_HELD=""
}

image_line() {
  local id ver
  id="$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null | sed 's/^sha256://' | cut -c1-12)"
  ver="$(drun "$IMAGE" -V 2>&1 | awk '/Version/{print $NF; exit}')"
  echo "INFO image $IMAGE $id ${ver:-unknown} $OVERRIDE" | sed 's/ *$//'
}

# combine_rules OUTFILE F|DIR... : concatenate rule files (newline between files); rule count in $NRULES
combine_rules() {
  local out="$1" f; shift
  : > "$out" || die "cannot write $out"
  [ $# -gt 0 ] || die "missing --rules <file|dir>. Example: --rules rules/1000001.ftp_bruteforce.rules"
  for f in "$@"; do
    if [ -d "$f" ]; then
      for g in "$f"/*.rules; do [ -f "$g" ] && { cat "$g"; echo; } >> "$out"; done
    elif [ -f "$f" ]; then
      { cat "$f"; echo; } >> "$out"
    else
      die "rule file or dir not found: $f"
    fi
  done
  NRULES="$(grep -cvE '^[[:space:]]*(#|$)' "$out" || true)"
}

# baseline: text-rule count of the stock config with an empty rule file, cached per image id, in $BASE
baseline() {
  local id f d
  id="$(docker image inspect -f '{{.Id}}' "$IMAGE" | sed 's/^sha256://' | cut -c1-12)"
  f="$CACHE/lint-baseline-$id"
  BASE="$(cat "$f" 2>/dev/null || true)"
  case "$BASE" in ''|*[!0-9]*) ;; *) return 0;; esac
  mktmp; d="$TMPD"; : > "$d/empty.rules"
  drun -v "$d/empty.rules:/in/rules.rules:ro" "$IMAGE" -c /etc/snort/snort.lua -R /in/rules.rules -T > "$d/log" 2>&1 \
    || { tail -5 "$d/log" >&2; die "Snort failed to validate its stock config with an empty rule file in $IMAGE."; }
  local n; n="$(awk '/text rules:/{print $NF; exit}' "$d/log")"
  case "$n" in ''|*[!0-9]*) die "could not read the baseline text-rule count from $IMAGE (no 'text rules:' line).";; esac
  mkdir -p "$CACHE" && echo "$n" > "$f"
  BASE="$n"
}

cmd_lint() {
  local rules=() log=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --rules) shift; while [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; do rules+=("$1"); shift; done;;
      --log) [ $# -ge 2 ] || die "$1 needs a value (a file path)"; log="$2"; [ -n "$log" ] || die "--log needs a file path"; shift 2;;
      *) die "lint: unknown option '$1'. Usage: snort.sh lint --rules F|DIR... [--log FILE]";;
    esac
  done
  [ ${#rules[@]} -gt 0 ] || die "lint: missing --rules <file|dir>"
  ensure_image
  local d n base rc got warn bad=0
  mktmp; d="$TMPD"
  combine_rules "$d/rules.rules" "${rules[@]}"; n="$NRULES"
  baseline; base="$BASE"
  drun -v "$d/rules.rules:/in/rules.rules:ro" "$IMAGE" -c /etc/snort/snort.lua -R /in/rules.rules \
    -T --warn-rules --warn-vars --warn-flowbits > "$d/lint.log" 2>&1
  rc=$?
  [ -n "$log" ] && cp "$d/lint.log" "$log"
  got="$(awk '/text rules:/{print $NF; exit}' "$d/lint.log")"
  warn="$(grep -oE '(WARNING|ERROR|FATAL): .*' "$d/lint.log" || true)"
  if [ "$rc" != 0 ]; then
    echo "FAIL lint      snort -T exit $rc"; bad=1
  fi
  if grep -qE 'duplicates previous rule|flowbits key' <<<"$warn"; then
    echo "FAIL lint      duplicate sid or flowbits set/check mismatch"; bad=1
  fi
  if [ "$got" != "$((base + n))" ]; then
    echo "FAIL lint      text rules ${got:-none} != baseline $base + $n rule(s) in the file"; bad=1
  fi
  [ -n "$warn" ] && sed 's/^/     /' <<<"$warn"
  grep -oE 'rule [0-9]+:[0-9]+:[0-9]+ has no fast pattern' <<<"$warn" | sed 's/^/NOTE lint-perf /'
  [ "$bad" = 0 ] || return 2
  echo "PASS lint      $n rule(s) loaded: text rules $got = baseline $base + $n, exit 0"
}

cmd_replay() {
  local rules=() pcap="" out="" ck="none"
  while [ $# -gt 0 ]; do
    case "$1" in
      --rules) shift; while [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; do rules+=("$1"); shift; done;;
      --pcap) [ $# -ge 2 ] || die "$1 needs a value (a pcap file)"; pcap="$2"; shift 2;;
      --out) [ $# -ge 2 ] || die "$1 needs a value (an out dir)"; out="$2"; shift 2;;
      --checksum) [ $# -ge 2 ] || die "$1 needs a value (all|noip|notcp|noudp|noicmp|none)"; ck="$2"; shift 2;;
      *) die "replay: unknown option '$1'. Usage: snort.sh replay --rules F|DIR... --pcap P --out DIR [--checksum MODE]";;
    esac
  done
  case "$ck" in all|noip|notcp|noudp|noicmp|none) ;; *) die "replay: --checksum must be all, noip, notcp, noudp, noicmp or none (Snort's -k modes), got '$ck'";; esac
  [ ${#rules[@]} -gt 0 ] && [ -n "$pcap" ] && [ -n "$out" ] || die "replay needs --rules, --pcap and --out. Example: snort.sh replay --rules r.rules --pcap attack.pcap --out /tmp/run1"
  pcap="$(abspath "$pcap")" || exit 1
  mkdir -p "$out" || die "cannot create out dir $out"
  out="$(abspath "$out")" || exit 1
  rm -f "$out/alert_json.txt" "$out/snort.log"
  ensure_image
  combine_rules "$out/rules.rules" "${rules[@]}"
  drun -v "$out/rules.rules:/in/rules.rules:ro" -v "$pcap:/in/trace.pcap:ro" -v "$out:/out" "$IMAGE" \
    -c /etc/snort/snort.lua -R /in/rules.rules -r /in/trace.pcap -k "$ck" -s 65535 -A alert_json -l /out \
    --lua "event_queue = { max_queue = 64, log = 64 }" \
    --lua "alert_json = { file = true, limit = 0, fields = 'timestamp gid sid rev msg proto src_addr src_port dst_addr dst_port service' }" \
    > "$out/snort.log" 2>&1
  local rc=$? analyzed name; name="$(basename "$pcap")"
  analyzed="$(awk '/analyzed:/{print $NF; exit}' "$out/snort.log")"
  if [ "$rc" != 0 ]; then
    echo "FAIL runtime   $name: snort exit $rc"; grep -oE '(ERROR|FATAL): .*' "$out/snort.log" | head -3 | sed 's/^/     /'; return 2
  fi
  if grep -qE "Couldn't start DAQ|Failed to start DAQ|Error receiving message from the DAQ|truncated dump file" "$out/snort.log"; then
    echo "FAIL runtime   $name: DAQ read error (corrupt or truncated pcap), analyzed ${analyzed:-none}"
    grep -oE "(Couldn't start DAQ|Failed to start DAQ|Error receiving message from the DAQ).*" "$out/snort.log" | head -2 | sed 's/^/     /'
    return 2
  fi
  case "$analyzed" in ''|*[!0-9]*|0)
    echo "FAIL runtime   $name: no packets analyzed (analyzed: ${analyzed:-none})"; return 2;;
  esac
  [ -f "$out/alert_json.txt" ] || : > "$out/alert_json.txt"
  echo "PASS runtime   $name: exit 0, $analyzed packets analyzed$( [ "$ck" = none ] || echo " (-k $ck)")"
}

cmd_count() {
  local alerts="" sid=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --alerts) [ $# -ge 2 ] || die "$1 needs a value (an alert_json.txt file)"; alerts="$2"; shift 2;;
      --sid) [ $# -ge 2 ] || die "$1 needs a value (a sid)"; sid="$2"; shift 2;;
      *) die "count: unknown option '$1'. Usage: snort.sh count --alerts FILE [--sid N]";;
    esac
  done
  [ -n "$alerts" ] || die "count: missing --alerts <out dir>/alert_json.txt"
  [ -f "$alerts" ] || die "alerts file not found: $alerts (run snort.sh replay first)"
  if [ -n "$sid" ]; then
    case "$sid" in *[!0-9]*) die "count: --sid must be a number, got '$sid'";; esac
    # exact field match: gid 1 and sid == N, terminated by ',' '}' or space (10000011 never counts for 1000001)
    { grep -E '"gid" : 1,' "$alerts" || true; } | { grep -cE "\"sid\" : ${sid}[,} ]" || true; }
  else
    awk '{ g=""; s="";
           if (match($0, /"gid" : [0-9]+/)) { g=substr($0, RSTART+8, RLENGTH-8) }
           if (match($0, /"sid" : [0-9]+/)) { s=substr($0, RSTART+8, RLENGTH-8) }
           if (g != "" && s != "") c[g ":" s]++ }
         END { for (k in c) print k, c[k] }' "$alerts" | sort
  fi
}

cmd_probe() {
  [ $# -ge 1 ] || die "probe: missing <pcap>. Example: snort.sh probe labs/1000001.x/out/attack.pcap ftp_server appid"
  local pcap="$1" d; shift
  local mods="${*:-binder wizard}"
  mktmp; d="$TMPD"; : > "$d/none.rules"
  cmd_replay --rules "$d/none.rules" --pcap "$pcap" --out "$d/out" || return 2
  local m
  for m in $mods; do
    awk -v m="$m" '
      /^-+$/ { insec=0; want=1; next }
      want==1 { want=0; if ($1==m && NF==1) { insec=1; found=1; printf "PROBE %s", m; next } }
      insec==1 && /:/ { gsub(/^[ \t]+/, ""); split($0, a, /:[ \t]*/); sub(/[ \t].*/, "", a[2]); printf " %s=%s", a[1], a[2]; next }
      END { if (found) print ""; else print "NOTE " m " 0 (no stats: this module never saw the traffic; gap signal, see references/feasibility.md)" }
    ' "$d/out/snort.log"
  done
}

cmd_buffers() { # $1 optional pattern
  ensure_image
  drun "$IMAGE" --list-buffers 2>&1 | { if [ -n "${1:-}" ]; then grep -iE -- "$1" || echo "no buffer matches '$1'" >&2; else cat; fi; }
}

cmd_module() {
  [ -n "${1:-}" ] || die "module: missing <name>. Examples: snort.sh module ftp_server | snort.sh module content | snort.sh module flowbits"
  ensure_image
  drun "$IMAGE" --help-module "$1" 2>&1
}

cmd_next_sid() {
  local repo="" check=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --repo) [ $# -ge 2 ] || die "$1 needs a value (the rules repo dir)"; repo="$2"; shift 2;;
      --check) [ $# -ge 2 ] || die "$1 needs a value (a sid)"; check="$2"; [ -n "$check" ] || die "--check needs a sid, e.g. --check 1000001"; shift 2;;
      *) die "next-sid: unknown option '$1'. Usage: snort.sh next-sid [--repo DIR] [--check SID]";;
    esac
  done
  repo="${repo:-${SNORT_RULES_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}}"
  [ -d "$repo/rules" ] || die "no rules/ dir under $repo. Pass --repo <rules repo> or set SNORT_RULES_REPO (SKILL.md Step 0)."
  local used
  used="$(cat "$repo"/rules/*.rules 2>/dev/null | grep -oE 'sid:[[:space:]]*[0-9]+' | grep -oE '[0-9]+' | sort -n | uniq)"
  if [ -n "$check" ]; then
    [ "$check" -ge 1000000 ] 2>/dev/null || echo "NOTE sid $check is below 1000000 (reserved for Snort/Talos rules); use a local sid" >&2
    if grep -qx "$check" <<<"$used"; then echo "TAKEN $check ($(grep -lE "sid:[[:space:]]*${check}[[:space:]]*;" "$repo"/rules/*.rules | xargs -n1 basename))"; return 2; fi
    echo "FREE $check"; return 0
  fi
  local max; max="$(awk '$1 >= 1000000' <<<"$used" | tail -1)"
  echo $(( ${max:-1000000} + 1 ))
}

usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }
srg_wrapper_opts "$@"; set -- ${SRG_REST[@]+"${SRG_REST[@]}"}
# "snort.sh <subcommand> --help" prints the usage instead of running the subcommand
case "${2:-}" in -h|--help) usage; exit 0;; esac
case "${1:-}" in
  image) ensure_image; echo "OK image $IMAGE";;
  info) ensure_image; image_line;;
  lint) shift; cmd_lint "$@";;
  replay) shift; cmd_replay "$@";;
  count) shift; cmd_count "$@";;
  probe) shift; cmd_probe "$@";;
  buffers) shift; cmd_buffers "$@";;
  module) shift; cmd_module "$@";;
  next-sid) shift; cmd_next_sid "$@";;
  -h|--help) usage;;
  "") die "missing subcommand. Run '$0 --help' for usage.";;
  *) die "unknown subcommand '$1'. Run '$0 --help' for usage.";;
esac
