#!/usr/bin/env bash
# Run Suricata 7 in the pinned Docker image. Every Suricata run of this skill goes through this file;
# Suricata is never installed or run on the host.
#
# Usage:
#   suricata.sh image                      verify (or pull) the pinned image; print "OK image <ref>"
#   suricata.sh info                       print "INFO image <ref> <id> <suricata version> [override]"
#   suricata.sh lint --rules F|DIR... [--var NAME=VALUE]... [--log FILE]
#        -T -v --init-errors-fatal; FAIL on exit != 0, any Error line, "M rules failed" with M > 0,
#        loaded != the number of rules in the files (a duplicate sid is an error), or a flowbit
#        checked but not set (or set but not checked)
#   suricata.sh replay --rules F|DIR... --pcap P --out DIR [--var NAME=VALUE]... [--checksum MODE]
#        one container per pcap: -r P -k none -l DIR; writes DIR/eve.json, DIR/suricata.log,
#        DIR/rules.rules; FAIL runtime on exit != 0, an Error line (truncated or unreadable pcap),
#        or no "pcap: read 1 file, N packets" line with N > 0; packet-alert-max is raised to 64 so
#        co-loaded rules firing on one packet do not hide each other's alerts (default 15).
#        --checksum MODE: none (default, -k none: checksum checks off), all (-k all: strict, skip
#        packets whose checksum is wrong) or auto (no -k: Suricata's pcap-file default
#        checksum-checks: auto, which guesses offload from the share of bad checksums)
#   suricata.sh count --alerts DIR/eve.json [--sid N]   alerts with gid 1 and exactly sid N, or
#                                          "gid:sid count" lines
#   suricata.sh probe <pcap> [proto...]    replay with no rules; print the app-layer flow and
#                                          transaction counts per protocol (default: every protocol
#                                          seen); a requested protocol never seen prints NOTE ... 0
#   suricata.sh keywords [pattern]         list the rule keywords (sticky buffers included) Suricata knows
#   suricata.sh next-sid [--repo DIR] [--check SID]   next free local sid (>= 1000001) in rules/*.rules
#   suricata.sh <subcommand> --help        print this usage
#   Any subcommand also takes --label K=V (repeatable) and --max-parallel N (scripts/srg_docker.sh).
#
# Variables: HOME_NET and EXTERNAL_NET are set to any (lab traffic is RFC 1918 on both sides);
# --var NAME=VALUE overrides one (NAME ending in _PORTS -> a port group). lint and replay print
# "INFO vars ..." with the values used.
# Container hardening (every run): --rm --network none --cap-drop ALL --security-opt no-new-privileges
# --read-only, the image's suricata uid:gid (fallback 65534), tmpfs for /tmp, /var/run/suricata,
# /var/log/suricata and /var/lib/suricata; inputs mounted :ro, only the replay out dir writable.
# Image: jasonish/suricata:7.0.17 pinned by digest (PINNED below), no Dockerfile: the digest is the pin.
# Labels: every container carries --label=security-rule-generator.skill=suricata-rule-generator, plus the
# k=v labels of SRG_DOCKER_LABEL (comma-separated) and of --label, so a shared host can tell whose it is.
# Cap: SRG_MAX_CONTAINERS=N or --max-parallel N: at most N containers started through the skills'
# wrappers run at once for this user; a run waits for a free slot (SRG_SLOT_WAIT seconds, default 1800).
# Env: SURICATA_IMAGE  use this local image instead of the pinned one (reported as "override").
# Exit: 0 ok, 1 usage/environment error, 2 a check failed.
set -u

die() { echo "Error: $*" >&2; exit 1; }
PINNED="jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51"
IMAGE=""; OVERRIDE=""; TMPS=(); TMPD=""; NRULES=0; RUSER=""; VARS=(); SETS=()
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "$HERE/srg_docker.sh" ] || die "missing $HERE/srg_docker.sh; reinstall the skill."
. "$HERE/srg_docker.sh"
srg_labels_init suricata-rule-generator
[ -z "${SRG_MAX_CONTAINERS:-}" ] || srg_max_set "$SRG_MAX_CONTAINERS"

cleanup() { srg_slot_release; [ ${#TMPS[@]} -gt 0 ] && rm -rf "${TMPS[@]}"; return 0; }
trap cleanup EXIT
trap 'exit 130' INT TERM
mktmp() { TMPD="$(mktemp -d "${TMPDIR:-/tmp}/suricata-rule-gen.XXXXXX")" || die "cannot create a temp dir in ${TMPDIR:-/tmp}"; TMPS+=("$TMPD"); }
abspath() { [ -e "$1" ] || die "path not found: $1"; echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }

need_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found on PATH. Install Docker Desktop (macOS) or Docker Engine (Linux); Suricata only runs in a container."
  docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable. Start Docker Desktop / dockerd and retry."
}

ensure_image() {
  need_docker
  if [ -n "${SURICATA_IMAGE:-}" ]; then
    IMAGE="$SURICATA_IMAGE"; OVERRIDE="override"
    docker image inspect "$IMAGE" >/dev/null 2>&1 || die "SURICATA_IMAGE=$IMAGE is not a local image. Pull it, or unset SURICATA_IMAGE to use the pinned $PINNED."
  else
    IMAGE="$PINNED"
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
      echo "pulling $IMAGE (first use) ..." >&2
      docker pull -q "$IMAGE" >&2 || die "pulling $IMAGE failed. Check network access to Docker Hub, or set SURICATA_IMAGE=<a local Suricata 7 image>."
    fi
  fi
  local u g
  RUSER="65534:65534"   # unprivileged while looking up the image's suricata user
  u="$(ENTRY=id drun "$IMAGE" -u suricata 2>/dev/null)" || u=65534
  g="$(ENTRY=id drun "$IMAGE" -g suricata 2>/dev/null)" || g=65534
  case "$u$g" in *[!0-9]*|'') u=65534; g=65534;; esac
  RUSER="$u:$g"
}

# The only place a container is started. Callers add mounts, the image and Suricata arguments
# (ENTRY=id only for the uid/gid lookup in ensure_image).
drun() {
  srg_docker_run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --user "$RUSER" --tmpfs /tmp --tmpfs /var/run/suricata --tmpfs /var/log/suricata --tmpfs /var/lib/suricata --entrypoint "${ENTRY:-suricata}" "$@"
}

image_line() {
  local id ver
  id="$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null | sed 's/^sha256://' | cut -c1-12)"
  ver="$(drun "$IMAGE" -V 2>&1 | awk '/version/{print $5; exit}')"
  echo "INFO image $IMAGE $id ${ver:-unknown} $OVERRIDE" | sed 's/ *$//'
}

# vars: defaults + --var overrides -> SETS (--set ...), printed once as INFO vars
build_vars() {
  local v n all="HOME_NET=any EXTERNAL_NET=any" out=""
  for v in ${VARS[@]+"${VARS[@]}"}; do
    case "$v" in [A-Za-z_]*=?*) ;; *) die "--var needs NAME=VALUE, got '$v'";; esac
    all="$all $v"
  done
  SETS=()
  for v in $all; do
    n="${v%%=*}"
    case " $out " in *" $n="*) out="$(echo " $out " | sed "s| $n=[^ ]*| |")";; esac
    out="$out $v"
  done
  for v in $out; do
    case "${v%%=*}" in *_PORTS) SETS+=(--set "vars.port-groups.$v");; *) SETS+=(--set "vars.address-groups.$v");; esac
  done
  VARLINE="$(echo "$out" | sed 's/^ *//;s/  */ /g')"
}

# combine_rules OUTFILE F|DIR... : concatenate rule files; rule count in $NRULES
combine_rules() {
  local out="$1" f; shift
  : > "$out" || die "cannot write $out"
  [ $# -gt 0 ] || die "missing --rules <file|dir>. Example: --rules rules/1000001.http_path_traversal.rules"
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

parse_rules_args() { # sets RULES (array), LOG, PCAP, OUT from args; VARS appended
  RULES=(); LOG=""; PCAP=""; OUT=""; CKSUM=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --rules) shift; while [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; do RULES+=("$1"); shift; done;;
      --log|--pcap|--out|--var|--checksum)
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in --log) LOG="$2";; --pcap) PCAP="$2";; --out) OUT="$2";; --var) VARS+=("$2");; --checksum) CKSUM="$2";; esac
        shift 2;;
      *) die "$SUB: unknown option '$1'. Run '$0 $SUB --help' for usage.";;
    esac
  done
}

cmd_lint() {
  parse_rules_args "$@"
  [ ${#RULES[@]} -gt 0 ] || die "lint: missing --rules <file|dir>"
  [ -z "$CKSUM" ] || die "lint: --checksum applies to replay only"
  ensure_image; build_vars
  local d n rc loaded failed bad=0
  mktmp; d="$TMPD"
  combine_rules "$d/rules.rules" "${RULES[@]}"; n="$NRULES"
  echo "INFO vars      $VARLINE"
  drun -v "$d/rules.rules:/in/rules.rules:ro" "$IMAGE" -T -v -S /in/rules.rules --init-errors-fatal -l /tmp \
    ${SETS[@]+"${SETS[@]}"} > "$d/lint.log" 2>&1
  rc=$?
  [ -n "$LOG" ] && cp "$d/lint.log" "$LOG"
  loaded="$(sed -n 's/.* \([0-9][0-9]*\) rules successfully loaded, \([0-9][0-9]*\) rules failed.*/\1/p' "$d/lint.log" | head -1)"
  failed="$(sed -n 's/.* \([0-9][0-9]*\) rules successfully loaded, \([0-9][0-9]*\) rules failed.*/\2/p' "$d/lint.log" | head -1)"
  if [ "$rc" != 0 ]; then echo "FAIL lint      suricata -T exit $rc"; bad=1; fi
  if grep -qE '^(E: |Error: |.* Error: )' "$d/lint.log"; then echo "FAIL lint      error lines in the load log"; bad=1; fi
  if [ "${failed:-0}" != 0 ]; then echo "FAIL lint      $failed rule(s) failed to load"; bad=1; fi
  if grep -qE 'flowbit .* is (checked but not set|set but not checked)' "$d/lint.log"; then echo "FAIL lint      flowbits set/check mismatch"; bad=1; fi
  if [ "$rc" = 0 ] && [ "${loaded:-none}" != "$n" ]; then echo "FAIL lint      ${loaded:-no} rule(s) loaded, $n in the files"; bad=1; fi
  grep -E '(^E: |Error: |^W: |Warning: )' "$d/lint.log" | sed -E 's/^\[[^]]*\] [0-9-]+ [0-9:]+ //' | head -8 | sed 's/^/     /'
  [ "$bad" = 0 ] || return 2
  echo "PASS lint      $n rule(s) loaded, 0 failed, exit 0"
}

cmd_replay() {
  parse_rules_args "$@"
  [ ${#RULES[@]} -gt 0 ] && [ -n "$PCAP" ] && [ -n "$OUT" ] || die "replay needs --rules, --pcap and --out. Example: suricata.sh replay --rules r.rules --pcap attack.pcap --out /tmp/run1"
  local kargs=()
  case "${CKSUM:-none}" in
    none|all) kargs=(-k "${CKSUM:-none}");;
    auto) ;;
    *) die "replay: --checksum must be none, all or auto, got '$CKSUM'";;
  esac
  PCAP="$(abspath "$PCAP")" || exit 1
  mkdir -p "$OUT" || die "cannot create out dir $OUT"
  OUT="$(abspath "$OUT")" || exit 1
  rm -f "$OUT/eve.json" "$OUT/suricata.log" "$OUT/fast.log" "$OUT/stats.log"
  chmod 777 "$OUT" || die "cannot make $OUT writable for the container user"
  ensure_image; build_vars
  combine_rules "$OUT/rules.rules" "${RULES[@]}"
  local rc name read n
  name="$(basename "$PCAP")"
  drun -v "$OUT/rules.rules:/in/rules.rules:ro" -v "$PCAP:/in/trace.pcap:ro" -v "$OUT:/out" "$IMAGE" \
    -r /in/trace.pcap -S /in/rules.rules ${kargs[@]+"${kargs[@]}"} -l /out --init-errors-fatal --set packet-alert-max=64 ${SETS[@]+"${SETS[@]}"} \
    > "$OUT/stdout.log" 2>&1
  rc=$?
  read="$(grep -oE 'pcap: read [0-9]+ files?, [0-9]+ packets' "$OUT/suricata.log" 2>/dev/null | tail -1)"
  n=""; [ -n "$read" ] && n="$(echo "$read" | awk '{print $(NF-1)}')"
  if [ "$rc" != 0 ]; then
    echo "FAIL runtime   $name: suricata exit $rc"; grep -E 'Error' "$OUT/stdout.log" "$OUT/suricata.log" 2>/dev/null | head -3 | sed 's/^/     /'; return 2
  fi
  if grep -qE 'Error: ' "$OUT/suricata.log" 2>/dev/null; then
    echo "FAIL runtime   $name: error while reading (corrupt, truncated or not a pcap), ${read:-no read line}"
    grep -E 'Error: ' "$OUT/suricata.log" | sed -E 's/^\[[^]]*\] [0-9-]+ [0-9:]+ //' | head -2 | sed 's/^/     /'
    return 2
  fi
  case "$read" in "pcap: read 1 file, "*) ;; *) echo "FAIL runtime   $name: no 'pcap: read 1 file' line (${read:-none})"; return 2;; esac
  case "$n" in ''|*[!0-9]*|0) echo "FAIL runtime   $name: no packets read"; return 2;; esac
  [ -f "$OUT/eve.json" ] || : > "$OUT/eve.json"
  echo "PASS runtime   $name: exit 0, $n packets read ($VARLINE$( [ "${CKSUM:-none}" = none ] || echo ", checksum ${CKSUM}"))"
}

cmd_count() {
  local alerts="" sid=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --alerts) [ $# -ge 2 ] || die "$1 needs a value (an eve.json file)"; alerts="$2"; shift 2;;
      --sid) [ $# -ge 2 ] || die "$1 needs a value (a sid)"; sid="$2"; shift 2;;
      *) die "count: unknown option '$1'. Usage: suricata.sh count --alerts FILE [--sid N]";;
    esac
  done
  [ -n "$alerts" ] || die "count: missing --alerts <out dir>/eve.json"
  [ -f "$alerts" ] || die "alerts file not found: $alerts (run suricata.sh replay first)"
  case "$sid" in *[!0-9]*) die "count: --sid must be a number, got '$sid'";; esac
  command -v python3 >/dev/null 2>&1 || die "python3 not found; it reads eve.json (stdlib only)."
  python3 -I - "$alerts" "$sid" <<'PY'
import json, sys
path, sid = sys.argv[1], sys.argv[2]
counts, bad = {}, 0
for line in open(path, encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line:
        continue
    try:
        e = json.loads(line)
    except ValueError:
        bad += 1
        continue
    if e.get("event_type") != "alert":
        continue
    a = e.get("alert") or {}
    k = f"{a.get('gid')}:{a.get('signature_id')}"
    counts[k] = counts.get(k, 0) + 1
if bad:
    print(f"NOTE count     {bad} unreadable eve.json line(s)", file=sys.stderr)
if sid:
    print(counts.get(f"1:{sid}", 0))
else:
    for k in sorted(counts):
        print(k, counts[k])
PY
}

cmd_probe() {
  [ $# -ge 1 ] || die "probe: missing <pcap>. Example: suricata.sh probe labs/1000001.x/out/attack.pcap http"
  local pcap="$1" d; shift
  mktmp; d="$TMPD"; : > "$d/none.rules"
  SUB=replay cmd_replay --rules "$d/none.rules" --pcap "$pcap" --out "$d/out" || return 2
  python3 -I - "$d/out/eve.json" "$@" <<'PY'
import json, sys
last = None
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get("event_type") == "stats":
        last = e["stats"]
al = (last or {}).get("app_layer", {})
flows, tx = al.get("flow", {}), al.get("tx", {})
want = sys.argv[2:] or sorted(k for k, v in flows.items() if v and k not in ("failed_tcp", "failed_udp"))
if not want:
    print("NOTE probe     no app-layer protocol seen (flows only TCP/UDP payload); gap signal, see references/feasibility.md")
for p in want:
    f, t = flows.get(p, 0), tx.get(p, 0)
    if f or t:
        print(f"PROBE {p} flows={f} tx={t}")
    else:
        print(f"NOTE {p} 0 (no flow or transaction: the {p} parser never saw the traffic; gap signal, see references/feasibility.md)")
dec = (last or {}).get("decoder", {})
print(f"PROBE decoder pkts={dec.get('pkts', 0)} tcp={dec.get('tcp', 0)} udp={dec.get('udp', 0)}")
PY
}

cmd_keywords() { # $1 optional pattern
  ensure_image
  drun "$IMAGE" --list-keywords=csv 2>/dev/null | awk -F';' 'NR>1 && $1 != "" {print $1}' \
    | { if [ -n "${1:-}" ]; then grep -iE -- "$1" || { echo "no keyword matches '$1' (a GAP: references/feasibility.md)" >&2; return 2; }; else cat; fi; }
}

cmd_next_sid() {
  local repo="" check=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --repo) [ $# -ge 2 ] || die "$1 needs a value (the rules repo dir)"; repo="$2"; shift 2;;
      --check) [ $# -ge 2 ] || die "$1 needs a value (a sid)"; check="$2"; [ -n "$check" ] || die "--check needs a sid, e.g. --check 1000001"; shift 2;;
      *) die "next-sid: unknown option '$1'. Usage: suricata.sh next-sid [--repo DIR] [--check SID]";;
    esac
  done
  repo="${repo:-${SURICATA_RULES_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}}"
  [ -d "$repo/rules" ] || die "no rules/ dir under $repo. Pass --repo <rules repo> or set SURICATA_RULES_REPO (SKILL.md Step 0)."
  local used
  used="$(cat "$repo"/rules/*.rules 2>/dev/null | grep -oE 'sid:[[:space:]]*[0-9]+' | grep -oE '[0-9]+' | sort -n | uniq)"
  if [ -n "$check" ]; then
    case "$check" in *[!0-9]*) die "--check needs a numeric sid, got '$check'";; esac
    [ "$check" -ge 1000000 ] || echo "NOTE sid $check is below 1000000 (reserved for published rulesets); use a local sid" >&2
    if grep -qx "$check" <<<"$used"; then echo "TAKEN $check ($(grep -lE "sid:[[:space:]]*${check}[[:space:]]*;" "$repo"/rules/*.rules | xargs -n1 basename))"; return 2; fi
    echo "FREE $check"; return 0
  fi
  local max; max="$(awk '$1 >= 1000000' <<<"$used" | tail -1)"
  echo $(( ${max:-1000000} + 1 ))
}

usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }
srg_wrapper_opts "$@"; set -- ${SRG_REST[@]+"${SRG_REST[@]}"}
case "${2:-}" in -h|--help) usage; exit 0;; esac
SUB="${1:-}"
case "$SUB" in
  image) ensure_image; echo "OK image $IMAGE";;
  info) ensure_image; image_line;;
  lint) shift; cmd_lint "$@";;
  replay) shift; cmd_replay "$@";;
  count) shift; cmd_count "$@";;
  probe) shift; cmd_probe "$@";;
  keywords) shift; cmd_keywords "$@";;
  next-sid) shift; cmd_next_sid "$@";;
  -h|--help) usage;;
  "") die "missing subcommand. Run '$0 --help' for usage.";;
  *) die "unknown subcommand '$1'. Run '$0 --help' for usage.";;
esac
